"""Configuration versions on disk, and which one is confirmed or pending."""
import contextlib
import fcntl
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

KEEP = 50


def write_file(path: Path, text: str, mode: int = 0o600) -> None:
    """Replace a file so that a crash leaves the old or the new one, never half."""
    temporary = path.with_name(path.name + ".tmp")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


@dataclass(frozen=True)
class State:
    confirmed: int | None = None
    previous: int | None = None  # the version confirmed before this one
    pending: int | None = None


class Store:
    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextlib.contextmanager
    def lock(self):
        """Keep the service and the recovery command from acting at the same time."""
        with open(self.directory / "lock", "w", encoding="ascii") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            yield

    def state(self) -> State:
        try:
            return State(**json.loads((self.directory / "state.json").read_text(encoding="utf-8")))
        except FileNotFoundError:
            return State()

    def set_state(self, state: State) -> None:
        write_file(self.directory / "state.json", json.dumps(asdict(state)))

    def versions(self) -> list[int]:
        names = (re.fullmatch(r"([0-9]+)\.json", p.name) for p in self.directory.iterdir())
        return sorted(int(m.group(1)) for m in names if m)

    def add(self, config: str) -> int:
        existing = self.versions()
        number = existing[-1] + 1 if existing else 1
        write_file(self.directory / f"{number}.json", config)
        state = self.state()
        keep = {state.confirmed, state.previous, state.pending}
        for old in existing[: -(KEEP - 1)]:
            if old not in keep:
                (self.directory / f"{old}.json").unlink()
        return number

    def read(self, version: int) -> str:
        return (self.directory / f"{int(version)}.json").read_text(encoding="utf-8")
