"""Append-only record of who did what. Written by the privileged service."""
import json
import os
import time
from pathlib import Path

MAX_BYTES = 5_000_000


class Audit:
    def __init__(self, path: str | Path, clock=time.time, max_bytes: int = MAX_BYTES):
        self._path, self._clock, self._max = Path(path), clock, max_bytes

    def add(self, event: str, who: dict, detail: str = "") -> None:
        entry = {
            "time": int(self._clock()),
            "event": event,
            "user": str(who.get("user", ""))[:64],
            "source": str(who.get("source", ""))[:64],
            "detail": str(detail)[:500],
        }
        if self._path.exists() and self._path.stat().st_size > self._max:
            os.replace(self._path, self._path.with_suffix(".old"))
        # JSON escapes line breaks, so one entry is always one line.
        with open(os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w", encoding="utf-8") as file:
            file.write(json.dumps(entry) + "\n")
            file.flush()
            os.fsync(file.fileno())

    def read(self, limit: int = 200) -> list[dict]:
        """The newest entries, newest first."""
        limit = max(1, min(int(limit), 5000))
        lines: list[str] = []
        for path in (self._path.with_suffix(".old"), self._path):
            try:
                lines += path.read_text(encoding="utf-8").splitlines()
            except FileNotFoundError:
                continue
        entries = []
        for line in reversed(lines[-limit:]):
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue  # half a line from a crash
        return entries
