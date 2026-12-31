"""Lists of addresses from the internet, for use in rules: known attackers, the servers of a service, or a list of one's own.

An unprivileged service downloads them once a day. The privileged side reads numbers only.
"""
import ipaddress
import json
import logging
import re
import time
import urllib.request
from pathlib import Path

from .model import MAX_IP, Config, merge
from .store import write_file

LISTS_FILE = "lists.json"
FOLDER = Path("/var/lib/fwcore-monitor/lists")
MOST_BYTES, MOST_RANGES = 20_000_000, 200_000
EVERY, RETRY = 24 * 3600, 1800
_ENTRY = re.compile(r"^\s*([0-9.]{7,15}(?:/[0-9]{1,2}|\s*-\s*[0-9.]{7,15})?)(?=[\s,;#]|$)")
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} that tells the downloader what to get, or nothing."""
    return {LISTS_FILE: json.dumps({entry.name: entry.url for entry in config.address_lists}, indent=2) + "\n"} if config.address_lists else {}


def parse(text: str) -> tuple[tuple[int, int], ...]:
    """The addresses, networks and ranges at the start of the lines. Everything else, also IPv6, is left out."""
    found = []
    for line in text.splitlines():
        match = _ENTRY.match(line)
        if not match:
            continue
        try:
            first, _, last = match[1].partition("-")
            network = ipaddress.IPv4Network(first.strip(), strict=False)
            low, high = int(network.network_address), int(ipaddress.IPv4Address(last.strip()) if last else network.broadcast_address)
        except ValueError:
            continue
        if low <= high:
            found.append((low, high))
    if not found:
        raise ValueError("there are no IPv4 addresses in it")
    if len(found) > MOST_RANGES:
        raise ValueError(f"it has more than {MOST_RANGES} entries")
    return merge(found)


def state(folder: Path = FOLDER) -> dict:
    """{name: when it was updated, from where, how many entries, and the last problem}."""
    try:
        found = json.loads((folder / "state.json").read_text(encoding="utf-8"))
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def stamp(folder: Path = FOLDER) -> int | None:
    """Changes when a list does."""
    try:
        return (folder / "state.json").stat().st_mtime_ns
    except OSError:
        return None


def ranges(name: str, url: str, folder: Path = FOLDER) -> tuple[tuple[int, int], ...]:
    """The addresses on this list. None while it was not downloaded yet."""
    if state(folder).get(name, {}).get("url") != url:
        return ()
    try:
        lines = (folder / f"{name}.txt").read_text(encoding="ascii").splitlines()
    except (OSError, ValueError):
        return ()
    found = []
    for line in lines[:MOST_RANGES]:
        match = re.fullmatch(r"([0-9]{1,10})-([0-9]{1,10})", line)
        if match and int(match[1]) <= int(match[2]) <= MAX_IP:
            found.append((int(match[1]), int(match[2])))
    return merge(found)


def _fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "firewall"})  # noqa: S310  (the model allows http and https only)
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        data = reply.read(MOST_BYTES + 1)
    if len(data) > MOST_BYTES:
        raise ValueError("the list is too long")
    return data.decode("utf-8", errors="replace")


def update(wanted: dict[str, str], folder: Path = FOLDER, fetch=_fetch, now=None) -> None:
    """Get the lists that are new or a day old. A failure keeps the old list."""
    now = time.time() if now is None else now
    old = state(folder)
    new = {name: entry for name, entry in old.items() if wanted.get(name) == entry.get("url")}
    folder.mkdir(mode=0o750, exist_ok=True)
    for name, url in wanted.items():
        entry = new.get(name, {"url": url, "updated": None, "entries": 0, "problem": None, "tried": 0})
        if entry["updated"] and now - entry["updated"] < EVERY or entry["tried"] and now - entry["tried"] < RETRY:
            continue
        try:
            found = parse(fetch(url))
            write_file(folder / f"{name}.txt", "".join(f"{low}-{high}\n" for low, high in found), 0o640)
            entry = {**entry, "updated": int(now), "entries": len(found), "problem": None}
        except (OSError, ValueError) as error:
            log.warning("could not get the address list %s: %s", name, error)
            entry = {**entry, "problem": str(error)[:200]}
        new[name] = {**entry, "tried": int(now)}
    if new != old:
        write_file(folder / "state.json", json.dumps(new), 0o640)
        for path in folder.glob("*.txt"):
            if path.stem not in new:
                path.unlink()


def keep_current(settings: str, folder: Path = FOLDER) -> None:
    """Runs all the time."""
    while True:
        try:
            update(json.loads(Path(settings).read_text(encoding="utf-8")) if Path(settings).exists() else {}, folder)
        except (OSError, ValueError) as error:
            log.warning("could not look after the address lists: %s", error)
        time.sleep(5)
