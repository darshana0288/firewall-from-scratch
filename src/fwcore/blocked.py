"""What was blocked: when, which device, which site or address, and why. Runs inside the monitor.

Names come from the DNS filter. Everything else comes from the log lines that nftables writes.
"""
import collections
import contextlib
import json
import logging
import re
import subprocess
import threading
import time
from pathlib import Path

from .compiler import TABLE
from .model import VPN_INTERFACE, Config

BLOCKED_FILE = "blocked.json"
MOST_ROWS, MOST_NAMES, MOST_WAITING = 50_000, 20_000, 2000
SAME_SECONDS, TRY_SECONDS = 600, 10  # tries within the first belong to one row; within the second they are one try
_LINE = re.compile(rf"{TABLE} (?:deny|reject) (\*?[A-Za-z][A-Za-z0-9_-]*): (.*)")
SCHEMA = """
create table if not exists blocked (t integer, last integer, device text, name text, address text, port text, why text, times integer);
create index if not exists blocked_last on blocked (last);
"""
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with what to keep, or nothing when it is off."""
    if not config.blocked:
        return {}
    inside = sorted(name for name, zone in config.interfaces.items() if zone != "WAN") + ([VPN_INTERFACE] if config.vpn else [])
    return {BLOCKED_FILE: json.dumps({"days": config.blocked.days, "inside": inside}, indent=2) + "\n"}


class Blocked:
    def __init__(self, clock=time.time):
        self._clock, self._mutex = clock, threading.Lock()
        self.days, self._inside = None, ()
        self._names, self._open, self._changed = collections.OrderedDict(), {}, {}

    def use(self, settings: dict | None) -> None:
        with self._mutex:
            self.days, self._inside = (settings["days"], tuple(settings["inside"])) if settings else (None, ())
            if not settings:
                self._names.clear()
                self._open.clear()
                self._changed.clear()

    def learn(self, device: str, name: str, address: str) -> None:
        """The device asked for this name and got this address, so a blocked address gets a name."""
        with self._mutex:
            if self.days:
                self._names[device, address] = name
                self._names.move_to_end((device, address))
                if len(self._names) > MOST_NAMES:
                    self._names.popitem(last=False)

    def name(self, device: str, name: str, by: str) -> None:
        self._add(device, name, "", "DNS", by)

    def line(self, text: str) -> None:
        """A line that nftables wrote. Only devices inside count, not the noise from the internet."""
        match = _LINE.match(text)
        if not match:
            return
        values: dict[str, str] = {}
        for part in match[2].split():
            key, _, value = part.partition("=")
            values.setdefault(key, value)
        if values.get("IN") in self._inside and "SRC" in values and "DST" in values:
            by = match[1][1:] if match[1].startswith("*") else f"rule:{match[1]}"
            address, port = values["DST"], values.get("DPT", "")
            self._add(values["SRC"], self._names.get((values["SRC"], address), ""), address, f"{values.get('PROTO', '')} {port}".strip(), by)

    def _add(self, *key) -> None:
        now = int(self._clock())
        with self._mutex:
            if not self.days:
                return
            row = self._open.get(key)
            if row and 0 <= now - row["t"] < SAME_SECONDS:
                if now - row["counted"] >= TRY_SECONDS:
                    row["times"], row["counted"] = row["times"] + 1, now
                row["last"] = now
            elif len(self._open) < MOST_WAITING:
                row = self._open[key] = {"t": now, "last": now, "counted": now, "times": 1}
            else:
                return
            self._changed[key, row["t"]] = row

    def take(self) -> list[tuple]:
        """What is new or changed since the last time: (first, last, device, name, address, port, by, times)."""
        with self._mutex:
            rows = [(row["t"], row["last"], *key, row["times"]) for (key, _), row in self._changed.items()]
            self._changed = {}
            now = self._clock()
            self._open = {key: row for key, row in self._open.items() if 0 <= now - row["t"] < SAME_SECONDS}
            return rows


def save(db, rows, now: float, days: int | None) -> None:
    """days None: records are off, and the old ones go."""
    with db:
        for t, last, *key, times in rows:
            if not db.execute("update blocked set last = ?, times = ? where t = ? and device = ? and name = ? and address = ? and port = ? and why = ?", (last, times, t, *key)).rowcount:
                db.execute("insert into blocked values (?, ?, ?, ?, ?, ?, ?, ?)", (t, last, *key, times))
        db.execute("delete from blocked where last < ?", (now - days * 86400 if days else now + 1,))
        db.execute("delete from blocked where rowid not in (select rowid from blocked order by last desc limit ?)", (MOST_ROWS,))


def follow(blocked: Blocked, settings: str) -> None:
    """Read the settings when they change, and the log lines as they come. Does not return."""
    process, stamp = None, None
    while True:
        try:
            found = Path(settings).read_text(encoding="utf-8")
        except OSError:
            found = None
        if found != stamp:
            stamp = found
            blocked.use(json.loads(found) if found else None)
        if process and (process.poll() is not None or not found):
            process.kill()
            process.wait()
            process = None
        if found and not process:
            with contextlib.suppress(OSError):
                process = subprocess.Popen(["journalctl", "-k", "-f", "-n", "0", "-q", "-o", "cat", "-g", f"^{TABLE} (deny|reject) "],  # noqa: S607
                                           stdout=subprocess.PIPE, text=True, errors="replace")
                threading.Thread(target=_read, args=(process, blocked), daemon=True).start()
        time.sleep(3)


def _read(process, blocked: Blocked) -> None:
    for line in process.stdout:
        blocked.line(line)
