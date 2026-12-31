"""Which internet addresses belong to a country. The list comes from DB-IP, once a month, and only if a country is blocked.

An unprivileged service downloads it and writes one small file for each country. The privileged side reads numbers only.
"""
import array
import bisect
import gzip
import ipaddress
import json
import logging
import re
import threading
import time
import urllib.request
from pathlib import Path

from .model import MAX_IP, Config, merge
from .store import write_file

COUNTRIES_FILE = "countries.json"
FOLDER = Path("/var/lib/fwcore-monitor/countries")
URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
MOST_BYTES, MOST_RANGES = 60_000_000, 200_000
RETRY = 3600
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} that tells the downloader to work, or nothing."""
    return {COUNTRIES_FILE: json.dumps({"codes": config.countries.codes}) + "\n"} if config.countries else {}


def parse(text: str, six: bool = False) -> dict[str, list[tuple[int, int]]]:
    """{country: address ranges} from lines like 1.0.1.0,1.0.3.255,CN"""
    found: dict[str, list[tuple[int, int]]] = {}
    for line in text.splitlines():
        parts = line.replace('"', "").split(",")
        if len(parts) >= 3 and (":" in parts[0]) is six and re.fullmatch("[A-Z]{2}", parts[2]) and parts[2] != "ZZ":
            start, end = (int(ipaddress.ip_address(part)) for part in parts[:2])
            if start > end:
                raise ValueError("a range ends before it starts")
            found.setdefault(parts[2], []).append((start, end))
    if len(found) < 150 and not six:
        raise ValueError("this is not a list of all countries")
    return {code: list(merge(ranges)) for code, ranges in found.items()}


def state(folder: Path = FOLDER) -> dict:
    try:
        return json.loads((folder / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"month": None, "updated": None, "problem": None, "codes": []}


def ranges(codes, folder: Path = FOLDER, six: bool = False) -> tuple[tuple[int, int], ...]:
    """The addresses of these countries together. A country without a file has none."""
    found = []
    for code in codes:
        try:
            lines = (folder / (f"{code}.6.txt" if six else f"{code}.txt")).read_text(encoding="ascii").splitlines()
        except (OSError, ValueError):
            continue
        for line in lines[:MOST_RANGES]:
            match = re.fullmatch(r"([0-9]{1,39})-([0-9]{1,39})", line)
            if match and int(match[1]) <= int(match[2]) <= (2**128 - 1 if six else MAX_IP):
                found.append((int(match[1]), int(match[2])))
    return merge(found)


class Lookup:
    """Finds the country of an address. Reads the lists when they are first needed, and again when they are new."""

    def __init__(self, folder: Path = FOLDER):
        self._folder, self._mutex, self._from, self._table = folder, threading.Lock(), None, None

    def _read(self) -> None:
        now = state(self._folder)
        if now["updated"] == self._from:
            return
        rows = sorted((start, end, code) for code in now["codes"] if re.fullmatch("[A-Z]{2}", code) for start, end in ranges([code], self._folder))
        self._from = now["updated"]
        self._table = array.array("L", (row[0] for row in rows)), array.array("L", (row[1] for row in rows)), [row[2] for row in rows]

    def countries(self, addresses) -> dict[str, str]:
        """{address: country} for the ones that are known."""
        with self._mutex:
            self._read()
            table = self._table
        found = {}
        for address in set(addresses) if table else ():
            try:
                number = int(ipaddress.IPv4Address(address))
            except ValueError:
                continue
            place = bisect.bisect_right(table[0], number) - 1
            if place >= 0 and number <= table[1][place]:
                found[address] = table[2][place]
        return found


def _fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "firewall"})  # noqa: S310  (always from URL)
    with urllib.request.urlopen(request, timeout=60) as reply, gzip.open(reply) as unpacked:  # noqa: S310
        data = unpacked.read(MOST_BYTES + 1)
    if len(data) > MOST_BYTES:
        raise ValueError("the list is too long")
    return data.decode("ascii")


def update(folder: Path = FOLDER, fetch=_fetch, now=None) -> dict:
    """Get the list of this month, or of the last one while this one is not there yet. A failure keeps the old list."""
    now = time.time() if now is None else now
    old, today = state(folder), time.gmtime(now)
    this = time.strftime("%Y-%m", today)
    last = f"{today.tm_year - 1}-12" if today.tm_mon == 1 else f"{today.tm_year}-{today.tm_mon - 1:02}"
    folder.mkdir(mode=0o750, exist_ok=True)
    problem = None
    for month in (this, last):
        if month == old["month"] and old.get("six"):
            new = {**old, "problem": None}  # there is no newer one yet
            break
        try:
            text = fetch(URL.format(month))
            found, found6 = parse(text), parse(text, True)
        except (OSError, ValueError, EOFError) as error:
            problem = problem or str(error)
            continue
        for code, items in found.items():
            write_file(folder / f"{code}.txt", "".join(f"{start}-{end}\n" for start, end in items), 0o640)
            write_file(folder / f"{code}.6.txt", "".join(f"{start}-{end}\n" for start, end in found6.get(code, ())), 0o640)
        new = {"month": month, "updated": int(now), "problem": None, "codes": sorted(found), "six": True}
        break
    else:
        new = {**old, "problem": problem}
        log.warning("could not get the list of countries: %s", problem)
    write_file(folder / "state.json", json.dumps(new), 0o640)
    return new


def keep_current(settings: str, folder: Path = FOLDER) -> None:
    """Runs all the time. Asks again after an hour if this month's list is missing."""
    wait = 0.0
    while True:
        if Path(settings).exists() and time.monotonic() >= wait and (state(folder)["month"] != time.strftime("%Y-%m", time.gmtime()) or not state(folder).get("six")):
            update(folder)
            wait = time.monotonic() + RETRY
        time.sleep(5)
