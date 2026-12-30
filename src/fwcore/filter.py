"""The DNS filter: answers "does not exist" for names on block lists.

It runs as a service of its own, without root. It starts a second dnsmasq that knows the
blocked names and passes everything else on to the first one, counts what it blocks, and
keeps the lists up to date. nftables sends the DNS lookups of the filtered networks here.
"""
import collections
import json
import logging
import os
import pwd
import re
import signal
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from .model import FILTER_PORT, Config
from .store import write_file

FILTER_FILE = "filter.json"
_SOURCE = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
# What can be chosen, and the public list behind it. The lists hold each domain once; its subdomains are blocked too.
URLS = {
    "ads": _SOURCE + "multi-onlydomains.txt",
    "ads_strict": _SOURCE + "pro-onlydomains.txt",
    "threats": _SOURCE + "tif.mini-onlydomains.txt",
    "adult": _SOURCE + "nsfw-onlydomains.txt",
    "gambling": _SOURCE + "gambling.mini-onlydomains.txt",
    "social": _SOURCE + "social-onlydomains.txt",
    # Always used: servers for encrypted DNS, which would go around the filter.
    "bypass": _SOURCE + "doh-onlydomains.txt",
}
# Firefox and Apple devices ask for these names, and use the DNS of the network when they do not exist.
CANARIES = ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com")
MAX_LIST = 40 * 1024 * 1024
MIN_NAMES = 100  # fewer means that it is not the list
UPDATE_SECONDS, RETRY_SECONDS = 24 * 3600, 15 * 60
SHOW_SECONDS = 3  # how often the numbers are written for the web page
RECENT, MOST_NAMES = 200, 5000
_DOMAIN = re.compile(r"(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]")
_LINE = re.compile(r"dnsmasq\[\d+\]: \d+ ([0-9.]{7,15})/\d+ (?:(query)\[[^]]*\] (\S+) from |(config) (\S+) is NXDOMAIN)")
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with what the service must do, or nothing when it is off."""
    if not config.dns_filter:
        return {}
    chosen = config.dns_filter
    return {FILTER_FILE: json.dumps({"networks": chosen.networks, "lists": chosen.lists, "allow": chosen.allow, "block": chosen.block}, indent=2) + "\n"}


def read_list(text: str) -> set[str]:
    """The domains in a list with one name on each line."""
    names = (line.partition("#")[0].strip().lower() for line in text.splitlines())
    return {name for name in names if _DOMAIN.fullmatch(name)}


def _under(name: str, domains: set[str]) -> bool:
    """Whether the name or a domain above it is in the set."""
    while name:
        if name in domains:
            return True
        name = name.partition(".")[2]
    return False


def servers(blocked: set[str], allow, block) -> str:
    """The names as settings for dnsmasq. The longest match counts there, so an allowed name can be under a blocked one."""
    allowed = set(allow)
    names = {name for name in blocked if not _under(name, allowed)} | set(block)
    lines = [f"server=/{name}/" for name in sorted(names | set(CANARIES))]
    return "\n".join([*lines, *(f"server=/{name}/#" for name in sorted(allowed - names))]) + "\n"


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "firewall"})  # noqa: S310  (only from URLS)
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        if not reply.url.startswith("https://"):
            raise OSError("the list moved to an address without encryption")
        data = reply.read(MAX_LIST + 1)
    if len(data) > MAX_LIST:
        raise OSError("the list is too large")
    return data.decode("utf-8", "replace")


class Counter:
    """What was asked and blocked today."""

    def __init__(self, clock=time.time):
        self._clock, self._mutex, self.day = clock, threading.Lock(), None
        self.recent = collections.deque(maxlen=RECENT)
        self._new_day()

    def _new_day(self) -> None:
        today = time.strftime("%Y-%m-%d", time.localtime(self._clock()))
        if today != self.day:
            self.day, self.asked, self.blocked, self.names, self.devices = today, 0, 0, collections.Counter(), {}

    def line(self, text: str) -> None:
        match = _LINE.match(text)
        if not match:
            return
        client, asked, _, _, name = match.groups()
        with self._mutex:
            self._new_day()
            device = self.devices.setdefault(client, [0, 0]) if client in self.devices or len(self.devices) < MOST_NAMES else [0, 0]
            if asked:
                self.asked += 1
                device[0] += 1
                return
            self.blocked += 1
            device[1] += 1
            name = name.lower()
            if not _DOMAIN.fullmatch(name):
                return
            self.names[name] += 1
            if len(self.names) > MOST_NAMES:
                self.names = collections.Counter(dict(self.names.most_common(MOST_NAMES // 2)))
            last = self.recent[0] if self.recent else {}
            if (last.get("device"), last.get("name")) != (client, name):  # devices ask for each name two or three times
                self.recent.appendleft({"time": int(self._clock()), "device": client, "name": name})

    def show(self) -> dict:
        with self._mutex:
            self._new_day()
            return {"day": self.day, "asked": self.asked, "blocked": self.blocked, "names": self.names.most_common(10),
                    "devices": [[ip, *n] for ip, n in sorted(self.devices.items(), key=lambda item: -item[1][1])[:50]], "recent": list(self.recent)}


class Lists:
    """The block lists on disk."""

    def __init__(self, folder: Path, wanted, fetch=fetch, clock=time.time):
        self._folder, self._fetch, self._clock = folder, fetch, clock
        self.wanted = [name for name in (*wanted, "bypass") if name in URLS]
        self._tried, self.problems = {}, {}

    def _file(self, name: str) -> Path:
        return self._folder / f"{name}.txt"

    def _age(self, name: str) -> float:
        try:
            return self._clock() - self._file(name).stat().st_mtime
        except FileNotFoundError:
            return float("inf")

    def update(self) -> bool:
        """Fetch what is missing or old. A failure keeps the list that is there. True if anything is new."""
        new = False
        for name in self.wanted:
            now = self._clock()
            # A negative age: the clock of the machine was wrong before.
            if 0 <= self._age(name) < UPDATE_SECONDS or now - self._tried.get(name, 0) < RETRY_SECONDS:
                continue
            self._tried[name] = now
            try:
                names = read_list(self._fetch(URLS[name]))
                if len(names) < MIN_NAMES:
                    raise OSError("the answer is not a block list")
                write_file(self._file(name), "\n".join(sorted(names)) + "\n", 0o640)
                os.utime(self._file(name), (now, now))
                self.problems.pop(name, None)
                new = True
            except (OSError, ValueError) as error:
                log.warning("could not update the list %s: %s", name, error)
                self.problems[name] = str(error)[:200]
        return new

    def names(self) -> set[str]:
        found = set()
        for name in self.wanted:
            if self._file(name).exists():
                found |= read_list(self._file(name).read_text(encoding="utf-8"))
        return found

    def show(self) -> dict:
        return {name: {"updated": int(self._file(name).stat().st_mtime) if self._file(name).exists() else None, "problem": self.problems.get(name)} for name in self.wanted}


def _command(networks, names: Path) -> list[str]:
    return ["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=", f"--port={FILTER_PORT}", "--bind-dynamic", "--except-interface=lo",
            *(f"--interface={name}" for name in networks), "--no-hosts", "--no-resolv", "--server=127.0.0.1", "--cache-size=5000", f"--servers-file={names}",
            f"--user={pwd.getpwuid(os.getuid()).pw_name}",  # started without root, there is nothing to switch
            "--log-queries=extra", "--log-facility=-"]


def _tell_systemd(message: str) -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(message.encode(), "\0" + address[1:] if address[0] == "@" else address)


def serve(settings: str, state: str, run: str) -> int:
    """Run until stopped. Ends with an error if dnsmasq ends, so that systemd starts both again."""
    wanted = json.loads(Path(settings).read_text(encoding="utf-8"))
    lists, counter = Lists(Path(state), wanted["lists"]), Counter()
    names, page = Path(run) / "names.conf", Path(run) / "status.json"
    size = 0

    def write_names() -> None:
        nonlocal size
        text = servers(lists.names(), wanted["allow"], wanted["block"])
        size = text.count("\n")
        write_file(names, text, 0o640)

    write_names()
    dnsmasq = subprocess.Popen(_command(wanted["networks"], names), stderr=subprocess.PIPE, text=True, errors="replace")
    signal.signal(signal.SIGTERM, lambda *_: dnsmasq.terminate())

    def update() -> None:
        while True:
            try:
                if lists.update():
                    write_names()
                    dnsmasq.send_signal(signal.SIGHUP)  # reads the names again, without a gap
            except Exception:
                log.exception("updating the lists failed")
            time.sleep(60)

    def show() -> None:
        while True:
            write_file(page, json.dumps({**counter.show(), "lists": lists.show(), "size": size}), 0o640)
            time.sleep(SHOW_SECONDS)

    for line in dnsmasq.stderr:
        if ": started, version" in line:
            for work in (update, show):
                threading.Thread(target=work, daemon=True).start()
            _tell_systemd("READY=1")
        elif "FAILED" in line or "failed" in line:
            log.error("%s", line.strip())
        counter.line(line)
    return dnsmasq.wait()
