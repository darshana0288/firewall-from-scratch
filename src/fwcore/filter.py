"""The DNS filter: answers "does not exist" for names on block lists.

It runs as a service of its own, without root. It starts a second dnsmasq that knows the
blocked names and passes everything else on to the first one, counts what it blocks, and
keeps the lists up to date. nftables sends the DNS lookups of the filtered networks here.
"""
import collections
import contextlib
import functools
import ipaddress
import json
import logging
import mmap
import os
import pwd
import re
import signal
import socket
import struct
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from . import safesearch
from .apps import APP_OF, APPS
from .model import FILTER_PORT, PAGE_ADDRESS, VPN_INTERFACE, WATCH_PORT, Config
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
    # For templates without VPNs: the servers of VPN services, and those above.
    "vpn": _SOURCE + "doh-vpn-proxy-bypass-onlydomains.txt",
}
# Without these, devices think that they have no internet, also when their allowed sites work.
CHECKS = ("msftconnecttest.com", "msftncsi.com", "captive.apple.com", "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com", "connectivity-check.ubuntu.com", "detectportal.firefox.com")
# Firefox and Apple devices ask for these names, and use the DNS of the network when they do not exist.
CANARIES = ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com")
PAGE_DNS = "127.0.0.1#5302"  # answers every name with the address of the page for blocked sites
NO_PAGE = {"ads", "ads_strict", "bypass", "vpn"}  # nobody visits these; an ad inside a page must just stay away
MAX_LIST = 40 * 1024 * 1024
MIN_NAMES = 100  # fewer means that it is not the list
UPDATE_SECONDS, RETRY_SECONDS = 24 * 3600, 15 * 60
SHOW_SECONDS = 3  # how often the numbers are written for the web page
RECENT, MOST_NAMES = 200, 5000
_DOMAIN = re.compile(r"(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]")
_LINE = re.compile(r"dnsmasq\[\d+\]: \d+ ([0-9.]{7,15})/\d+ (?:(query)\[[^]]*\] (\S+) from |(config) (\S+) is NXDOMAIN|(reply|cached|cached-stale|config) (\S+) is " + re.escape(PAGE_ADDRESS) + r"$)")
_ANSWER = re.compile(r"dnsmasq\[\d+\]: (\d+) ([0-9.]{7,15})/\d+ (?:query\[[^]]*\] (\S+) from |(?:reply|cached|cached-stale) \S+ is ([0-9.]{7,15})$)")
MONITOR = "/run/fwcore-monitor/names.sock"
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with what the service must do, or nothing when it is off."""
    chosen, watch = config.dns_filter, config.watched
    names = sorted({name for entry in config.interrupted for name in entry.sites})
    if not chosen and not watch and not names and not config.filtering:
        return {}
    wanted = {}
    if chosen:
        apps = {name for app in chosen.apps for name in APPS[app].split()}
        wanted = {"networks": chosen.networks, "lists": chosen.lists, "allow": chosen.allow, "block": sorted(apps | set(chosen.block))}
        if chosen.exceptions:
            wanted["exceptions"] = [{"port": port, "allow": sites} for port, sites in sorted({port: sites for port, *_, sites in chosen.exceptions}.items())]
        if config.block_page and VPN_INTERFACE not in chosen.networks:  # a VPN device sends that address elsewhere
            wanted["page"] = True
        wanted |= {"apps": chosen.apps, "own": chosen.block}
        if chosen.safe:
            wanted["safe"] = chosen.safe
        if config.blocked:
            wanted["record"] = True
    if config.filtering:
        wanted["templates"] = [{
            "port": port, "name": each.name, "only": each.only, "lists": [*each.lists, *(["vpn"] if each.vpn != "allow" else [])], "safe": each.safe,
            "allow": sorted({*each.allow, *(name for app in each.apps for name in APPS[app].split())}) if each.only else each.allow,
            "block": sorted({*each.block, *(name for app in each.apps for name in APPS[app].split())}) if not each.only else each.block,
        } for port, each in config.filtering]
        wanted |= {"template_networks": sorted(config.network_services)}
        if config.block_page:
            wanted["template_page"] = True
        if config.blocked:
            wanted["record"] = True
    if watch:  # the monitor needs the names that these devices look up
        wanted |= {"watch": watch, "watch_addresses": [str(config.network_services[name].address.network) for name in watch]}
    if names:  # Friction Mode needs the addresses behind these
        wanted |= {"listen": sorted(config.network_services), "sites": names}
    return {FILTER_FILE: json.dumps(wanted, indent=2) + "\n"}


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


def servers(blocked: set[str], allow, block, page=frozenset(), safe=()) -> str:
    """The names as settings for dnsmasq. The longest match counts there, so an allowed name can be under a blocked one.
    In block are the names that the admin typed, which stay blocked also under an allowed one.
    Names in page lead to the page for blocked sites; the others do not exist.
    Names in safe lead to the strict server of a search engine, unless they are blocked."""
    allowed = set(allow)
    names = {name for name in blocked if not _under(name, allowed)} | (set(block) - allowed)
    lines = [f"server=/{name}/{PAGE_DNS if name in page else ''}" for name in sorted(names | set(CANARIES))]
    strict = {name for name in safe if not _under(name, names) or _under(name, allowed)} - names
    lines += [f"server=/{name}/127.0.0.1#{safesearch.PORT}" for name in sorted(strict)]
    return "\n".join([*lines, *(f"server=/{name}/#" for name in sorted(allowed - names - strict))]) + "\n"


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

    def __init__(self, clock=time.time, tell=lambda client, name: None):
        self._tell = tell
        self._clock, self._mutex, self.day = clock, threading.Lock(), None
        self.recent = collections.deque(maxlen=RECENT)
        self._new_day()

    def _new_day(self) -> None:
        today = time.strftime("%Y-%m-%d", time.localtime(self._clock()))
        if today != self.day:
            self.day, self.asked, self.blocked, self.names, self.devices = today, 0, 0, collections.Counter(), {}

    def line(self, text: str, tell=None) -> None:
        match = _LINE.match(text)
        if not match:
            return
        client, asked, _, _, name, _, page = match.groups()
        name = name or page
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
            (tell or self._tell)(client, name)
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


class Names:
    """Tells the monitor which address belongs to the name that a device asked for."""

    def __init__(self, networks, tell=None):
        self._networks = [ipaddress.IPv4Network(network) for network in networks]
        self._asked, self._socket = {}, None if tell else socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._tell = tell or self.send
        if self._socket:
            self._socket.setblocking(False)

    def send(self, *found) -> None:
        with contextlib.suppress(OSError):  # the monitor is not there; it is not needed to look up names
            self._socket.sendto(json.dumps(found).encode(), MONITOR)

    def line(self, text: str) -> None:
        match = _ANSWER.match(text)
        if not match:
            return
        number, client, asked, address = match.groups()
        if asked:
            if len(self._asked) > 2000:
                self._asked.clear()
            if any(ipaddress.IPv4Address(client) in network for network in self._networks):
                self._asked[number] = asked
        elif address != PAGE_ADDRESS and number in self._asked and _DOMAIN.fullmatch(self._asked[number].lower()):
            # The answer can go through other names; the one that was asked for says most.
            self._tell(client, self._asked[number].lower(), address)


class Sites:
    """The addresses that each device got for some names, for Friction Mode. Only in memory: the file is in /run."""

    KEEP = 12 * 3600  # an app can go on with an address for hours
    MOST = 400  # addresses of one site for one device

    def __init__(self, file: Path, names, clock=time.time):
        self._file, self._names, self._clock, self._mutex, self._new = file, set(names), clock, threading.Lock(), False
        self._found: dict[tuple[str, str], dict[str, float]] = {}
        with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):  # what was there before a restart of the service
            for client, sites in json.loads(file.read_text(encoding="utf-8")).items():
                self._found |= {(client, site): dict.fromkeys(addresses, clock()) for site, addresses in sites.items() if site in self._names}
        self._new = True

    def add(self, client: str, name: str, address: str) -> None:
        part = name
        while part and part not in self._names:
            part = part.partition(".")[2]
        if not part or not ipaddress.IPv4Address(address).is_global:
            return
        with self._mutex:
            found = self._found.setdefault((client, part), {})
            self._new |= address not in found
            found.pop(address, None)
            found[address] = self._clock()  # the newest is the last one
            if len(found) > self.MOST:
                del found[next(iter(found))]

    def save(self) -> None:
        """Write the file if there is anything new."""
        with self._mutex:
            old = self._clock() - self.KEEP
            for key, found in list(self._found.items()):
                for address in [address for address, seen in found.items() if seen < old]:
                    del found[address]
                    self._new = True
                if not found:
                    del self._found[key]
            if not self._new:
                return
            shown: dict[str, dict[str, list[str]]] = {}
            for (client, site), found in self._found.items():
                shown.setdefault(client, {})[site] = list(found)
            self._new = False
        write_file(self._file, json.dumps(shown), 0o640)


class Lists:
    """The block lists on disk."""

    def __init__(self, folder: Path, wanted, fetch=fetch, clock=time.time):
        self._folder, self._fetch, self._clock = folder, fetch, clock
        self.wanted = [name for name in dict.fromkeys((*wanted, "bypass")) if name in URLS]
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

    def names(self, wanted) -> set[str]:
        """The names on these lists."""
        found = set()
        for name in wanted:
            if self._file(name).exists():
                found |= read_list(self._file(name).read_text(encoding="utf-8"))
        return found

    def which(self, name: str, wanted=None) -> str | None:
        """The first list that blocks this name."""
        for each in self.wanted if wanted is None else wanted:
            with contextlib.suppress(OSError, ValueError), open(self._file(each), "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
                part = name.encode()
                while part:
                    if data.find(b"\n" + part + b"\n") >= 0 or data[:len(part) + 1] == part + b"\n":
                        return each
                    part = part.partition(b".")[2]
        return None

    def show(self) -> dict:
        return {name: {"updated": int(self._file(name).stat().st_mtime) if self._file(name).exists() else None, "problem": self.problems.get(name)} for name in self.wanted}


def why(name: str, wanted: dict, lists: Lists) -> str | None:
    """What blocked this name, for the records: own, app:NAME or list:NAME."""
    if _under(name, set(wanted["own"])):
        return "own"
    part = name
    while part:
        if APP_OF.get(part) in wanted["apps"]:
            return f"app:{APP_OF[part]}"
        part = part.partition(".")[2]
    found = lists.which(name, [*wanted["lists"], "bypass"])
    return f"list:{found}" if found else None


def template_why(template: dict, lists: Lists, name: str) -> str | None:
    """The same for a network template."""
    found = None if template["only"] or _under(name, set(template["block"])) else lists.which(name, [*template["lists"], "bypass"])
    return f"list:{found}" if found and found != "vpn" else f"template:{template['name']}"


def template_servers(template: dict, blocked: set[str], page=frozenset()) -> str:
    """The names of a network template as settings for dnsmasq."""
    if not template["only"]:
        return servers(blocked | set(template["block"]), template["allow"], template["block"], page, safesearch.names(template["safe"]))
    names, strict = {*template["allow"], *CHECKS}, set(safesearch.names(template["safe"]))
    wide = {name for name in names if not _under(name.partition(".")[2], names)}
    lines = [f"server=/{name}/127.0.0.1" for name in sorted(wide - strict)] + [f"server=/{name}/127.0.0.1#{safesearch.PORT}" for name in sorted(strict) if _under(name, wide)]
    # A blocked name under an allowed one. The lists count here too, but not for a name that was allowed by hand.
    inside = {name for name in blocked if name not in names and _under(name, wide)} | {name for name in template["block"] if _under(name, wide)}
    return "\n".join([*lines, *(f"server=/{name}/" for name in sorted((inside | set(CANARIES)) - names - strict))]) + "\n"


def page_answer(question: bytes) -> bytes | None:
    """The DNS answer that leads to the page: its address for an A lookup, and nothing for the others."""
    at = 12
    if len(question) < 17 or struct.unpack_from("!H", question, 4)[0] != 1 or question[2] & 0xF8:
        return None
    while at < len(question) and question[at]:
        at += question[at] + 1
    end = at + 5
    if end > len(question):
        return None
    found = struct.unpack_from("!HH", question, at + 1) == (1, 1)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 10, 4) + socket.inet_aton(PAGE_ADDRESS) if found else b""
    return question[:2] + bytes([0x84 | question[2] & 1, 0x80]) + struct.pack("!HHHH", 1, int(found), 0, 0) + question[12:end] + answer


def _answer_for_page(s: socket.socket) -> None:
    while True:
        with contextlib.suppress(OSError):
            question, client = s.recvfrom(2048)
            answer = page_answer(question)
            if answer:
                s.sendto(answer, client)


def _command(networks, port: int, *more: str, server: str = "--server=127.0.0.1") -> list[str]:
    return ["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=", f"--port={port}", "--bind-dynamic", "--except-interface=lo",
            *(f"--interface={name}" for name in networks), "--no-hosts", "--no-resolv", server, "--cache-size=5000", *more,
            f"--user={pwd.getpwuid(os.getuid()).pw_name}",  # started without root, there is nothing to switch
            "--log-queries=extra", "--log-facility=-"]


def tell_systemd(message: str) -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(message.encode(), "\0" + address[1:] if address[0] == "@" else address)


def serve(settings: str, state: str, run: str) -> int:
    """Run until stopped. Ends with an error if dnsmasq ends, so that systemd starts both again."""
    wanted = {"networks": [], "lists": [], "allow": [], "block": [], "watch": [], "watch_addresses": [], "page": False, "record": False, "apps": [], "own": [], "exceptions": [], "templates": [], "template_networks": [], "template_page": False, "listen": [], "sites": [], "safe": [], **json.loads(Path(settings).read_text(encoding="utf-8"))}
    templates, general = wanted["templates"], [*wanted["lists"], "bypass"]
    lists, names_of = Lists(Path(state), [*wanted["lists"], *(name for each in templates for name in each["lists"])]), Names([])
    reason = functools.lru_cache(4096)(lambda name: why(name, wanted, lists))
    reasons = {each["port"]: functools.lru_cache(4096)(functools.partial(template_why, each, lists)) for each in templates}

    def tell(client: str, name: str, reason=reason) -> None:
        by = reason(name) if wanted["record"] else None
        if by:
            names_of.send(client, name, None, by)

    counter = Counter(tell=tell)
    status = Path(run) / "status.json"
    # One dnsmasq for each: its port, its names, and what it allows.
    filters = [(FILTER_PORT, Path(run) / "names.conf", wanted["allow"])] if wanted["networks"] else []
    filters += [(each["port"], Path(run) / f"names-{each['port']}.conf", [*wanted["allow"], *each["allow"]]) for each in wanted["exceptions"]]
    size, allowed, strict = 0, {}, safesearch.names(wanted["safe"])
    of_template = [(each["port"], Path(run) / f"names-{each['port']}.conf", each) for each in templates]

    def write_names() -> None:
        nonlocal size, allowed
        for each in (reason, *reasons.values()):
            each.cache_clear()
        for _, file, each in of_template:
            used = [*each["lists"], "bypass"]
            page_names = lists.names(set(used) - NO_PAGE) | set(each["block"]) if wanted["template_page"] else set()
            write_file(file, template_servers(each, lists.names(used), page_names), 0o640)
        if not filters:
            return
        page_names = lists.names(set(general) - NO_PAGE) | set(wanted["block"]) if wanted["page"] else set()
        blocked = lists.names(general) | set(wanted["block"]) - set(wanted["own"])
        for port, file, allow in filters:
            text = servers(blocked, allow, wanted["own"], page_names, strict)
            if port == FILTER_PORT:
                size = text.count("\n")
            write_file(file, text, 0o640)
        # What would block each allowed name without its exception.
        allowed = {name: reason(name) for _, _, allow in filters for name in allow}

    commands = []
    safe = list(dict.fromkeys([*wanted["safe"], *(name for each in templates for name in each["safe"])]))
    if safe:
        safesearch.Safe(safe).serve()
    if wanted["page"] or wanted["template_page"]:
        host, _, port = PAGE_DNS.partition("#")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, int(port)))
        threading.Thread(target=_answer_for_page, args=(s,), daemon=True).start()
    filtering = bool(filters or of_template)
    if filtering:
        write_names()
        # In the template that allows only some sites, no other name has a server to ask.
        commands += [_command(wanted["template_networks"], port, f"--servers-file={file}", **({"server": "--address=/#/" + PAGE_ADDRESS * wanted["template_page"]} if each["only"] else {})) for port, file, each in of_template]
        commands += [_command(wanted["networks"], port, f"--servers-file={file}") for port, file, _ in filters]
    if wanted["watch"] or wanted["listen"]:
        commands.append(_command(wanted["listen"] or wanted["watch"], WATCH_PORT))
    sites = Sites(Path(run) / "sites.json", wanted["sites"])
    running = [subprocess.Popen(command, stderr=subprocess.PIPE, text=True, errors="replace") for command in commands]
    started = threading.Semaphore(0)

    def stop(*_) -> None:
        for dnsmasq in running:
            dnsmasq.terminate()

    signal.signal(signal.SIGTERM, stop)

    def update() -> None:
        while True:
            try:
                if lists.update():
                    write_names()
                    for dnsmasq in running[:len(of_template) + len(filters)]:
                        dnsmasq.send_signal(signal.SIGHUP)  # reads the names again, without a gap
            except Exception:
                log.exception("updating the lists failed")
            time.sleep(60)

    def show() -> None:
        while True:
            write_file(status, json.dumps({**counter.show(), "lists": lists.show(), "size": size, "allowed": allowed}), 0o640)
            time.sleep(SHOW_SECONDS)

    def read(dnsmasq, use) -> None:
        for line in dnsmasq.stderr:
            if ": started, version" in line:
                started.release()
            elif "FAILED" in line or "failed" in line:
                log.error("%s", line.strip())
            for each in use:
                each(line)
        started.release()
        stop()  # one without the other is of no use

    def save() -> None:
        while True:
            try:
                sites.save()
            except OSError:
                log.exception("could not write the addresses for Friction Mode")
            time.sleep(0.5)

    readers = []
    for number, dnsmasq in enumerate(running):
        use = [functools.partial(counter.line, tell=functools.partial(tell, reason=reasons[of_template[number][0]]))] if number < len(of_template) else [counter.line] if number < len(of_template) + len(filters) else []
        if wanted["watch"]:
            use.append(Names(wanted["watch_addresses"]).line)
        if wanted["sites"]:
            use.append(Names(["0.0.0.0/0"], sites.add).line)
        readers.append(threading.Thread(target=read, args=(dnsmasq, use)))
        readers[-1].start()
    for _ in running:
        started.acquire()
    if all(dnsmasq.poll() is None for dnsmasq in running):
        for work in (update, show) if filtering else ():
            threading.Thread(target=work, daemon=True).start()
        threading.Thread(target=save, daemon=True).start()
        tell_systemd("READY=1")
    for reader in readers:
        reader.join()
    return max(abs(dnsmasq.wait()) for dnsmasq in running)
