"""Measures the internet connection for the dashboard, and the activity of devices if an admin turned that on.

It runs as a service of its own, without root, and only watches: if it fails, traffic is not affected.
The web app reads its database. Activity comes from the connection counters of the kernel, and
the names from the DNS filter. The content of the traffic is never looked at.
"""
import collections
import contextlib
import ipaddress
import json
import logging
import os
import re
import select
import socket
import sqlite3
import struct
import subprocess
import threading
import time
from pathlib import Path

from . import countries, lists
from . import blocked
from .apps import APP_OF
from .blocked import Blocked
from .model import Config
from .store import write_file

ACTIVITY_FILE, FAILOVER_FILE = "activity.json", "failover.json"
FOLDER, RUN = Path("/var/lib/fwcore-monitor"), Path("/run/fwcore-monitor")
EVENT_DAYS, MOST_EVENTS = 30, 1000
LIVE_SECONDS, PING_SECONDS, COUNT_SECONDS = 3, 10, 10
SAMPLES = 60  # of the speed, for the small graph
KEEP = {"minutes": 26 * 3600, "tens": 35 * 86400}
# Well-known sites, to see how fast the internet answers.
SITES = {"Google": "www.google.com", "Cloudflare": "1.1.1.1", "Microsoft": "www.microsoft.com"}
MOST_NAMES, MOST_FLOWS = 50_000, 200_000
# Asked through each of two internet connections. Three rounds in a row decide.
PROBES, PROBE_SECONDS, ROUNDS = ("1.1.1.1", "8.8.8.8", "9.9.9.9"), 5, 3
UNKNOWN = ""  # the site of traffic whose server was never looked up
log = logging.getLogger("fwcore")

_TWO_LEVELS = {"co", "com", "net", "org", "gov", "ac", "edu", "gob", "go", "ne", "or"}


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with the networks whose activity is recorded, or nothing when it is off."""
    files = {FAILOVER_FILE: json.dumps({"ports": config.failover}) + "\n"} if config.failover else {}
    if not config.activity:
        return files
    networks = [str(config.network_services[name].address.network) for name in config.activity.networks]
    return {**files, ACTIVITY_FILE: json.dumps({"networks": networks, "days": config.activity.days}, indent=2) + "\n"}


def site_of(name: str) -> str:
    """The site a server name belongs to: www.news.example.com is example.com."""
    parts = name.split(".")
    if len(parts) < 3:
        return name
    for start in range(1, len(parts) - 2):
        if ".".join(parts[start:]) in APP_OF:  # some apps are known by a longer name
            return ".".join(parts[start:])
    if name in APP_OF:
        return name
    return ".".join(parts[-3:] if len(parts[-1]) == 2 and parts[-2] in _TWO_LEVELS else parts[-2:])


def app_of(site: str) -> str | None:
    return APP_OF.get(site)


# --- what the machine tells ---


def internet_ports(routes: str) -> set[str]:
    """The ports with a way to the internet, from /proc/net/route."""
    rows = (line.split() for line in routes.splitlines()[1:])
    return {row[0] for row in rows if len(row) > 7 and row[1] == "00000000" and row[7] == "00000000"}


def port_in_use(routes: str) -> str | None:
    """The port that traffic to the internet takes: the one with the lowest metric."""
    rows = [line.split() for line in routes.splitlines()[1:]]
    ways = [(int(row[6]), row[0]) for row in rows if len(row) > 7 and row[1] == "00000000" and row[7] == "00000000"]
    return min(ways)[1] if ways else None


def port_bytes(text: str, ports: set[str]) -> tuple[int, int]:
    """Received and sent bytes of these ports together, from /proc/net/dev."""
    down = up = 0
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        if name.strip() in ports:
            values = rest.split()
            down, up = down + int(values[0]), up + int(values[8])
    return down, up


def _read(path: str) -> str:
    with contextlib.suppress(OSError):
        return Path(path).read_text(encoding="ascii")
    return ""


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def ping(addresses: list[str], number: int, wait: float = 2, port: str | None = None) -> dict[str, float]:
    """Milliseconds until each address answered. One that did not answer is missing."""
    mark, found, sent = os.getpid() & 0xFFFF, {}, {}
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        if port:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, port.encode())
        for address in addresses:
            head = struct.pack("!BBHHH", 8, 0, 0, mark, number & 0xFFFF)
            data = b"firewall-monitor"
            packet = struct.pack("!BBHHH", 8, 0, _checksum(head + data), mark, number & 0xFFFF) + data
            sent[address] = time.monotonic()
            with contextlib.suppress(OSError):  # no way there
                s.sendto(packet, (address, 0))
        end = time.monotonic() + wait
        while len(found) < len(sent) and (left := end - time.monotonic()) > 0:
            if not select.select([s], [], [], left)[0]:
                break
            reply, (address, _) = s.recvfrom(2048)
            icmp = reply[(reply[0] & 15) * 4:]
            if len(icmp) >= 8 and address in sent and struct.unpack("!BBHHH", icmp[:8])[::4] == (0, number & 0xFFFF) and icmp[4:6] == struct.pack("!H", mark):
                found[address] = (time.monotonic() - sent[address]) * 1000
    return found


# --- connections, read from the kernel over netlink ---


def _attributes(data: bytes) -> dict[int, bytes]:
    found, at = {}, 0
    while at + 4 <= len(data):
        size, kind = struct.unpack_from("=HH", data, at)
        if size < 4:
            break
        found[kind & 0x3FFF] = data[at + 4:at + size]
        at += (size + 3) & ~3
    return found


Flow = collections.namedtuple("Flow", "key source destination port up down protocol", defaults=(0,))


def read_flow(data: bytes) -> Flow | None:
    """One connection: who started it, to where, and the bytes each way."""
    top = _attributes(data)
    if not {1, 9, 10} <= top.keys():
        return None
    start = _attributes(top[1])
    ip = _attributes(start.get(1, b""))
    ends = [ip.get(kind) or ip.get(kind + 2) for kind in (1, 2)]  # IPv4 or IPv6
    if not all(ends):
        return None
    kind_of = _attributes(start.get(2, b""))
    port, protocol = (int.from_bytes(kind_of.get(kind, b""), "big") for kind in (3, 1))
    up, down = (int.from_bytes(_attributes(top[kind]).get(2, b""), "big") for kind in (9, 10))
    return Flow((top.get(12, b""), top[1]), *(str(ipaddress.ip_address(end)) for end in ends), port, up, down, protocol)


def _messages(data: bytes):
    at = 0
    while at + 16 <= len(data):
        size, kind = struct.unpack_from("=IH", data, at)
        if size < 16:
            return
        yield kind, data[at + 16:at + size]
        at += (size + 3) & ~3


def open_flows():
    """All connections that are open now."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(5)
        s.bind((0, 0))
        s.send(struct.pack("=IHHII", 20, (1 << 8) | 1, 0x301, 1, 0) + bytes(4))
        while True:
            for kind, body in _messages(s.recv(1 << 18)):
                if kind == 3:  # done
                    return
                if kind == 2:
                    code = struct.unpack_from("=i", body)[0]
                    raise OSError(-code, os.strerror(-code))
                flow = read_flow(body[4:])
                if flow:
                    yield flow


def ended_flows(use) -> None:
    """Call use with every connection when it ends, so that short ones count too. Does not return."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind((0, 0))
        s.setsockopt(270, 1, 3)  # NETLINK_ADD_MEMBERSHIP, NFNLGRP_CONNTRACK_DESTROY
        while True:
            try:
                data = s.recv(1 << 18)
            except OSError:  # too many at once; the next ones count again
                continue
            for _, body in _messages(data):
                flow = read_flow(body[4:])
                if flow:
                    use(flow)


# --- activity ---


class Activity:
    """Adds up what the devices of the chosen networks exchange with the internet, per hour and site."""

    def __init__(self, clock=time.time):
        self._clock, self._mutex = clock, threading.Lock()
        self.networks: list[ipaddress.IPv4Network] = []
        self._names, self._any, self._seen, self._sums = collections.OrderedDict(), collections.OrderedDict(), {}, {}
        self._speeds, self._counted = {}, None
        self.other_names: dict[str, str] = {}  # {IPv6 address: IPv4 address} of the same device

    def watch(self, networks) -> None:
        with self._mutex:
            self.networks = [ipaddress.IPv4Network(network) for network in networks]
            if not networks:
                self._names.clear()
                self._any.clear()
                self._seen.clear()

    def _watched(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in network for network in self.networks)

    def learn(self, device: str, name: str, address: str) -> None:
        """The device asked for this name and got this address."""
        with self._mutex:
            if not self.networks:
                return
            for known, key in ((self._names, (device, address)), (self._any, address)):
                known[key] = site_of(name.lower())
                known.move_to_end(key)
                if len(known) > MOST_NAMES:
                    known.popitem(last=False)

    def _add(self, flow: Flow) -> None:
        up0, down0 = self._seen.get(flow.key, (0, 0))
        up, down = (now - before if now >= before else now for now, before in ((flow.up, up0), (flow.down, down0)))
        source, to = self.other_names.get(flow.source, flow.source), ipaddress.ip_address(flow.destination)
        # The firewall itself answers every DNS lookup, whatever address it was sent to.
        if not up and not down or flow.port == 53 or not to.is_global or to.is_multicast or not self._watched(source):
            return
        site = self._names.get((source, flow.destination)) or self._any.get(flow.destination, UNKNOWN)
        total = self._sums.setdefault((int(self._clock()) // 3600 * 3600, source, site), [0, 0])
        total[0] += down
        total[1] += up
        speed = self._speeds.setdefault(source, [0, 0])
        speed[0] += down
        speed[1] += up

    def speeds(self, clock: float) -> dict[str, list[int]]:
        """{device: bits per second down and up} since the last call. The first call only starts the count."""
        with self._mutex:
            before, self._counted = self._counted, clock
            found, self._speeds = self._speeds, {}
        if before is None or clock <= before:
            return {}
        return {device: [round(value * 8 / (clock - before)) for value in total] for device, total in found.items()}

    def count(self, flows) -> None:
        """Every connection that is open now. Forgets the ones that are gone."""
        with self._mutex:
            seen = {}
            for flow in flows:
                self._add(flow)
                if len(seen) < MOST_FLOWS:
                    seen[flow.key] = (flow.up, flow.down)
            self._seen = seen

    def ended(self, flow: Flow) -> None:
        with self._mutex:
            if self.networks:
                self._add(flow)
                self._seen[flow.key] = (flow.up, flow.down)  # a count that runs at this moment may still hold it

    def take(self) -> list[tuple]:
        """What was added since the last time, as (hour, device, site, down, up)."""
        with self._mutex:
            rows = [(*key, *total) for key, total in self._sums.items()]
            self._sums = {}
            return rows


# --- the database ---

_SCHEMA = """
create table if not exists minutes (t integer primary key, down integer, up integer, latency real, sent integer, lost integer, connections integer);
create table if not exists tens (t integer primary key, down integer, up integer, latency real, sent integer, lost integer, connections integer);
create table if not exists minutes_health (t integer primary key, cpu real, memory real, heat real);
create table if not exists tens_health (t integer primary key, cpu real, memory real, heat real);
create table if not exists events (t integer, kind text, detail text);
create table if not exists known (mac text primary key, t integer);
create table if not exists days (day text primary key, down integer, up integer);
create table if not exists activity (hour integer, device text, site text, down integer, up integer, primary key (hour, device, site)) without rowid;
"""


class Database:
    """Written by the monitor only."""

    def __init__(self, folder: Path):
        old = os.umask(0o027)  # the web app reads it through its group
        try:
            self._db = sqlite3.connect(folder / "monitor.db")
            self._db.executescript("pragma secure_delete=on;" + _SCHEMA + blocked.SCHEMA)
        finally:
            os.umask(old)

    def minute(self, t: int, down: int, up: int, latency: float | None, sent: int, lost: int, connections: int) -> None:
        with self._db as db:
            db.execute("insert or replace into minutes values (?, ?, ?, ?, ?, ?, ?)", (t, down, up, latency, sent, lost, connections))
            ten = t // 600 * 600
            db.execute("insert or replace into tens select ?, sum(down), sum(up), avg(latency), sum(sent), sum(lost), max(connections) from minutes where t >= ? and t < ?", (ten, ten, ten + 600))
            day = time.strftime("%Y-%m-%d", time.localtime(t))
            db.execute("insert into days values (?, ?, ?) on conflict (day) do update set down = down + excluded.down, up = up + excluded.up", (day, down, up))
            for table, seconds in KEEP.items():
                db.execute(f"delete from {table} where t < ?", (t - seconds,))  # noqa: S608  (names from KEEP)

    def health(self, t: int, cpu: float | None, memory: float | None, heat: float | None) -> None:
        with self._db as db:
            db.execute("insert or replace into minutes_health values (?, ?, ?, ?)", (t, cpu, memory, heat))
            ten = t // 600 * 600
            db.execute("insert or replace into tens_health select ?, avg(cpu), avg(memory), max(heat) from minutes_health where t >= ? and t < ?", (ten, ten, ten + 600))
            for table, seconds in KEEP.items():
                db.execute(f"delete from {table}_health where t < ?", (t - seconds,))  # noqa: S608  (names from KEEP)

    def event(self, now: float, kind: str, detail: str = "") -> None:
        with self._db as db:
            db.execute("insert into events values (?, ?, ?)", (int(now), kind, detail))
            db.execute("delete from events where t < ?", (now - EVENT_DAYS * 86400,))
            db.execute("delete from events where rowid not in (select rowid from events order by rowid desc limit ?)", (MOST_EVENTS,))

    def devices(self, now: float, found) -> None:
        """Note (hardware address, address, port) of devices that were never here before. The first time, all are known."""
        known = {mac for (mac,) in self._db.execute("select mac from known")}
        new = {device[0]: device for device in found if device[0] not in known}
        with self._db as db:
            db.executemany("insert or ignore into known values (?, ?)", [(mac, int(now)) for mac in new])
        for device in new.values() if known else ():
            self.event(now, "new_device", json.dumps(device))

    def activity(self, rows, now: float, days: int) -> None:
        with self._db as db:
            db.executemany("insert into activity values (?, ?, ?, ?, ?) on conflict do update set down = down + excluded.down, up = up + excluded.up", rows)
            db.execute("delete from activity where hour < ?", (int(now) // 3600 * 3600 - days * 86400,))


    def blocked(self, rows, now: float, days: int | None) -> None:
        blocked.save(self._db, rows, now, days)


RANGES = {"hour": ("minutes", 3600, 60), "day": ("minutes", 86400, 300), "week": ("tens", 7 * 86400, 3600), "month": ("tens", 30 * 86400, 4 * 3600)}


class Reader:
    """For the web app, which can only read."""

    def __init__(self, folder: Path = FOLDER, run: Path = RUN, clock=time.time):
        self._folder, self._run, self._clock = folder, run, clock

    def _ask(self, query: str, *values) -> list:
        try:
            with contextlib.closing(sqlite3.connect(f"file:{self._folder / 'monitor.db'}?mode=ro", uri=True, timeout=2)) as db:
                return db.execute(query, values).fetchall()
        except sqlite3.Error:
            return []  # the monitor is starting, or it is off

    def live(self) -> dict | None:
        try:
            found = json.loads((self._run / "live.json").read_text(encoding="utf-8"))
            return found if self._clock() - found["time"] < 30 else None
        except (OSError, ValueError, KeyError):
            return None

    def _speeds(self) -> dict:
        """The speed of each device now, if its activity is recorded."""
        try:
            found = json.loads((self._run / "devices.json").read_text(encoding="utf-8"))
            return found["speeds"] if self._clock() - found["time"] < 30 else {}
        except (OSError, ValueError, KeyError):
            return {}

    def events(self) -> list:
        return [{"time": t, "kind": kind, "detail": detail} for t, kind, detail in self._ask("select t, kind, detail from events order by rowid desc limit 300")]

    def series(self, name: str) -> dict:
        """The internet connection over time: [start, down, up, latency, sent, lost, connections] for each step."""
        table, seconds, step = RANGES[name]
        now = int(self._clock())
        rows = self._ask(f"select t / ? * ?, sum(down), sum(up), avg(latency), sum(sent), sum(lost), max(connections) from {table} where t >= ? group by 1 order by 1",  # noqa: S608
                         step, step, (now - seconds) // step * step)
        health = {t: rest for t, *rest in self._ask(f"select t / ? * ?, avg(cpu), avg(memory), max(heat) from {table}_health where t >= ? group by 1", step, step, (now - seconds) // step * step)}  # noqa: S608
        rows = [[*row, *health.get(row[0], (None, None, None))] for row in rows]
        month = self._ask("select sum(down), sum(up) from days where day like ?", time.strftime("%Y-%m-", time.localtime(now)) + "%")
        return {"step": step, "from": (now - seconds) // step * step, "to": now, "rows": rows, "month": month[0] if month and month[0][0] is not None else [0, 0]}

    def blocked(self, hours: int) -> list[dict]:
        rows = self._ask("select t, last, device, name, address, port, why, times from blocked where last >= ? order by last desc limit 5000", self._clock() - hours * 3600)
        return [dict(zip(("time", "last", "device", "name", "address", "port", "why", "times"), row, strict=True)) for row in rows]

    def activity(self, hours: int, device: str | None = None) -> dict:
        """Who used what: the devices, or the sites of one device by hour."""
        since = int(self._clock()) // 3600 * 3600 - (hours - 1) * 3600
        where, values = ("hour >= ? and device = ?", (since, device)) if device else ("hour >= ?", (since,))
        hours_all = self._ask(f"select hour, sum(down), sum(up) from activity where {where} group by hour order by hour", *values)  # noqa: S608
        rows = self._ask(f"select site, device, sum(down), sum(up), max(hour) from activity where {where} group by site, device", *values)  # noqa: S608
        sites, apps, devices = {}, {}, {}
        for site, who, down, up, last in rows:
            for table, key in ((sites, site), (devices, who), (apps, app_of(site))):
                if key is not None:
                    total = table.setdefault(key, [0, 0, collections.Counter(), 0])
                    total[0] += down
                    total[1] += up
                    total[2][who] += down + up
                    total[3] = max(total[3], last)

        def largest(table):
            return [[key, down, up, len(who), last, *who.most_common(1)[0]] for key, (down, up, who, last) in sorted(table.items(), key=lambda item: -item[1][0] - item[1][1])]

        found = {"sites": largest(sites)[:200], "apps": largest(apps), "devices": largest(devices)[:200], "from": since, "to": int(self._clock()), "by_hour": hours_all, "now": self._speeds()}
        if device:
            found["hours"] = self._ask("select hour, site, down, up from activity where hour >= ? and device = ? order by hour desc, down + up desc limit 1000", since, device)
        return found


def near(internet: set[str]) -> list[tuple[str, str, str]]:
    """The devices in our own networks that answer now, as (hardware address, address, port)."""
    try:
        done = subprocess.run(["ip", "-j", "-4", "neigh", "show", "nud", "reachable"], text=True, capture_output=True, timeout=10, check=True)  # noqa: S607
        return [(item["lladdr"], item["dst"], item["dev"]) for item in json.loads(done.stdout or "[]") if "lladdr" in item and item["dev"] not in internet]
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        log.warning("could not list the devices: %s", error)
        return []


# --- the machine itself ---

HOT, COOL = 90, 80  # degrees Celsius


class Health:
    """How busy the machine is: processor and memory in percent, and the highest temperature."""

    def __init__(self, proc: Path = Path("/proc"), sensors: Path = Path("/sys/class")):
        self._proc, self._sensors, self._last, self._hot = proc, sensors, None, False

    def _processor(self) -> float | None:
        try:
            numbers = [int(word) for word in (self._proc / "stat").read_text(encoding="ascii").split("\n", 1)[0].split()[1:9]]
        except (OSError, ValueError):
            return None
        idle, total = numbers[3] + numbers[4], sum(numbers)
        last, self._last = self._last, (idle, total)
        return None if last is None or total <= last[1] else round(100 * (1 - (idle - last[0]) / (total - last[1])), 1)

    def _memory(self) -> float | None:
        try:
            found = dict(re.findall(r"^(MemTotal|MemAvailable): +([0-9]+)", (self._proc / "meminfo").read_text(encoding="ascii"), re.M))
            return round(100 * (1 - int(found["MemAvailable"]) / int(found["MemTotal"])), 1)
        except (OSError, KeyError, ZeroDivisionError):
            return None

    def _heat(self) -> float | None:
        found = []
        for path in [*self._sensors.glob("thermal/thermal_zone*/temp"), *self._sensors.glob("hwmon/hwmon*/temp*_input")]:
            with contextlib.suppress(OSError, ValueError):
                found.append(int(path.read_text(encoding="ascii")) / 1000)
        found = [heat for heat in found if 0 < heat < 150]  # some sensors are not connected
        return max(found, default=None)

    def take(self) -> tuple[float | None, float | None, float | None]:
        return self._processor(), self._memory(), self._heat()

    def too_hot(self, heat: float | None) -> str | None:
        """What to tell, once each time it gets too hot."""
        if heat is not None and heat >= HOT and not self._hot:
            self._hot = True
            return f"{heat:.0f} degrees Celsius"
        if heat is not None and heat < COOL:
            self._hot = False
        return None


def same_devices() -> dict[str, str]:
    """{IPv6 address: IPv4 address} for the devices that have both."""
    try:
        found = [(item["lladdr"], item["dev"], item["dst"]) for item in json.loads(subprocess.run(["ip", "-j", "neigh"], text=True, capture_output=True, timeout=10, check=True).stdout or "[]") if "lladdr" in item]  # noqa: S607
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return {}
    first = {(mac, port): address for mac, port, address in found if ":" not in address}
    return {address: first[mac, port] for mac, port, address in found if ":" in address and (mac, port) in first}


# --- the service ---


class Ways:
    """Which internet connections work. One lost answer changes nothing."""

    def __init__(self):
        self.works, self._rounds = {}, {}

    def round(self, port: str, answered: bool) -> bool | None:
        """Add a result. Return whether the port works, if that changed just now."""
        same = self._rounds.get(port, 0)
        self._rounds[port] = (max(same, 0) + 1) if answered else (min(same, 0) - 1)
        if port not in self.works:
            self.works[port] = answered
        elif answered != self.works[port] and abs(self._rounds[port]) >= ROUNDS:
            self.works[port] = answered
            return answered
        return None


def watch_ways(settings: str, run: Path, changed) -> None:
    ways, number = Ways(), 0
    while True:
        number += 1
        try:
            ports = json.loads(Path(settings).read_text(encoding="utf-8"))["ports"]
        except (OSError, ValueError, KeyError):
            ways = Ways()
            with contextlib.suppress(OSError):
                (run / "wan.json").unlink(missing_ok=True)
            time.sleep(PROBE_SECONDS)
            continue
        for port in ports:
            try:
                answered = bool(ping(list(PROBES), number, 1, port))
            except OSError:
                answered = False  # the port is not there
            now = ways.round(port, answered)
            if now is not None:
                changed.append(("way_back" if now else "way_gone", port))
        with contextlib.suppress(OSError):
            write_file(run / "wan.json", json.dumps({"time": time.time(), "ports": {port: ways.works[port] for port in ports}}), 0o640)
        time.sleep(PROBE_SECONDS)


class _Pinger(threading.Thread):
    """Asks the well-known sites every few seconds."""

    def __init__(self):
        super().__init__(daemon=True)
        self._mutex, self._results, self.last, self._found, self._resolved = threading.Lock(), [], {}, {}, 0.0

    def _addresses(self) -> dict[str, str]:
        if time.monotonic() - self._resolved > 600 or len(self._found) < len(SITES):
            for name, host in SITES.items():
                with contextlib.suppress(OSError):
                    self._found[name] = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
            self._resolved = time.monotonic()
        return dict(self._found)

    def run(self):
        number = 0
        while True:
            start = time.monotonic()
            number += 1
            try:
                sites = self._addresses()
                answers = ping(list(sites.values()), number)
                result = {name: answers.get(address) for name, address in sites.items()} or dict.fromkeys(SITES)
                with self._mutex:
                    self._results.append(result)
                    self.last = {**dict.fromkeys(SITES), **result}
            except OSError as error:
                log.warning("could not measure the response time: %s", error)
            time.sleep(max(1, PING_SECONDS - (time.monotonic() - start)))

    def take(self) -> tuple[float | None, int, int]:
        with self._mutex:
            results, self._results = self._results, []
        return summary(results)


def summary(results: list[dict]) -> tuple[float | None, int, int]:
    """Average milliseconds, questions and lost ones. A site that never answers while others do has another reason than our connection."""
    answered = {name for result in results for name, ms in result.items() if ms is not None}
    values = [ms for result in results for name, ms in result.items() if name in answered or not answered]
    times = [ms for ms in values if ms is not None]
    return (sum(times) / len(times) if times else None), len(values), len(values) - len(times)


def _listen_names(activity: Activity, records: Blocked, run: Path) -> None:
    path = run / "names.sock"
    path.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(str(path))
        while True:
            with contextlib.suppress(ValueError, TypeError, AttributeError):
                device, name, address, *by = json.loads(s.recv(4096))
                if by:
                    records.name(device, name, by[0])
                else:
                    activity.learn(device, name, address)
                    records.learn(device, name, address)


def serve(settings: str, places: str | None = None, failover: str | None = None, refused: str | None = None, wanted: str | None = None, folder: Path = FOLDER, run: Path = RUN) -> None:
    database, activity, pinger = Database(folder), Activity(), _Pinger()
    pinger.start()
    if places:
        threading.Thread(target=countries.keep_current, args=(places, folder / "countries"), daemon=True).start()
    if wanted:
        threading.Thread(target=lists.keep_current, args=(wanted, folder / "lists"), daemon=True).start()
    changed = collections.deque(maxlen=100)
    if failover:
        threading.Thread(target=watch_ways, args=(failover, run, changed), daemon=True).start()
    records = Blocked()
    if refused:
        threading.Thread(target=blocked.follow, args=(records, refused), daemon=True).start()
    threading.Thread(target=_listen_names, args=(activity, records, run), daemon=True).start()
    threading.Thread(target=ended_flows, args=(activity.ended,), daemon=True).start()
    speeds, days, stamp = collections.deque(maxlen=SAMPLES), 7, None
    last, last_time, next_count, gone = None, 0.0, 0.0, None
    minute, down, up, machine = int(time.time()) // 60 * 60, 0, 0, Health()
    machine.take()
    while True:
        now, clock = time.time(), time.monotonic()
        # Read again when the admin changed it.
        try:
            found = os.stat(settings).st_mtime_ns
        except FileNotFoundError:
            found = None
        if found != stamp:
            stamp, chosen = found, {"networks": [], "days": days}
            if found is not None:
                with contextlib.suppress(OSError, ValueError):
                    chosen = json.loads(Path(settings).read_text(encoding="utf-8"))
            activity.watch(chosen["networks"])
            days = chosen["days"]
        routes = _read("/proc/net/route")
        ports = internet_ports(routes)
        total = (ports, *port_bytes(_read("/proc/net/dev"), ports))
        if last and last[0] == ports and clock > last_time:
            more = [max(0, new - old) for new, old in zip(total[1:], last[1:], strict=True)]
            down, up = down + more[0], up + more[1]
            speeds.append([round(value * 8 / (clock - last_time)) for value in more])
        last, last_time = total, clock
        connections = int(_read("/proc/sys/net/netfilter/nf_conntrack_count") or 0)
        if activity.networks and clock >= next_count:
            next_count = clock + COUNT_SECONDS
            try:
                activity.other_names = same_devices() if Path("/proc/net/if_inet6").exists() else {}
                activity.count(list(open_flows()))
                write_file(run / "devices.json", json.dumps({"time": now, "speeds": activity.speeds(clock)}), 0o640)
            except OSError as error:
                log.warning("could not read the connections: %s", error)
        try:
            if now >= minute + 60 or now < minute:
                latency, sent, lost = pinger.take()
                database.minute(minute, down, up, latency, sent, lost, connections)
                busy = machine.take()
                database.health(minute, *busy)
                if hot := machine.too_hot(busy[2]):
                    database.event(now, "hot", hot)
                if sent and (lost == sent) != (gone is not None):
                    database.event(now, "internet_back", str(round(now - gone))) if gone else database.event(now, "internet_gone")
                    gone = None if gone else now
                database.devices(now, near(ports))
                while changed:
                    database.event(now, *changed.popleft())
                database.activity(activity.take(), now, days)
                database.blocked(records.take(), now, records.days)
                minute, down, up = int(now) // 60 * 60, 0, 0
        except sqlite3.Error as error:
            log.warning("could not save the measurements: %s", error)
        write_file(run / "live.json", json.dumps({"time": now, "ports": sorted(ports), "through": port_in_use(routes), "speeds": list(speeds), "seconds": LIVE_SECONDS,
                                                  "sites": pinger.last, "connections": connections}), 0o640)
        time.sleep(max(0.5, LIVE_SECONDS - (time.monotonic() - clock)))
