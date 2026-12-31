"""The way from devices without IPv4 to servers that have only IPv4 (NAT64 and DNS64).

TAYGA translates the packets, with an interface of its own for each network. A packet goes through the rules twice: as
IPv6 on the way into the translator, where only its network and its hardware address count, and as IPv4 when it comes
out. The compiler gives the interface of the translator the zone of its network, so there it meets the usual rules.

This part also answers the lookups: a name that has only an IPv4 address gets an IPv6 address that leads into the
translator. A device that has IPv4 too hears nothing of this, and goes on as before.
"""
import concurrent.futures
import contextlib
import ipaddress
import json
import logging
import os
import signal
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

from . import ipv6
from .model import FILTER_PORT, NAT64_INTERFACE, NAT64_PORT, WATCH_PORT, Config, merge
from .store import write_file

NAT64_FILE = "nat64.json"
RUN = Path("/run/fwcore-nat64")
PREFIX = ipaddress.IPv6Network("fd6e:a35b:91c4::/48")  # private addresses, picked at random (RFC 4193). The well-known 64:ff9b::/96 must not lead to servers inside, and TAYGA 0.9.2 refuses 64:ff9b:1::/48
POOL = ipaddress.IPv4Network("198.18.0.0/15")  # for tests of network equipment (RFC 2544), so no real network uses it
_POOL_SIZE = 20
A, AAAA, OPT = 1, 28, 41
LONGEST_TTL = 60  # seconds. A device that gets an IPv4 address soon asks again
STILL_IPV4 = 3600  # seconds since the device last proved its IPv4 address
_UDP_SIZE = 1232
log = logging.getLogger("fwcore")


@dataclass(frozen=True)
class Way:
    """One network and its translator."""

    network: str
    interface: str
    prefix: ipaddress.IPv6Network
    pool: ipaddress.IPv4Network

    @property
    def translator(self) -> ipaddress.IPv4Address:
        return self.pool[1]

    @property
    def address(self) -> ipaddress.IPv4Address:
        """Of the interface, so that the page for blocked sites can answer there."""
        return self.pool[2]

    @property
    def devices(self) -> ipaddress.IPv4Network:
        """Each device gets one of these while it is there."""
        return list(self.pool.subnets(1))[1]


def ways(config: Config) -> list[Way]:
    return [Way(name, f"{NAT64_INTERFACE}{number}", ipaddress.IPv6Network((int(PREFIX.network_address) + (number << 32), 96)),
                ipaddress.IPv4Network((int(POOL.network_address) + (number << 32 - _POOL_SIZE), _POOL_SIZE)))
            for number, name in enumerate(ipv6.translated(config))]


def behind(config: Config) -> Config:
    """The settings as the rules for IPv4 need them: what is for a whole network is also for what comes out of its translator."""
    found = {way.network: way for way in ways(config)}
    if not found:
        return config

    def names(chosen) -> tuple[str, ...]:
        return (*chosen, *(way.interface for name, way in found.items() if name in chosen))

    def pools(ranges) -> list:
        return [(int(way.pool[0]), int(way.pool[-1])) for name, way in found.items() if ipv6.covers(config, name, ranges)]

    def wider(ranges) -> tuple:
        return merge((*ranges, *pools(ranges))) if ranges else ()
    guests = [(guest, pool) for guest in config.guests for pool in [guest.addresses, *pools((guest.addresses,))]]
    return replace(
        config, interfaces={**config.interfaces, **{way.interface: config.interfaces[name] for name, way in found.items()}},
        rules=tuple(replace(rule, source=wider(rule.source), destination=wider(rule.destination), from_networks=names(rule.from_networks), to_networks=names(rule.to_networks)) for rule in config.rules),
        guests=tuple(replace(guest, addresses=addresses) for guest, addresses in guests),
        wan_choices=tuple(replace(choice, source=wider(choice.source)) for choice in config.wan_choices),
        priorities=tuple(replace(item, source=wider(item.source)) for item in config.priorities),
        dns_filter=config.dns_filter and replace(config.dns_filter, networks=names(config.dns_filter.networks)))


# --- the settings of a version ---


def netdev() -> str:
    return "[Tun]\nUser=fwcore-nat64\nGroup=fwcore-nat64\n"


def files(config: Config) -> dict[str, tuple[str, str]]:
    """{interface: (how it is made, its addresses)} for systemd-networkd."""
    return {way.interface: (f"[NetDev]\nName={way.interface}\nKind=tun\n\n{netdev()}",
                            f"[Match]\nName={way.interface}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nConfigureWithoutCarrier=yes\nIgnoreCarrierLoss=yes\nAddress={way.address}/32\n"
                            f"\n[Route]\nDestination={way.pool}\nScope=link\n\n[Route]\nDestination={way.prefix}\n") for way in ways(config)}


def render(config: Config) -> dict[str, str]:
    found = ways(config)
    if not found:
        return {}

    def port(name: str) -> int:
        """Who answers the lookups of this network."""
        return FILTER_PORT if config.dns_filter and name in config.dns_filter.networks else WATCH_PORT if name in config.watched else 53
    return {NAT64_FILE: json.dumps([{"network": way.network, "interface": way.interface, "prefix": str(way.prefix), "translator": str(way.translator), "devices": str(way.devices),
                                     "ask": [str(config.interface_addresses[way.network].address.ip), port(way.network)]} for way in found], indent=2) + "\n"}


def tayga(entry: dict) -> str:
    return f"tun-device {entry['interface']}\nipv4-addr {entry['translator']}\nprefix {entry['prefix']}\ndynamic-pool {entry['devices']}\n"


# --- names (RFC 6147) ---


class BadMessage(ValueError):
    pass


def _name(data: bytes, at: int) -> tuple[bytes, int]:
    """(the name without shortcuts, where the next field starts)"""
    found, end, last = b"", None, at
    while True:
        if at >= len(data):
            raise BadMessage("the name does not end")
        size = data[at]
        if size >= 0xC0:
            if at + 2 > len(data):
                raise BadMessage("the name does not end")
            to = int.from_bytes(data[at:at + 2], "big") & 0x3FFF
            end = at + 2 if end is None else end
            if to >= last:  # a shortcut leads back, never forward, so this ends
                raise BadMessage("a name leads to itself")
            at = last = to
            continue
        if size > 63:
            raise BadMessage("an unknown kind of name")
        found += data[at:at + 1 + size]
        at += 1 + size
        if len(found) > 255 or at > len(data):
            raise BadMessage("the name is too long")
        if not size:
            return found, at if end is None else end


@dataclass(frozen=True)
class Record:
    name: bytes
    kind: int
    group: int
    ttl: int
    data: bytes


def read(message: bytes) -> tuple[int, bytes, int, int, list[Record], bool]:
    """(flags, name, kind, end of the question, answers, whether the other side knows long answers)"""
    if len(message) < 12:
        raise BadMessage("too short")
    _, flags, questions, answers, authority, more = struct.unpack_from("!6H", message)
    if questions != 1:
        raise BadMessage("not one question")
    name, at = _name(message, 12)
    if at + 4 > len(message):
        raise BadMessage("too short")
    kind, group = struct.unpack_from("!2H", message, at)
    if group != 1:
        raise BadMessage("not about the internet")
    end = at = at + 4
    found, long = [], False
    for number in range(answers + authority + more):
        owner, at = _name(message, at)
        if at + 10 > len(message):
            raise BadMessage("too short")
        sort, which, ttl, size = struct.unpack_from("!2HIH", message, at)
        at += 10
        if at + size > len(message):
            raise BadMessage("too short")
        long |= sort == OPT
        if number < answers:
            # The names inside can be shortcuts too, and those only fit where they are.
            found.append(Record(owner, sort, which, ttl, _name(message, at)[0] if sort in (5, 39) else message[at:at + size]))
        at += size
    return flags, name, kind, end, found, long


def _ask_for(query: bytes, end: int, kind: int) -> bytes:
    return query[:end - 4] + struct.pack("!H", kind) + query[end - 2:]


def failure(query: bytes) -> bytes:
    """The answer when the name server behind it says nothing."""
    flags, _, _, end, _, _ = read(query)
    return query[:2] + struct.pack("!H4H", 0x8082 | flags & 0x100, 1, 0, 0, 0) + query[12:end]


def answer(query: bytes, ask, prefix: ipaddress.IPv6Network, translate: bool = True) -> bytes:
    """The answer for a device. ask(query) gets the one of the name server behind it."""
    first = ask(query)
    flags, _, kind, end, _, long = read(query)
    if not translate or kind != AAAA or flags & 0xF800 or flags & 0x10:  # who checks signatures itself must see the real answer
        return first
    said, _, _, _, records, _ = read(first)
    if said & 0x20F or any(record.kind == AAAA for record in records):  # an error, cut off, or it has IPv6
        return first
    second = ask(_ask_for(query, end, A))
    said, _, _, _, records, _ = read(second)
    if said & 0x20F:
        return first if said & 0xF else query[:2] + struct.pack("!H4H", 0x8380, 1, 0, 0, 0) + query[12:end]
    made = []
    for record in records:
        if record.kind == A and len(record.data) == 4:
            address = ipaddress.IPv4Address(record.data)
            if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast:  # a blocked name, or nothing that a translator can reach
                continue
            made.append(replace(record, kind=AAAA, data=(int(prefix.network_address) + int(address)).to_bytes(16, "big")))
        elif record.kind in (5, 39):
            made.append(record)
    if not any(record.kind == AAAA for record in made):
        return first
    body = b"".join(record.name + struct.pack("!2HIH", record.kind, record.group, min(record.ttl, LONGEST_TTL), len(record.data)) + record.data for record in made)
    extra = b"\0" + struct.pack("!2HIH", OPT, _UDP_SIZE, 0, 0) if long else b""
    return query[:2] + struct.pack("!H4H", 0x8080 | flags & 0x100, 1, len(made), 0, bool(extra)) + query[12:end] + body + extra


def fit(query: bytes, reply: bytes) -> bytes:
    """An answer for UDP. One that is too long is cut off, and the device asks again over TCP."""
    size = _UDP_SIZE if len(query) >= 12 and int.from_bytes(query[10:12], "big") else 512
    if len(reply) <= size:
        return reply
    end = read(query)[3]
    return reply[:2] + struct.pack("!H4H", int.from_bytes(reply[2:4], "big") | 0x200, 1, 0, 0, 0) + query[12:end]


# --- the service ---


def _exactly(connection, size: int) -> bytes:
    found = b""
    while len(found) < size:
        part = connection.recv(size - len(found))
        if not part:
            raise OSError("the other side closed the connection")
        found += part
    return found


def asker(server: tuple[str, int], tcp: bool):
    def ask(query: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as talk:
            talk.settimeout(5)
            talk.connect(server)
            if tcp:
                talk.sendall(struct.pack("!H", len(query)) + query)
                return _exactly(talk, int.from_bytes(_exactly(talk, 2), "big"))
            talk.send(query)
            while True:
                reply = talk.recv(65535)
                if reply[:2] == query[:2]:
                    return reply
    return ask


class Neighbors:
    """Which devices have IPv4 as well."""

    def __init__(self, look=None, clock=time.monotonic):
        self._look, self._clock, self._mutex, self._until, self._found = look or self._now, clock, threading.Lock(), 0.0, []

    @staticmethod
    def _now() -> list[dict]:
        try:
            return json.loads(subprocess.run(["ip", "-s", "-j", "neigh"], text=True, capture_output=True, timeout=5, check=True).stdout or "[]")
        except (OSError, subprocess.SubprocessError, ValueError):
            return []

    def has_ipv4(self, port: str, address: str) -> bool:
        with self._mutex:
            if self._clock() >= self._until:
                self._found, self._until = [item for item in self._look() if "lladdr" in item], self._clock() + 2
            found = self._found
        macs = {item["lladdr"] for item in found if item.get("dev") == port and item.get("dst") == address}
        return any(item["lladdr"] in macs and item.get("dev") == port and ":" not in item["dst"] and not {"FAILED", "INCOMPLETE"} & set(item.get("state", [])) and item.get("confirmed", 0) < STILL_IPV4 for item in found)


class Names:
    """Answers the lookups of one network."""

    def __init__(self, entry: dict, neighbors: Neighbors, port: int = NAT64_PORT):
        self._port, self._prefix, self._server, self._neighbors = entry["network"], ipaddress.IPv6Network(entry["prefix"]), tuple(entry["ask"]), neighbors
        self._workers, self._room = concurrent.futures.ThreadPoolExecutor(32), threading.BoundedSemaphore(256)
        self._sockets = []
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            listener = socket.socket(socket.AF_INET6, kind)
            self._sockets.append(listener)
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, entry["network"].encode())
            if kind == socket.SOCK_DGRAM:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            listener.bind(("::", port))
        self._sockets[1].listen(32)

    def start(self) -> None:
        for work, listener in zip((self._udp, self._tcp), self._sockets, strict=True):
            threading.Thread(target=work, args=(listener,), daemon=True).start()

    def _reply(self, query: bytes, client: str, tcp: bool) -> bytes:
        try:
            return answer(query, asker(self._server, tcp), self._prefix, not self._neighbors.has_ipv4(self._port, client.partition("%")[0]))
        except BadMessage:
            return b""
        except OSError:
            with contextlib.suppress(BadMessage):
                return failure(query)
            return b""

    def _work(self, job, *arguments) -> bool:
        if not self._room.acquire(blocking=False):
            return False

        def do() -> None:
            try:
                job(*arguments)
            except OSError:
                pass
            except Exception:
                log.exception("a lookup failed")
            finally:
                self._room.release()
        self._workers.submit(do)
        return True

    def _udp(self, listener) -> None:
        while True:
            try:
                query, extra, _, client = listener.recvmsg(4096, socket.CMSG_SPACE(20))
            except OSError:
                time.sleep(0.1)  # for example when the port went away
                continue
            self._work(self._one, listener, query, extra, client)

    def _one(self, listener, query: bytes, extra, client) -> None:
        reply = self._reply(query, client[0], False)
        if reply:
            # The answer must come from the address that was asked.
            listener.sendmsg([fit(query, reply)], [(level, kind, data) for level, kind, data in extra if (level, kind) == (socket.IPPROTO_IPV6, socket.IPV6_PKTINFO)], 0, client)

    def _tcp(self, listener) -> None:
        while True:
            try:
                connection, client = listener.accept()
            except OSError:
                time.sleep(0.1)
                continue
            connection.settimeout(10)
            if not self._work(self._talk, connection, client):
                connection.close()

    def _talk(self, connection, client) -> None:
        with connection:
            for _ in range(20):
                query = _exactly(connection, int.from_bytes(_exactly(connection, 2), "big"))
                reply = self._reply(query, client[0], True)
                if not reply:
                    return
                connection.sendall(struct.pack("!H", len(reply)) + reply)


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    entries, stopping, programs, neighbors = json.loads(Path(path).read_text(encoding="utf-8")), threading.Event(), [], Neighbors()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    try:
        for entry in entries:
            end = time.monotonic() + 20
            while not all(os.path.exists(f"/sys/class/net/{name}") for name in (entry["network"], entry["interface"])) and time.monotonic() < end and not stopping.is_set():
                time.sleep(0.2)
            file = RUN / f"{entry['interface']}.conf"
            write_file(file, tayga(entry), 0o600)
            programs.append(subprocess.Popen(["tayga", "--nodetach", "--config", str(file)], stdin=subprocess.DEVNULL))
            Names(entry, neighbors).start()
        log.info("IPv4 servers for devices without IPv4: %s", ", ".join(entry["network"] for entry in entries))
        while not stopping.wait(1):
            if any(program.poll() is not None for program in programs):
                raise SystemExit("the translator stopped")
    finally:
        for program in programs:
            program.terminate()
        for program in programs:
            with contextlib.suppress(subprocess.TimeoutExpired):
                program.wait(5)
