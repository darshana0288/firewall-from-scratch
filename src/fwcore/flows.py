"""Sends a record of every connection to another machine (NetFlow 9 or IPFIX), for programs such as ntopng or Grafana.

The kernel counts each connection and says when it ends, so nothing has to look at the packets, and the numbers are
exact. A connection that stays open is reported every minute. Each direction is a record of its own, as the programs
expect, with the real address of the device and not the one that the internet sees.
"""
import collections
import ipaddress
import json
import logging
import select
import signal
import socket
import struct
import threading
import time
from pathlib import Path

from .model import IKE_INTERFACE, OPENVPN_INTERFACE, VPN_INTERFACE, Config
from .monitor import _attributes, _messages

FLOWS_FILE = "flows.json"
EVERY, WAIT, MOST = 60, 5, 1400  # seconds between reports of open ones, seconds until ended ones are sent, bytes in a packet
log = logging.getLogger("fwcore")

Record = collections.namedtuple("Record", "source destination source_port port protocol packets bytes start end")
_IPV4, _IPV6 = 256, 257  # the numbers of our two templates


def render(config: Config) -> dict[str, str]:
    chosen = config.flow_export
    if not chosen:
        return {}
    ports = {name: item.address for name, item in config.interface_addresses.items() if item.address}
    if config.vpn:
        ports[VPN_INTERFACE] = config.vpn.address
    if config.openvpn:
        ports[OPENVPN_INTERFACE] = config.openvpn.address
    if config.ike:
        ports[IKE_INTERFACE] = config.ike.address
    return {FLOWS_FILE: json.dumps({"server": str(chosen.server), "port": chosen.port, "kind": chosen.kind, "networks": [str(ports[name].network) for name in chosen.networks]}, indent=2) + "\n"}


# --- what the kernel says ---

Connection = collections.namedtuple("Connection", "key client server client_port port protocol up down start")


def read(data: bytes) -> Connection | None:
    """One connection: the two ends as they are, and (packets, bytes) of each direction."""
    top = _attributes(data)
    if not {1, 2, 9, 10} <= top.keys():
        return None
    ends = []
    for kind in (1, 2):  # the first packet, and the answer. The sender of the answer is the real server, also behind a port forward
        way = _attributes(top[kind])
        ip, about = _attributes(way.get(1, b"")), _attributes(way.get(2, b""))
        ends.append((ip.get(1) or ip.get(3), int.from_bytes(about.get(2, b""), "big"), int.from_bytes(about.get(1, b""), "big")))
    (client, client_port, protocol), (server, port, _) = ends
    if not client or not server:
        return None
    up, down = (tuple(int.from_bytes(_attributes(top[kind]).get(part, b""), "big") for part in (1, 2)) for kind in (9, 10))
    start = int.from_bytes(_attributes(top.get(20, b"")).get(1, b""), "big") / 1e9
    return Connection((top.get(12, b""), top[1]), client, server, client_port, port, protocol, up, down, start)


class Counted:
    """Makes records from what the kernel says, each time only with what is new."""

    def __init__(self, networks: list[str]):
        self._networks = [ipaddress.ip_network(network) for network in networks]
        self._seen: dict[tuple, tuple] = {}  # {connection: (up, down, until when it was reported)}

    def _is_ours(self, connection: Connection) -> bool:
        return any(ipaddress.ip_address(end) in network for end in (connection.client, connection.server) if len(end) == 4 for network in self._networks)

    def records(self, connection: Connection, now: float, ended: bool = False) -> list[Record]:
        if not self._is_ours(connection):
            return []
        before = self._seen.pop(connection.key, None)
        up, down, start = before or ((0, 0), (0, 0), min(connection.start or now, now))
        if not ended:
            self._seen[connection.key] = (connection.up, connection.down, now)
        found = []
        for (source, source_port, destination, port), new, old in (((connection.client, connection.client_port, connection.server, connection.port), connection.up, up),
                                                                   ((connection.server, connection.port, connection.client, connection.client_port), connection.down, down)):
            packets, size = new[0] - old[0], new[1] - old[1]
            if packets > 0 and size > 0:
                found.append(Record(source, destination, source_port, port, connection.protocol, packets, size, start, now))
        return found

    def forget(self, open_now: set) -> None:
        """Some ends can be missed when very much happens at once."""
        for key in self._seen.keys() - open_now:
            del self._seen[key]


# --- the packets for the other machine ---


class Packets:
    def __init__(self, kind: str, started: float):
        self._new, self._started, self._number = kind == "ipfix", started, 0

    def _template(self, number: int, size: int) -> bytes:
        ends = ((8, 4), (12, 4)) if size == 4 else ((27, 16), (28, 16))
        fields = [*ends, (7, 2), (11, 2), (4, 1), (2, 8), (1, 8), *(((152, 8), (153, 8)) if self._new else ((22, 4), (21, 4)))]
        return struct.pack("!HH", number, len(fields)) + b"".join(struct.pack("!HH", *field) for field in fields)

    def _one(self, record: Record) -> bytes:
        body = record.source + record.destination + struct.pack("!HHBQQ", record.source_port, record.port, record.protocol, record.packets, record.bytes)
        if self._new:
            return body + struct.pack("!QQ", int(record.start * 1000), int(record.end * 1000))
        return body + struct.pack("!II", *(max(0, int((when - self._started) * 1000)) & 0xFFFFFFFF for when in (record.start, record.end)))

    def make(self, records: list[Record], now: float):
        """The template goes with every packet, so the other machine understands us at once, whenever it starts."""
        for number, size in ((_IPV4, 4), (_IPV6, 16)):
            data = [self._one(record) for record in records if len(record.source) == size]
            if not data:
                continue
            template = self._template(number, size)
            head = struct.pack("!HH", 2 if self._new else 0, len(template) + 4) + template
            room = (MOST - 24 - len(head)) // len(data[0])
            for at in range(0, len(data), room):
                part = data[at:at + room]
                body = b"".join(part)
                body += bytes(-len(body) % 4)
                sets = head + struct.pack("!HH", number, len(body) + 4) + body
                if self._new:
                    yield struct.pack("!HHIII", 10, 16 + len(sets), int(now), self._number, 1) + sets
                    self._number = (self._number + len(part)) & 0xFFFFFFFF
                else:
                    yield struct.pack("!HHIIII", 9, 1 + len(part), int((now - self._started) * 1000) & 0xFFFFFFFF, int(now), self._number, 1) + sets
                    self._number = (self._number + 1) & 0xFFFFFFFF


def _open_now():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(5)
        s.bind((0, 0))
        s.send(struct.pack("=IHHII", 20, (1 << 8) | 1, 0x301, 1, 0) + bytes(4))
        while True:
            for kind, body in _messages(s.recv(1 << 18)):
                if kind in (2, 3):
                    return
                found = read(body[4:])
                if found:
                    yield found


def follow(chosen: dict, stopping: threading.Event, every: float = EVERY, wait: float = WAIT) -> None:
    # Times count from here; a connection that is older starts at 0. Room for a day keeps them right for most of these.
    counted, packets, waiting = Counted(chosen["networks"]), Packets(chosen["kind"], time.time() - 86400), []
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    news = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
    with out, news:
        news.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        news.bind((0, 0))
        news.setsockopt(270, 1, 3)  # NETLINK_ADD_MEMBERSHIP, NFNLGRP_CONNTRACK_DESTROY
        next_look, next_send, bad = 0.0, time.monotonic() + wait, False
        while not stopping.is_set():
            if select.select([news], [], [], 0.5)[0]:
                try:
                    data = news.recv(1 << 18)
                except OSError:  # too many at once; the next look finds the rest
                    data = b""
                for _, body in _messages(data):
                    found = read(body[4:])
                    waiting += counted.records(found, time.time(), True) if found else []
            clock = time.monotonic()
            if clock >= next_look:
                next_look, now, seen = clock + every, time.time(), set()
                for found in _open_now():
                    seen.add(found.key)
                    waiting += counted.records(found, now)
                counted.forget(seen)
            if clock >= next_send or len(waiting) > 500:
                next_send = clock + wait
                try:
                    for packet in packets.make(waiting, time.time()):
                        out.sendto(packet, (chosen["server"], chosen["port"]))
                    bad = False
                except OSError as error:
                    if not bad:
                        log.warning("records of connections cannot be sent: %s", error)
                    bad = True
                waiting = []


def serve(path: str) -> None:
    stopping = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    log.info("records of connections go to %s:%s", chosen["server"], chosen["port"])
    follow(chosen, stopping)
