"""Two small services for the inside networks: the time (NTP), and finding printers, speakers and TVs in another network (mDNS).

It runs without root. nftables lets only the chosen networks in.
"""
import contextlib
import ctypes
import json
import logging
import select
import socket
import struct
import threading
import time
from pathlib import Path

from .model import OPENVPN_INTERFACE, VPN_INTERFACE, Config

LOCAL_FILE = "local.json"
MDNS, MDNS_PORT = "224.0.0.251", 5353
_SINCE_1900 = 2_208_988_800
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing when no network uses this."""
    if not config.time_networks and not config.mdns_networks:
        return {}
    return {LOCAL_FILE: json.dumps({"time": bool(config.time_networks), "mdns": [name for name in config.mdns_networks if name not in (VPN_INTERFACE, OPENVPN_INTERFACE)]}) + "\n"}


# --- the time ---


def clock_is_right() -> bool:
    """Whether something keeps the clock of this machine right (adjtimex says so)."""
    data = ctypes.create_string_buffer(512)  # struct timex with modes = 0: only read
    return ctypes.CDLL(None, use_errno=True).adjtimex(data) not in (-1, 5)  # TIME_ERROR


def _stamp(moment: float) -> bytes:
    whole = int(moment)
    return struct.pack("!II", (whole + _SINCE_1900) & 0xFFFFFFFF, int((moment - whole) * 2**32) & 0xFFFFFFFF)


def tell_time(question: bytes, received: float, now, right: bool) -> bytes | None:
    """The answer to an NTP question (RFC 5905), or None if it is not one."""
    if len(question) < 48 or question[0] & 7 != 3 or not 1 <= question[0] >> 3 & 7 <= 4:
        return None
    version = question[0] >> 3 & 7
    # A clock that nobody keeps right says so, and devices then ask somebody else.
    head = struct.pack("!BBbbII4s", (0 if right else 3) << 6 | version << 3 | 4, 3 if right else 16, 6, -20, 1 << 10, 1 << 10, b"\x7f\x7f\x01\x01" if right else b"INIT")
    return head + _stamp(received) + question[40:48] + _stamp(received) + _stamp(now())


def _serve_time() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 123))  # noqa: S104  (nftables lets only the chosen networks in)
        right, looked = clock_is_right(), time.monotonic()
        while True:
            question, sender = s.recvfrom(1024)
            received = time.time()
            if time.monotonic() - looked > 60:
                right, looked = clock_is_right(), time.monotonic()
            answer = tell_time(question, received, time.time, right)
            if answer:
                with contextlib.suppress(OSError):
                    s.sendto(answer, sender)


# --- announcements of devices ---


def for_everyone(data: bytes) -> bytes | None:
    """The same message, but an answer to it goes to the whole network and not only to us. None if this is no DNS message."""
    if len(data) < 12:
        return None
    if data[2] & 0x80:
        return data  # an answer
    changed, at = bytearray(data), 12
    for _ in range(int.from_bytes(data[4:6], "big")):
        while at < len(data) and data[at]:
            if data[at] >= 0xC0:
                at += 1
                break
            at += data[at] + 1
        if at + 5 > len(data):
            return None
        changed[at + 3] &= 0x7F
        at += 5
    return bytes(changed)


class Reflector:
    """Repeats what devices announce in one network in the others."""

    def __init__(self, ports):
        self._ports, self._sockets = tuple(ports), {}

    def _open(self, port: str) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            number = socket.if_nametoindex(port)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, port.encode())
            s.bind((MDNS, MDNS_PORT))
            membership = struct.pack("4s4si", socket.inet_aton(MDNS), b"\0" * 4, number)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, membership)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)  # devices ignore others
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)  # or we would repeat ourselves
        except OSError:
            s.close()
            raise
        return s

    def look(self) -> None:
        """Open the ports that are there now. A VLAN can go and come back."""
        for port in self._ports:
            try:
                number = socket.if_nametoindex(port)
            except OSError:
                number = None
            old = self._sockets.get(port)
            if old and old[1] != number:
                old[0].close()
                del self._sockets[port]
            if number and port not in self._sockets:
                try:
                    self._sockets[port] = self._open(port), number
                except OSError as error:
                    log.warning("cannot listen for devices on %s yet: %s", port, error)

    def once(self, wait: float) -> None:
        """Repeat what arrives within this time."""
        by_socket = {s: port for port, (s, _) in self._sockets.items()}
        if not by_socket:
            time.sleep(wait)
            return
        for s in select.select(list(by_socket), [], [], wait)[0]:
            try:
                data, sender = s.recvfrom(9000)
            except OSError:
                continue
            if sender[1] != MDNS_PORT:
                continue  # a single question of an app; only its own network can answer that
            data = for_everyone(data)
            for port, (other, _) in self._sockets.items() if data else ():
                if port != by_socket[s]:
                    with contextlib.suppress(OSError):
                        other.sendto(data, (MDNS, MDNS_PORT))

    def close(self) -> None:
        for s, _ in self._sockets.values():
            s.close()
        self._sockets = {}


def serve(settings: str) -> None:
    chosen = json.loads(Path(settings).read_text(encoding="utf-8"))
    if chosen["time"]:
        threading.Thread(target=_serve_time, daemon=True).start()
    reflector, looked = Reflector(chosen["mdns"]), 0.0
    while True:
        if not looked or time.monotonic() - looked > 5:
            reflector.look()
            looked = time.monotonic()
        reflector.once(5)
