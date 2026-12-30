"""Tells switches and access points which VLAN each device belongs in (RADIUS, RFC 2865 and 3580).

Before a switch lets a device in, it asks here with the hardware address of the device ("MAC authentication"). The answer
names the VLAN, and the switch puts the device there. This service only knows hardware addresses: it checks no passwords
of people, and it is no server for WiFi with user names.

A hardware address can be faked, on this firewall as on any other. That is a limit of the method.
"""
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import time
from pathlib import Path

from .filter import tell_systemd
from .model import VLAN_PORT, Config

VLANS_FILE = "vlans.json"
VLANS_KEY = "/etc/fwcore/vlans.key"  # the secrets come from it, so they are not in versions and backups
ASKED = "/run/fwcore-vlans/asked.json"
MOST_DEVICES = 1000
log = logging.getLogger("fwcore")

REQUEST, ACCEPT, REJECT, CHALLENGE, STATUS = 1, 2, 3, 11, 12
_USER, _PASSWORD, _STATE, _CALLING, _PROXY, _TUNNEL, _MEDIUM, _EAP, _SIGNATURE, _GROUP = 1, 2, 24, 31, 33, 64, 65, 79, 80, 81


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing when no switch asks."""
    if not config.switches:
        return {}
    chosen = {
        "switches": {str(s.address): {"name": s.name, "unsigned": s.unsigned} for s in config.switches},
        "devices": {p.mac: p.vlan.number if p.by_switch else None for p in config.placed},
        "refuse_others": config.refuse_others,
    }
    return {VLANS_FILE: json.dumps(chosen, indent=2) + "\n"}


def secret(key: str, address: str) -> str:
    """The secret that this firewall shares with one switch."""
    return base64.b32encode(hmac.digest(key.encode(), f"switch {ipaddress.IPv4Address(address)}".encode(), "sha256")).decode()[:26].lower()


def plain_mac(text: str) -> str | None:
    """The hardware address in the way we write it. Every maker writes it differently."""
    digits = re.sub(r"[-:. ]", "", text).lower()
    return ":".join(re.findall("..", digits)) if re.fullmatch(r"[0-9a-f]{12}", digits) else None


class Unanswered(ValueError):
    """The question gets no answer. The message says why, for the admin."""


def _read(packet: bytes) -> dict[int, list[bytes]]:
    """{number of the attribute: values}."""
    if len(packet) < 20 or not 20 <= (length := struct.unpack_from("!H", packet, 2)[0]) <= min(len(packet), 4096):
        raise Unanswered("It sent something that is not a question about a device")
    found, at = {}, 20
    while at < length:
        size = packet[at + 1] if at + 2 <= length else 0
        if size < 2 or at + size > length:
            raise Unanswered("It sent something that is not a question about a device")
        found.setdefault(packet[at], []).append(packet[at + 2:at + size])
        at += size
    return found


def _is_signed(packet: bytes, key: bytes) -> bool | None:
    """Whether the signature is right. None without one."""
    length, at = struct.unpack_from("!H", packet, 2)[0], 20
    while at < length:
        if packet[at] == _SIGNATURE and packet[at + 1] == 18:
            blank = packet[:at + 2] + bytes(16) + packet[at + 18:length]
            return hmac.compare_digest(hmac.digest(key, blank, "md5"), packet[at + 2:at + 18])
        at += packet[at + 1]
    return None


def _password(hidden: bytes, authenticator: bytes, key: bytes) -> bytes:
    clear, before = b"", authenticator
    for at in range(0, len(hidden), 16):
        part = hidden[at:at + 16]
        clear += bytes(a ^ b for a, b in zip(part, hashlib.md5(key + before).digest()))  # noqa: S324  (RADIUS is made so)
        before = part
    return clear.rstrip(b"\0")


def _attribute(number: int, value: bytes) -> bytes:
    return bytes([number, len(value) + 2]) + value


def reply(code: int, request: bytes, key: bytes, attributes: bytes = b"") -> bytes:
    """An answer. The signature comes first, because that stops the attack called Blast-RADIUS."""
    size = struct.pack("!BBH", code, request[1], 38 + len(attributes)) + request[4:20]
    signature = hmac.digest(key, size + _attribute(_SIGNATURE, bytes(16)) + attributes, "md5")
    body = _attribute(_SIGNATURE, signature) + attributes
    return size[:4] + hashlib.md5(size + body + key).digest() + body  # noqa: S324


def answer(packet: bytes, key: bytes, wanted: dict, unsigned: bool = False) -> tuple[bytes, str | None, str]:
    """(the answer, the device, what was decided: "vlan 20", "main", "refused", or "" while it is not decided yet)."""
    asked, signed = _read(packet), _is_signed(packet, key)
    if signed is False:
        raise Unanswered("The shared secret on it is not the one shown here")
    if signed is None and not unsigned:
        raise Unanswered("It does not sign its questions. Update its software, or choose “Old device” here")
    if packet[0] == STATUS:
        return reply(ACCEPT, packet, key), None, ""
    if packet[0] != REQUEST:
        raise Unanswered("It sent something that is not a question about a device")
    copied = b"".join(_attribute(_PROXY, value) for value in asked.get(_PROXY, []))
    eap = b"".join(asked.get(_EAP, []))
    mac = plain_mac(asked.get(_USER, [b""])[0].decode("ascii", "replace"))
    calling = plain_mac(asked.get(_CALLING, [b""])[0].decode("ascii", "replace"))
    # A device can write what it likes into the name when it signs in itself, so the switch must confirm the address.
    known = mac is not None and (calling == mac or calling is None and not eap)
    if known and _PASSWORD in asked and plain_mac(_password(asked[_PASSWORD][0], packet[4:20], key).decode("latin-1")) != mac:
        if signed is None:
            raise Unanswered("The shared secret on it is not the one shown here")
        known = False
    if eap:
        if signed is None or len(eap) < 5 or eap[0] != 2:
            raise Unanswered("It sent something that is not a question about a device")
        if known and eap[4] == 1:
            # Some switches want to show that they know the password. It is the hardware address again, so nothing is checked.
            question = struct.pack("!BBHBB", 1, (eap[1] + 1) % 256, 22, 4, 16) + os.urandom(16)
            return reply(CHALLENGE, packet, key, _attribute(_EAP, question) + _attribute(_STATE, os.urandom(8)) + copied), mac, ""
        known = known and eap[4] == 4
    accepted = known and (mac in wanted["devices"] or not wanted["refuse_others"])
    end = _attribute(_EAP, struct.pack("!BBH", 3 if accepted else 4, eap[1], 4)) if eap else b""
    if not accepted:
        return reply(REJECT, packet, key, end + copied), mac, "refused"
    number = wanted["devices"].get(mac)
    if number is None:
        return reply(ACCEPT, packet, key, end + copied), mac, "main"
    place = _attribute(_TUNNEL, struct.pack("!I", 13)) + _attribute(_MEDIUM, struct.pack("!I", 6)) + _attribute(_GROUP, str(number).encode())
    return reply(ACCEPT, packet, key, end + place + copied), mac, f"vlan {number}"


class Asked:
    """What the switches asked last, for the web page."""

    def __init__(self, path: Path):
        self._path, self._changed = path, False
        try:
            found = json.loads(path.read_text(encoding="utf-8"))
            self._switches, self._devices = dict(found["switches"]), dict(found["devices"])
        except (OSError, ValueError, KeyError, TypeError):
            self._switches, self._devices = {}, {}

    def note(self, address: str, mac: str | None = None, decided: str = "", problem: str = "") -> None:
        now = int(time.time())
        self._switches[address] = {"time": now, "problem": problem}
        if mac and decided:
            self._devices.pop(mac, None)
            self._devices[mac] = {"time": now, "switch": address, "decided": decided}
            while len(self._devices) > MOST_DEVICES:
                del self._devices[next(iter(self._devices))]
        self._changed = True

    def save(self) -> None:
        if self._changed:
            new = self._path.with_suffix(".tmp")
            with contextlib.suppress(OSError):  # the answers matter more than this list
                new.write_text(json.dumps({"switches": self._switches, "devices": self._devices}), encoding="utf-8")
                new.replace(self._path)
            self._changed = False


def serve(settings: str, key_file: str = VLANS_KEY, asked: str = ASKED, port: int = VLAN_PORT) -> None:
    wanted, master = json.loads(Path(settings).read_text(encoding="utf-8")), Path(key_file).read_text(encoding="ascii").strip()
    keys = {address: secret(master, address).encode() for address in wanted["switches"]}
    seen, last = Asked(Path(asked)), 0.0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("0.0.0.0", port))  # noqa: S104  (the rules let in only the switches)
        server.settimeout(1)
        tell_systemd("READY=1")
        while True:
            try:
                packet, client = server.recvfrom(4096)
            except TimeoutError:
                packet = None
            if packet is not None and client[0] in keys:
                try:
                    text, mac, decided = answer(packet, keys[client[0]], wanted, wanted["switches"][client[0]]["unsigned"])
                except Unanswered as error:
                    seen.note(client[0], problem=str(error))
                else:
                    seen.note(client[0], mac, decided)
                    try:
                        server.sendto(text, client)
                    except OSError as error:
                        log.warning("could not answer %s: %s", client[0], error)
            if time.monotonic() - last >= 1:
                seen.save()
                last = time.monotonic()
