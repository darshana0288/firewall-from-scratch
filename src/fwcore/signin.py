"""Asks another server (RADIUS, RFC 2865) if the password of a person is right, for logins that belong there.

Windows Server (NPS), FreeRADIUS and many NAS answer such questions. The answer only says yes or no: the role, the last
day and the phone code stay on this firewall.
"""
import hashlib
import hmac
import secrets
import socket
import struct
import time

from .vlanserver import _SIGNATURE, ACCEPT, CHALLENGE, REJECT, REQUEST, _attribute, _is_signed

TRIES, WAIT = 3, 2.5


class NoAnswer(ValueError):
    """The server could not say. The message says why, for the admin."""


def _hide(password: bytes, authenticator: bytes, key: bytes) -> bytes:
    password += bytes(-len(password) % 16)
    hidden, before = b"", authenticator
    for at in range(0, len(password), 16):
        before = bytes(a ^ b for a, b in zip(password[at:at + 16], hashlib.md5(key + before).digest()))  # noqa: S324  (RADIUS is made so)
        hidden += before
    return hidden


def question(user: str, password: str, key: bytes, number: int, authenticator: bytes) -> bytes:
    body = _attribute(1, user.encode()) + _attribute(2, _hide(password.encode(), authenticator, key)) + _attribute(32, b"firewall") + _attribute(61, struct.pack("!I", 5))
    start = struct.pack("!BBH", REQUEST, number, 38 + len(body)) + authenticator
    return start + _attribute(_SIGNATURE, hmac.digest(key, start + _attribute(_SIGNATURE, bytes(16)) + body, "md5")) + body


def _read(packet: bytes, number: int, authenticator: bytes, key: bytes) -> int | None:
    """What the server says, or None if this is no answer to our question."""
    if len(packet) < 20 or packet[1] != number or not 20 <= (length := struct.unpack_from("!H", packet, 2)[0]) <= len(packet):
        return None
    packet = packet[:length]
    asked = packet[:4] + authenticator + packet[20:]
    if not hmac.compare_digest(hashlib.md5(asked + key).digest(), packet[4:20]):  # noqa: S324
        raise NoAnswer("the server for logins has another secret")
    try:
        signed = _is_signed(asked, key)
    except IndexError:
        return None
    if signed is None:
        # Without it, somebody between the two could turn a no into a yes (Blast-RADIUS).
        raise NoAnswer("the server for logins does not sign its answers. Update it, or turn on Message-Authenticator there")
    return packet[0] if signed else None


def check(server: str, port: int, key: str, user: str, password: str, wait: float = WAIT) -> bool:
    if not 1 <= len(user.encode()) <= 253 or not 1 <= len(password.encode()) <= 128 or "\0" in password:
        return False
    number, authenticator, secret = secrets.randbelow(256), secrets.token_bytes(16), key.encode()
    packet = question(user, password, secret, number, authenticator)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((server, port))
            for _ in range(TRIES):
                s.send(packet)
                end = time.monotonic() + wait
                while (left := end - time.monotonic()) > 0:
                    s.settimeout(left)
                    try:
                        said = _read(s.recv(4096), number, authenticator, secret)
                    except TimeoutError:
                        break
                    if said == ACCEPT:
                        return True
                    if said == REJECT:
                        return False
                    if said == CHALLENGE:
                        raise NoAnswer("the server for logins wants a second code. Turn that off there for this firewall, which asks for a phone code itself")
    except OSError as error:
        raise NoAnswer(f"the server for logins cannot be reached: {error.strerror or error}") from None
    raise NoAnswer("the server for logins does not answer. Is it on, does it know this firewall, and is the secret the same?")
