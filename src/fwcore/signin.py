"""Asks another server (RADIUS, RFC 2865, or LDAP, RFC 4511) if the password of a person is right, for logins that belong there.

Windows Server, FreeRADIUS, OpenLDAP and many NAS answer such questions. The answer only says yes or no: the role, the last
day and the phone code stay on this firewall.
"""
import hashlib
import hmac
import secrets
import socket
import ssl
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


def _ber(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    return bytes([tag]) + (bytes([size]) if size < 128 else b"\x82" + struct.pack("!H", size)) + body


def _next(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    """(tag, content, where the next one starts). IndexError: more is to come."""
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4:
            raise NoAnswer("the server for logins does not speak LDAP")
        if len(data) < at + count:
            raise IndexError
        size, at = int.from_bytes(data[at:at + count], "big"), at + count
    if size > 100_000:
        raise NoAnswer("the server for logins does not speak LDAP")
    if len(data) < at + size:
        raise IndexError
    return tag, data[at:at + size], at + size


def _account(pattern: str, user: str) -> str:
    """The name of the person there. In a path such as uid=anna,ou=people nobody can add a part (RFC 4514)."""
    if "=" in pattern:
        user = "".join(f"\\{c}" if c in ',+"\\<>;=# ' else c for c in user)
    return pattern.replace("{user}", user)


def _bind(data: bytes) -> int:
    """The result code of the answer to our one question."""
    if data[0] != 0x30:
        raise NoAnswer("the server for logins does not speak LDAP")
    _, message, _ = _next(data)
    try:
        _, number, at = _next(message)
        tag, answer, _ = _next(message, at)
        kind, code, _ = _next(answer)
    except IndexError:
        raise NoAnswer("the server for logins does not speak LDAP") from None
    if number != b"\x01" or tag != 0x61 or kind != 0x0A:
        raise NoAnswer("the server for logins ended the connection. Its own log says why")
    return int.from_bytes(code, "big")


def ldap(server: str, port: int, pattern: str, certificate: str, user: str, password: str, wait: float = 8) -> bool:
    """Signs in there as this person, always encrypted, and only at the server with the right certificate."""
    # An empty password counts as "nobody" in LDAP, and the server says yes to that.
    if not user or not 1 <= len(password.encode()) <= 1000 or "\0" in user + password:
        return False
    question = _ber(0x30, _ber(2, b"\x01"), _ber(0x60, _ber(2, b"\x03"), _ber(4, _account(pattern, user).encode()), _ber(0x80, password.encode())))
    try:
        trust = ssl.create_default_context(cadata=certificate or None)
        trust.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # the certificate of the server itself can be the pasted one
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT  # those of Windows and small directories leave parts out
        end = time.monotonic() + wait
        with socket.create_connection((server, port), wait) as plain, trust.wrap_socket(plain, server_hostname=server) as s:
            s.sendall(question)
            said = b""
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                more = s.recv(4096)
                if not more:
                    raise NoAnswer("the server for logins ended the connection. Its own log says why")
                said += more
                try:
                    code = _bind(said)
                except IndexError:
                    continue
                s.sendall(_ber(0x30, _ber(2, b"\x02"), b"\x42\x00"))  # goodbye
                if code in (0, 48, 49, 32):
                    return code == 0
                raise NoAnswer({34: "the server for logins does not know this form of account name", 53: "the server for logins refuses this account now", 8: "the server for logins wants another way to sign in"}.get(code, f"the server for logins says no with the code {code}"))
    except ssl.SSLCertVerificationError as error:
        why = {62: "it is made for another name", 64: "it is made for another address", 10: "it is out of date"}.get(error.verify_code, error.verify_message)
        raise NoAnswer(f"the certificate of the server for logins is not right: {why}") from None
    except TimeoutError:
        pass
    except ssl.SSLError:
        raise NoAnswer("the server for logins does not answer encrypted. Use its port for LDAPS, mostly 636") from None
    except OSError as error:
        raise NoAnswer(f"the server for logins cannot be reached: {error.strerror or error}") from None
    raise NoAnswer("the server for logins does not answer. Is it on, and is the port right?")
