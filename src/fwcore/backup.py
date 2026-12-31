"""Backups that lock themselves: all settings in one file that opens only with the passphrase.

The privileged part locks them, and the service that sends them never sees what is inside. AES-256-GCM, with a key from
scrypt, so that trying out passphrases is slow.
"""
import base64
import binascii
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BACKUP_FILE = "backup.fwbackup"
_KIND = "fwcore backup"
_COST = {"n": 2**15, "r": 8, "p": 1}


class BackupError(ValueError):
    """The backup cannot be opened. The message says why."""


def _key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=32, maxmem=2**26, **_COST)


def seal(settings: str, passphrase: str, version: int, now: float) -> str:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    head = {"kind": _KIND, "format": 1, "version": version, "time": int(now)}
    data = AESGCM(_key(passphrase, salt)).encrypt(nonce, settings.encode("utf-8"), json.dumps(head, sort_keys=True).encode())
    return json.dumps({**head, **{name: base64.b64encode(value).decode() for name, value in (("salt", salt), ("nonce", nonce), ("data", data))}}, indent=1) + "\n"


def unseal(text: str, passphrase: str) -> str:
    try:
        found = json.loads(text)
        if found["kind"] != _KIND or found["format"] != 1:
            raise ValueError
        head = json.dumps({key: found[key] for key in ("kind", "format", "version", "time")}, sort_keys=True).encode()
        salt, nonce, data = (base64.b64decode(found[key], validate=True) for key in ("salt", "nonce", "data"))
        return AESGCM(_key(passphrase, salt)).decrypt(nonce, data, head).decode("utf-8")
    except InvalidTag:
        raise BackupError("The passphrase is not right, or the file is damaged") from None
    except (ValueError, KeyError, TypeError, binascii.Error):
        raise BackupError("This is not a locked backup of this firewall") from None
