"""The admin account: password (Argon2id) plus a code from a phone (TOTP)."""
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import struct
import threading
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError

from .store import write_file

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
SETUP_SECONDS = 24 * 3600
_HASHER = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")


class AuthError(RuntimeError):
    """The message is safe to show to someone who is not signed in."""


class Locked(AuthError):
    """This failure started a lockout."""


def totp(secret: str, step: int) -> str:
    """RFC 6238 with the settings every authenticator app supports."""
    digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", step), "sha1")
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


class Auth:
    def __init__(self, directory: str | Path, clock=time.time):
        self._folder, self._clock = Path(directory), clock
        # One at a time: each password check needs 64 MB of memory.
        self._mutex = threading.Lock()
        self._decoy = _HASHER.hash(secrets.token_urlsafe(16))

    def _read(self, name: str) -> dict | None:
        try:
            return json.loads((self._folder / name).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def _write(self, name: str, data: dict) -> None:
        path = self._folder / name
        write_file(path, json.dumps(data))
        if os.geteuid() == 0:  # written from the console; the web app must be able to read it
            owner = self._folder.stat()
            os.chown(path, owner.st_uid, owner.st_gid)

    def has_account(self) -> bool:
        return self._read("account.json") is not None

    # --- first setup, and replacing a lost password or phone ---

    def new_setup_code(self) -> str:
        """Only the console can call this. The code works once, for a day."""
        code = secrets.token_urlsafe(18)
        self._write(
            "setup.json",
            {
                "code": hashlib.sha256(code.encode()).hexdigest(),
                "secret": base64.b32encode(secrets.token_bytes(20)).decode(),
                "expires": self._clock() + SETUP_SECONDS,
            },
        )
        return code

    def _setup(self, code) -> dict:
        setup = self._read("setup.json")
        given = hashlib.sha256(str(code).encode()).hexdigest()
        if setup is None or setup["expires"] < self._clock() or not hmac.compare_digest(given, setup["code"]):
            raise AuthError("This setup link is not valid. On the firewall, run: sudo fwctl setup-code")
        return setup

    def setup_secret(self, code) -> str:
        return self._setup(code)["secret"]

    def finish_setup(self, code, user, password, otp) -> str:
        with self._mutex:
            setup = self._setup(code)
            if not isinstance(user, str) or not _USER.fullmatch(user) or user.lower() in ("console", "firewall"):
                raise AuthError("Choose another user name: letters, digits, dots, dashes; at most 32")
            if not isinstance(password, str) or not 12 <= len(password) <= 128:
                raise AuthError("Use a password of 12 to 128 characters")
            step = self._step(setup["secret"], otp, 0)
            if step is None:
                raise AuthError("That phone code is not right. Check the clock on your phone and on the firewall, then use a new code")
            account = {"user": user, "password": _HASHER.hash(password), "secret": setup["secret"],
                       "last_step": step, "failures": 0, "locked_until": 0}
            self._write("account.json", account)
            (self._folder / "setup.json").unlink()
            return user

    # --- login ---

    def _step(self, secret: str, otp, last: int) -> int | None:
        """The matching time step, if the code is current and was not used before."""
        if not isinstance(otp, str):
            return None
        otp = otp.replace(" ", "")
        now = int(self._clock() // 30)
        found = None
        for step in (now - 1, now, now + 1):
            if hmac.compare_digest(totp(secret, step).encode(), otp.encode()) and step > last:
                found = step
        return found

    def login(self, user, password, otp) -> str:
        with self._mutex:
            account = self._read("account.json")
            if account is None:
                raise AuthError("There is no admin yet. On the firewall, run: sudo fwctl setup-code")
            left = account["locked_until"] - self._clock()
            if left > 0:
                raise AuthError(f"Too many failed logins. Try again in {math.ceil(left / 60)} minutes")
            same_user = isinstance(user, str) and hmac.compare_digest(user.encode(), account["user"].encode())
            # Same work for a wrong name, so the answer time does not reveal it.
            try:
                good = isinstance(password, str) and len(password) <= 128 and _HASHER.verify(
                    account["password"] if same_user else self._decoy, password
                )
            except (VerificationError, InvalidHash):
                good = False
            step = self._step(account["secret"], otp, account["last_step"])
            if good and same_user and step is not None:
                account.update(last_step=step, failures=0)
                self._write("account.json", account)
                return account["user"]
            account["failures"] += 1
            locked = account["failures"] >= MAX_FAILURES
            if locked:
                account.update(failures=0, locked_until=self._clock() + LOCK_SECONDS)
            self._write("account.json", account)
            if locked:
                raise Locked("Too many failed logins. Try again in 15 minutes")
            raise AuthError("Wrong user name, password or code. Each phone code works only once")

    def unlock(self) -> bool:
        """Clear a lockout. Only the console can call this."""
        account = self._read("account.json")
        if account is None:
            return False
        account.update(failures=0, locked_until=0)
        self._write("account.json", account)
        return True
