"""The users: a role, a password (Argon2id) and a code from a phone (TOTP). For some, another server knows the password."""
import base64
import datetime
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
MAX_FROM_ONE = 20  # failed logins from one address in that time, whatever the names
SETUP_SECONDS = 24 * 3600
ROLES = ("Auditor", "Operator", "Admin")  # each may do what the ones before it may do
MAX_STRANGERS = MAX_SOURCES = 1000
_HASHER = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")


class AuthError(RuntimeError):
    """The message is safe to show to someone who is not signed in."""


class Locked(AuthError):
    """This failure started a lockout."""


class Ignored(AuthError):
    """This address failed too often. Nothing was checked, and nothing needs a record."""


def totp(secret: str, step: int) -> str:
    """RFC 6238 with the settings every authenticator app supports."""
    digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", step), "sha1")
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


class Auth:
    """All in one file: {"users": {name: ...}, "invitations": [...]}. An invitation is a setup link that nobody used yet."""

    def __init__(self, directory: str | Path, clock=time.time, elsewhere=None):
        """elsewhere(user, password) asks the server for logins; it raises an error if that cannot say."""
        self._folder, self._clock, self._elsewhere = Path(directory), clock, elsewhere
        # One at a time: each password check needs 64 MB of memory.
        self._mutex = threading.Lock()
        self._decoy = _HASHER.hash(secrets.token_urlsafe(16))
        self._strangers: dict[str, dict] = {}  # failed logins with names that do not exist
        self._sources: dict[str, list[float]] = {}  # when the logins from each address failed

    def _load(self) -> dict:
        for name in ("users.json", "account.json"):
            try:
                found = json.loads((self._folder / name).read_text(encoding="utf-8"))
            except FileNotFoundError:
                continue
            if name == "account.json":  # from before there were roles
                found = {"users": {found.pop("user"): {**found, "role": "Admin"}}, "invitations": []}
            found["invitations"] = [i for i in found["invitations"] if i["expires"] > self._clock()]
            return found
        return {"users": {}, "invitations": []}

    def _save(self, data: dict) -> None:
        path = self._folder / "users.json"
        write_file(path, json.dumps(data))
        if os.geteuid() == 0:  # written from the console; the web app must be able to read it
            owner = self._folder.stat()
            os.chown(path, owner.st_uid, owner.st_gid)
        for old in ("account.json", "setup.json"):
            (self._folder / old).unlink(missing_ok=True)

    def has_account(self) -> bool:
        return bool(self._load()["users"])

    def role(self, user: str) -> str | None:
        """Read again for every request, so a change of role counts at once."""
        found = self._load()["users"].get(user, {})
        return None if self._over(found) else found.get("role")

    def _over(self, account: dict) -> bool:
        return bool(account.get("until")) and self._clock() >= _end_of(account["until"])

    # --- managing users ---

    def users(self) -> list[dict]:
        data, now = self._load(), self._clock()
        found = {name: {"user": name, "role": u["role"], "active": True, "locked_until": u["locked_until"] if u["locked_until"] > now else 0, "invited_until": 0, "until": u.get("until"), "over": self._over(u), "outside": bool(u.get("outside"))}
                 for name, u in data["users"].items()}
        for i in data["invitations"]:
            if i["user"]:
                found.setdefault(i["user"], {"user": i["user"], "role": i["role"], "active": False, "locked_until": 0, "until": i.get("until"), "over": False, "outside": bool(i.get("outside"))})["invited_until"] = i["expires"]
        return sorted(found.values(), key=lambda u: u["user"].lower())

    def _load_as(self, admin: str) -> dict:
        """Only an admin changes users, and never their own role. So one admin always remains."""
        data = self._load()
        if data["users"].get(admin, {}).get("role") != "Admin" or self._over(data["users"][admin]):
            raise AuthError("Only an admin can manage users")
        return data

    def invite(self, admin: str, user, role, until=None, outside=False) -> str:
        """A setup link for a new user, or a new password and phone for one who exists. outside: the server for logins knows the password."""
        with self._mutex:
            data = self._load_as(admin)
            _check_name(user)
            if user in data["users"]:
                role, until, outside = data["users"][user]["role"], data["users"][user].get("until"), data["users"][user].get("outside", False)
            elif any(user.lower() == name.lower() for name in data["users"]):
                raise AuthError("Another user has the same name with other capitals")
            return self._invite(data, user, _check_role(role), self._check_end(data, admin, role, until), outside is True)

    def _check_end(self, data: dict, admin: str, role, until) -> str | None:
        """The last day of a login. An admin who stays forever always remains."""
        if not until:
            return None
        if _end_of(until) <= self._clock():
            raise AuthError("The last day must not be in the past")
        if role == "Admin" and data["users"][admin].get("until"):
            raise AuthError("Your own login ends too, so it cannot set an end for another admin")
        return until

    def _invite(self, data: dict, user: str | None, role: str, until: str | None = None, outside: bool = False) -> str:
        code = secrets.token_urlsafe(18)
        data["invitations"] = [i for i in data["invitations"] if (i["user"] or "").lower() != (user or "").lower()] + [{
            "code": hashlib.sha256(code.encode()).hexdigest(),
            "secret": base64.b32encode(secrets.token_bytes(20)).decode(),
            "expires": self._clock() + SETUP_SECONDS,
            "user": user,
            "role": role,
            **({"until": until} if until else {}),
            **({"outside": True} if outside else {}),
        }]
        self._save(data)
        return code

    def set_role(self, admin: str, user, role, until=None) -> None:
        with self._mutex:
            data = self._load_as(admin)
            if user == admin:
                raise AuthError("Another admin has to change your role")
            found = [data["users"][user]] if user in data["users"] else []
            found += [i for i in data["invitations"] if i["user"] == user]
            if not found:
                raise AuthError("There is no such user")
            until = self._check_end(data, admin, _check_role(role), until)
            for item in found:
                item["role"], item["until"] = role, until
            self._save(data)

    def remove(self, admin: str, user) -> None:
        with self._mutex:
            data = self._load_as(admin)
            if user == admin:
                raise AuthError("Another admin has to delete you")
            if user is None or user not in [u["user"] for u in self.users()]:
                raise AuthError("There is no such user")
            data["users"].pop(user, None)
            data["invitations"] = [i for i in data["invitations"] if i["user"] != user]
            self._save(data)

    # --- setup links ---

    def new_setup_code(self) -> str:
        """For an admin with a name of their choice. Only the console can call this. The code works once, for a day."""
        return self._invite(self._load(), None, "Admin")

    def setup(self, code) -> dict:
        given = hashlib.sha256(str(code).encode()).hexdigest()
        for invitation in self._load()["invitations"]:
            if hmac.compare_digest(given, invitation["code"]):
                return invitation
        raise AuthError("This setup link is not valid. Ask an admin for a new one, or run on the firewall: sudo fwctl setup-code")

    def finish_setup(self, code, user, password, otp) -> str:
        with self._mutex:
            setup = self.setup(code)
            user = setup["user"] or user
            _check_name(user)
            outside = setup.get("outside", False)
            if not outside and (not isinstance(password, str) or not 12 <= len(password) <= 128):
                raise AuthError("Use a password of 12 to 128 characters")
            step = self._step(setup["secret"], otp, 0)
            if step is None:
                raise AuthError("That phone code is not right. Check the clock on your phone and on the firewall, then use a new code")
            if outside and not self._ask_elsewhere(user, password):
                raise AuthError("That is not your password. Use the one that you have for your other work here")
            data = self._load()
            data["users"][user] = {"role": setup["role"], **({"outside": True, "password": self._decoy} if outside else {"password": _HASHER.hash(password)}), "secret": setup["secret"],
                                   "last_step": step, "failures": 0, "locked_until": 0, "until": setup.get("until")}
            data["invitations"] = [i for i in data["invitations"] if i["code"] != setup["code"]]
            self._save(data)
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

    def login(self, user, password, otp, source: str = "") -> str:
        """The name of the user. Too many failures from one address end its tries, so it cannot fill the record or keep this check busy."""
        with self._mutex:
            now = self._clock()
            failed = [t for t in self._sources.get(source, []) if 0 <= now - t < LOCK_SECONDS]
            if len(failed) >= MAX_FROM_ONE:
                raise Ignored(f"Too many failed logins from {source}. Try again in {math.ceil((failed[0] + LOCK_SECONDS - now) / 60)} minutes")
            try:
                return self._login(user, password, otp)
            except AuthError:
                if source:
                    self._sources.pop(source, None)
                    if len(self._sources) >= MAX_SOURCES:
                        del self._sources[next(iter(self._sources))]
                    self._sources[source] = [*failed, now]
                    if len(failed) + 1 == MAX_FROM_ONE:
                        raise Locked("Too many failed logins from this address. Try again in 15 minutes") from None
                raise

    def _login(self, user, password, otp) -> str:
        data = self._load()
        if not data["users"]:
            raise AuthError("There is no admin yet. On the firewall, run: sudo fwctl setup-code")
        account = data["users"].get(user) if isinstance(user, str) else None
        # A name that does not exist gets the same answers, also the lockout, and the same work.
        entry = account or self._stranger(str(user)[:64])
        left = entry["locked_until"] - self._clock()
        if left > 0:
            raise AuthError(f"Too many failed logins. Try again in {math.ceil(left / 60)} minutes")
        try:
            good = isinstance(password, str) and len(password) <= 128 and _HASHER.verify(entry["password"], password)
        except (VerificationError, InvalidHash):
            good = False
        step = self._step(entry["secret"], otp, entry["last_step"])
        if entry.get("outside"):
            # Only with the right phone code, so nobody can lock an account on that server from here, or keep us waiting for it.
            good = step is not None and self._ask_elsewhere(user, password)
        if account and good and step is not None and self._over(account):
            raise AuthError("Your access has ended. Ask an admin")
        if account and good and step is not None:
            account.update(last_step=step, failures=0)
            self._save(data)
            return user
        entry["failures"] += 1
        locked = entry["failures"] >= MAX_FAILURES
        if locked:
            entry.update(failures=0, locked_until=self._clock() + LOCK_SECONDS)
        self._save(data)
        if locked:
            raise Locked("Too many failed logins. Try again in 15 minutes")
        raise AuthError("Wrong user name, password or code. Each phone code works only once")

    def _ask_elsewhere(self, user: str, password) -> bool:
        if not isinstance(password, str) or not password or len(password) > 128:
            return False
        try:
            if self._elsewhere:
                return self._elsewhere(user, password) is True
        except RuntimeError as error:
            raise AuthError(f"Your password could not be checked: {error}") from None
        raise AuthError("Your password could not be checked: no server for logins is set up")

    def _stranger(self, name: str) -> dict:
        if name not in self._strangers and len(self._strangers) >= MAX_STRANGERS:
            del self._strangers[next(iter(self._strangers))]
        return self._strangers.setdefault(name, {"password": self._decoy, "secret": base64.b32encode(secrets.token_bytes(20)).decode(),
                                                 "last_step": 0, "failures": 0, "locked_until": 0})

    def unlock(self) -> bool:
        """Clear every lockout. Only the console can call this."""
        data = self._load()
        for account in data["users"].values():
            account.update(failures=0, locked_until=0)
        if data["users"]:
            self._save(data)
        return bool(data["users"])


def _end_of(day) -> float:
    """The end of a day such as 2027-01-31, on the clock of the firewall."""
    try:
        start = datetime.date.fromisoformat(day)
        return time.mktime((start + datetime.timedelta(days=1)).timetuple())
    except (ValueError, TypeError, OverflowError):
        raise AuthError("Enter the last day as a date") from None


def _check_name(user) -> None:
    if not isinstance(user, str) or not _USER.fullmatch(user) or user.lower() in ("console", "firewall"):
        raise AuthError("Choose another user name: letters, digits, dots, dashes; at most 32")


def _check_role(role) -> str:
    if role not in ROLES:
        raise AuthError(f"Choose a role: {', '.join(ROLES)}")
    return role
