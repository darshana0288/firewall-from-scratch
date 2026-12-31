"""Several firewalls on one page. This firewall asks the others how they are, and says it when one does not answer.

Whoever has the code of a firewall can only read a few numbers there, never the settings or the names of devices. The
code also holds the fingerprint of its certificate, so nobody in between can pretend to be that firewall.
"""
import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import http.client
import json
import logging
import re
import secrets
import socket
import ssl
import time
from pathlib import Path

from . import shared
from .store import write_file

PATH = "/api/watched"
SECONDS = 30  # between two looks
GONE_AFTER = 4  # looks without an answer. An update of the other firewall takes less
LONGEST, LONGEST_SETTINGS, PATIENCE = 20_000, 1_000_000, 8
log = logging.getLogger("fwcore")


class OtherError(ValueError):
    pass


# --- the firewall that is asked ---


def make_code(certificate: str, port: int) -> tuple[str, str]:
    """(the code for the other firewall, what our settings keep of it)"""
    token, print_ = secrets.token_urlsafe(32), hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest()
    code = json.dumps({"port": port, "certificate": print_, "token": token}, separators=(",", ":"))
    return "fw1." + base64.urlsafe_b64encode(code.encode()).decode().rstrip("="), hashlib.sha256(token.encode()).hexdigest()


def allowed(header: str | None, kept: str | None) -> bool:
    found = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", header or "")
    return bool(found and kept) and hmac.compare_digest(hashlib.sha256(found[1].encode()).hexdigest(), kept)


# --- the firewall that asks ---

_NUMBERS = ("uptime", "devices", "warnings", "down", "up", "latency", "processor", "memory", "heat")


def clean(data) -> dict:
    """Only what we know, for the other firewall could be broken into."""
    if not isinstance(data, dict):
        raise OtherError("its answer cannot be read")
    found = {key: data[key] for key in _NUMBERS if isinstance(data.get(key), int | float) and not isinstance(data[key], bool) and 0 <= data[key] < 1e15}
    found |= {key: data[key][:60] for key in ("name", "version") if isinstance(data.get(key), str)}
    return found | {key: data[key] for key in ("internet", "pending") if isinstance(data.get(key), bool)}


def ask(entry: dict, token: str, patience: float = PATIENCE) -> dict:
    return clean(_get(entry, token, PATH, LONGEST, patience))


def ask_settings(entry: dict, token: str, patience: float = PATIENCE) -> dict:
    """What it gives to others. Nobody checked it yet."""
    found = _get(entry, token, shared.PATH, LONGEST_SETTINGS, patience)
    if not isinstance(found, dict):
        raise OtherError("its answer cannot be read")
    if not found:
        raise OtherError("it gives no settings. Choose there what others may take over")
    return found


def _get(entry: dict, token: str, path: str, longest: int, patience: float):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # the fingerprint says more, and it is checked before the token goes out
    connection = http.client.HTTPSConnection(entry["address"], entry["port"], timeout=patience, context=context)
    end = time.monotonic() + patience
    try:
        connection.connect()
        if not hmac.compare_digest(hashlib.sha256(connection.sock.getpeercert(True) or b"").hexdigest(), entry["certificate"]):
            raise OtherError("another certificate than the one in the code. If that firewall was set up anew, make a new code there")
        connection.request("GET", path, headers={"Authorization": f"Bearer {token}", "User-Agent": "firewall"})
        reply, body = connection.getresponse(), b""
        while part := reply.read1(65536):
            body += part
            if len(body) > longest or time.monotonic() > end:
                raise OtherError("its answer is too long")
        if reply.status in (401, 403):
            raise OtherError("the code does not count there any more. Make a new one there")
        if reply.status != 200:
            raise OtherError(f"it answered with the error {reply.status}. Does it have the same version?")
        return json.loads(body)
    except (ValueError, http.client.HTTPException) as error:
        raise error if isinstance(error, OtherError) else OtherError("its answer cannot be read") from None
    except socket.gaierror:
        raise OtherError("its name cannot be found") from None
    except OSError as error:
        raise OtherError("nothing answers at this address and port" if isinstance(error, ConnectionRefusedError) else "no answer") from None
    finally:
        connection.close()


class Others:
    """Asks every firewall again and again."""

    def __init__(self, entries: list[dict], state: Path, secret, asking=ask):
        self._entries, self._file, self._secret, self._ask, self._missed = entries, state / "others-gone.json", secret, asking, {}
        self.status = {entry["name"]: {"ok": None, "problem": None, "seen": None, "found": {}} for entry in entries}
        try:
            self._gone = set(json.loads(self._file.read_text(encoding="utf-8"))) & set(self.status)
        except (OSError, ValueError):
            self._gone = set()

    def _one(self, entry: dict) -> tuple[dict, str | None]:
        try:
            return self._ask(entry, self._secret(entry["secret"])), None
        except ValueError as error:
            return {}, str(error)

    def settings(self, name: str, asking=ask_settings) -> dict:
        """The settings that this one gives, for the helper, which checks and uses them."""
        entry = next(entry for entry in self._entries if entry["name"] == name)
        try:
            return {"firewall": name, "problem": None, "given": asking(entry, self._secret(entry["secret"]))}
        except ValueError as error:
            return {"firewall": name, "problem": str(error), "given": None}

    def once(self, now: float) -> list[str]:
        """Look at all of them once. Returns what to tell."""
        with concurrent.futures.ThreadPoolExecutor(5) as workers:
            answers = list(workers.map(self._one, self._entries))
        said, before = [], set(self._gone)
        for entry, (found, problem) in zip(self._entries, answers, strict=True):
            name, status = entry["name"], self.status[entry["name"]]
            if problem is None:
                status.update(ok=True, problem=None, seen=int(now), found=found)
                self._missed[name] = 0
                if name in self._gone:
                    self._gone.discard(name)
                    said.append(f"The firewall {name} answers again.")
                continue
            status.update(ok=False, problem=problem)
            self._missed[name] = self._missed.get(name, 0) + 1
            if self._missed[name] >= GONE_AFTER and name not in self._gone:
                self._gone.add(name)
                said.append(f"There is a problem with the firewall {name}: {problem}.")
                log.warning("the firewall %s: %s", name, problem)
        if self._gone != before:
            with contextlib.suppress(OSError):
                write_file(self._file, json.dumps(sorted(self._gone)))
        return said
