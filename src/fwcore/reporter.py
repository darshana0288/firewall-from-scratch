"""What the firewall tells others: its address (dynamic DNS), its alerts (email, Telegram, Pushover, a web address), and its log (syslog).

It runs without root. Passwords are in files that only this service reads, not in the settings and their versions.
"""
import collections
import contextlib
import email.message
import email.utils
import ipaddress
import http.client
import json
import logging
import re
import signal
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode
from pathlib import Path

from . import intrusion, others
from .backup import BACKUP_FILE
from .model import Config
from .store import write_file

REPORT_FILE = "report.json"
OTHERS_FILE, GIVEN_FILE = "others.json", "settings.json"
SECRETS = Path("/etc/fwcore/secrets")
STANDBY = Path("/run/fwcore-pair/standby")  # see pair.py
RUN = Path("/run/fwcore-report")
STATE = Path("/var/lib/fwcore-report")
EVENTS = Path("/var/lib/fwcore-monitor/monitor.db")
ADDRESS_SECONDS, RENEW_SECONDS, RETRY_SECONDS = 300, 7 * 24 * 3600, 900
_WHERE = "https://checkip.amazonaws.com/"
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing when nobody is told anything."""
    if not config.dynamic_dns and not config.notices and not config.syslog and not config.auto_backup and not config.other_firewalls:
        return {}
    chosen = {"dns": [vars(entry) for entry in config.dynamic_dns], "notices": [{**vars(entry), "events": list(entry.events)} for entry in config.notices], "syslog": vars(config.syslog) if config.syslog else None}
    if config.auto_backup:
        chosen["backup"] = vars(config.auto_backup)
    if config.other_firewalls:
        chosen["others"] = [vars(entry) for entry in config.other_firewalls]
    if config.settings_from:
        chosen["settings_from"] = config.settings_from.firewall
    return {REPORT_FILE: json.dumps(chosen, indent=2) + "\n"}


def _secret(name: str | None, folder: Path | None = None) -> str:
    if not name:
        return ""
    try:
        return ((folder or SECRETS) / name).read_text(encoding="utf-8").strip()
    except OSError:
        raise ValueError("its password is not on this machine; choose Edit and type it again") from None


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None  # a password in the request must not go to somebody else


def _call(url: str, data: bytes | None = None, headers: dict | None = None, method: str | None = None) -> str:
    """One request over https (or http, if the admin typed that)."""
    request = urllib.request.Request(url, data, {"User-Agent": "firewall", **(headers or {})}, method=method)  # noqa: S310
    try:
        with urllib.request.build_opener(_Stay).open(request, timeout=20) as reply:
            return reply.read(100_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as error:
        with contextlib.suppress(OSError):
            log.info("the answer was: %s", error.read(300))
        raise ValueError(f"the server said {error.code} {error.reason}") from None
    except (http.client.HTTPException, http.client.InvalidURL):
        raise ValueError("the address or the answer was not right") from None  # the words could name the password
    except OSError as error:
        raise ValueError(f"no answer: {getattr(error, 'reason', error)}") from None


# --- dynamic DNS ---


def public_address(call=_call) -> str:
    """The address that others see. It is another one than on the port if a router of the provider is in front."""
    address = ipaddress.IPv4Address(call(_WHERE).strip())
    if not address.is_global:
        raise ValueError(f"{address} is not a public address")
    return str(address)


def _classic(server: str):
    """The way of dyn.com, which most services copied."""
    def update(entry, secret, address, call):
        login = b64encode(f"{entry['user']}:{secret}".encode()).decode()
        answer = call(f"https://{server}/nic/update?" + urllib.parse.urlencode({"hostname": entry["host"], "myip": address}), headers={"Authorization": f"Basic {login}"}).strip()
        if not answer.startswith(("good", "nochg")):
            raise ValueError({"badauth": "the user name or password is wrong", "nohost": "this name does not belong to your account", "abuse": "the service blocked this name"}.get(answer.split()[0] if answer else "", f"the service said {answer[:80]!r}"))
    return update


def _duckdns(entry, secret, address, call):
    if call("https://www.duckdns.org/update?" + urllib.parse.urlencode({"domains": entry["host"].removesuffix(".duckdns.org"), "token": secret, "ip": address})).strip() != "OK":
        raise ValueError("DuckDNS did not accept the name or the token")


def _dynv6(entry, secret, address, call):
    call("https://dynv6.com/api/update?" + urllib.parse.urlencode({"hostname": entry["host"], "token": secret, "ipv4": address}))


def _cloudflare(entry, secret, address, call):
    def ask(path, method="GET", body=None):
        answer = json.loads(call(f"https://api.cloudflare.com/client/v4/{path}", json.dumps(body).encode() if body else None, {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"}, method))
        if not answer.get("success"):
            raise ValueError("Cloudflare refused it")
        return answer["result"]

    labels = entry["host"].split(".")
    zone = next((found[0]["id"] for start in range(len(labels) - 1) if (found := ask("zones?" + urllib.parse.urlencode({"name": ".".join(labels[start:])})))), None)
    if zone is None:
        raise ValueError("this token cannot see the domain; it needs the permission Zone, DNS, Edit")
    records = ask(f"zones/{zone}/dns_records?" + urllib.parse.urlencode({"type": "A", "name": entry["host"]}))
    if records:
        ask(f"zones/{zone}/dns_records/{records[0]['id']}", "PATCH", {"content": address})
    else:
        ask(f"zones/{zone}/dns_records", "POST", {"type": "A", "name": entry["host"], "content": address, "ttl": 120, "proxied": False})


PROVIDERS = {"duckdns": _duckdns, "cloudflare": _cloudflare, "noip": _classic("dynupdate.no-ip.com"), "dynv6": _dynv6, "dyndns": _classic("members.dyndns.org"), "ovh": _classic("www.ovh.com")}


class Names:
    """Keeps the names on the address of the internet connection."""

    def __init__(self, entries, status: dict, state: Path, call=_call, secrets: Path | None = None):
        self._entries, self._status, self._file, self._call, self._secrets = entries, status, state / "names.json", call, secrets
        try:
            self._done = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._done = {}  # {name: (address, host, when)}
        self._tried: dict[str, float] = {}

    def forget(self) -> None:
        """Send everything again now."""
        self._done, self._tried = {}, {}

    def once(self, now: float) -> None:
        if STANDBY.exists():
            return  # the other firewall works now, and its address counts
        try:
            address = public_address(self._call)
        except ValueError as error:
            for entry in self._entries:
                self._status[entry["name"]] = {"ok": False, "text": f"the internet address is not known: {error}", "time": int(now)}
            return
        for entry in self._entries:
            name = entry["name"]
            before = self._done.get(name)
            if before and before[:2] == [address, entry["host"]] and now - before[2] < RENEW_SECONDS:
                self._status[name] = {"ok": True, "text": address, "time": int(before[2])}
                continue
            if now - self._tried.get(name, 0) < RETRY_SECONDS:
                continue  # services block those who ask too often
            self._tried[name] = now
            try:
                PROVIDERS[entry["provider"]](entry, _secret(entry["secret"], self._secrets), address, self._call)
            except (ValueError, KeyError, IndexError) as error:
                self._status[name] = {"ok": False, "text": str(error)[:200], "time": int(now)}
                log.warning("dynamic DNS %s: %s", name, error)
                continue
            self._done[name] = [address, entry["host"], now]
            self._status[name] = {"ok": True, "text": address, "time": int(now)}
            log.info("dynamic DNS: %s is now %s", entry["host"], address)
            write_file(self._file, json.dumps(self._done))


# --- notices ---


def words(kind: str, detail: str) -> tuple[str, str] | None:
    """(what kind of notice this is, what to say) for something that the monitor saw."""
    if kind == "internet_gone":
        return "internet", "The internet connection is gone."
    if kind == "internet_back":
        seconds = int(detail) if detail.isdigit() else 0
        return "internet", f"The internet connection works again after {seconds // 60} min {seconds % 60} s."
    if kind == "new_device":
        try:
            mac, address, port = json.loads(detail)
        except (ValueError, TypeError):
            return None
        return "device", f"A new device is in your network: {address} ({mac}) on {port}."
    if kind == "way_gone":
        return "internet", f"The internet port {detail} has no internet."
    if kind == "way_back":
        return "internet", f"The internet port {detail} has internet again."
    if kind == "hot":
        return "machine", f"The firewall machine is hot: {detail}"
    return None


def _mail(entry, secret, subject, text, file=None):
    message = email.message.EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, entry["sender"] or entry["user"], entry["to"]
    message["Date"] = email.utils.formatdate(localtime=True)
    message.set_content(text)
    if file:
        message.add_attachment(file[1], maintype="application", subtype="octet-stream", filename=file[0])
    safe = ssl.create_default_context()
    try:
        if entry["port"] == 465:
            server = smtplib.SMTP_SSL(entry["server"], 465, timeout=30, context=safe)
        else:
            server = smtplib.SMTP(entry["server"], entry["port"], timeout=30)
        with server:
            if entry["port"] != 465 and (secret or entry["port"] != 25):
                server.starttls(context=safe)  # a password is never sent in the open
            if entry["user"] and secret:
                server.login(entry["user"], secret)
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise ValueError(f"the mail server did not take it: {error}"[:200]) from None


def _telegram(entry, secret, subject, text):
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", secret):
        raise ValueError("this is not the token of a Telegram bot, such as 123456:ABC-def")
    _call(f"https://api.telegram.org/bot{secret}/sendMessage", urllib.parse.urlencode({"chat_id": entry["to"], "text": f"{subject}\n{text}"}).encode())


def _pushover(entry, secret, subject, text):
    _call("https://api.pushover.net/1/messages.json", urllib.parse.urlencode({"token": secret, "user": entry["to"], "title": subject, "message": text}).encode())


def _web(entry, secret, subject, text):
    # "text" is what Slack, Mattermost and Teams read, "content" is for Discord.
    _call(secret, json.dumps({"text": f"{subject}: {text}", "content": f"{subject}: {text}", "title": subject, "message": text}).encode(), {"Content-Type": "application/json"})


WAYS = {"email": _mail, "telegram": _telegram, "pushover": _pushover, "webhook": _web}


def send(entry: dict, subject: str, text: str, secrets: Path | None = None) -> None:
    WAYS[entry["kind"]](entry, _secret(entry["secret"], secrets), subject, text)


class Notices:
    """Sends what is new since the last look. What could not be sent waits for a day."""

    def __init__(self, entries, status: dict, state: Path, events: Path = EVENTS, sender=send, host: str | None = None, threats: Path = intrusion.FOLDER):
        self._entries, self._status, self._file, self._events, self._send = entries, status, state / "last-event", events, sender
        self._host = host or socket.gethostname()
        self._waiting: dict[str, list[tuple[float, str]]] = {}
        try:
            self._last = float(self._file.read_text(encoding="ascii"))
        except (OSError, ValueError):
            self._last = time.time()
        self._threats = threats
        try:
            self._attack = float(self._file.with_name("last-attack").read_text(encoding="ascii"))
        except (OSError, ValueError):
            self._attack = time.time()

    def test(self, now: float) -> None:
        for entry in self._entries:
            self._status.pop(entry["name"], None)
            self._waiting.setdefault(entry["name"], []).append((now, "This is a test. Notices from your firewall arrive here."))

    def tell(self, event: str, text: str, now: float) -> None:
        for entry in self._entries:
            if event in entry["events"]:
                self._waiting.setdefault(entry["name"], []).append((now, text))

    def once(self, now: float) -> None:
        try:
            db = sqlite3.connect(f"file:{self._events}?mode=ro", uri=True, timeout=5)
            with contextlib.closing(db):
                rows = db.execute("select t, kind, detail from events where t > ? order by t limit 100", (self._last,)).fetchall()
        except sqlite3.Error:
            rows = []
        for when, kind, detail in rows:
            self._last = when
            said = words(kind, detail or "")
            for entry in self._entries if said else ():
                if said[0] in entry["events"]:
                    self._waiting.setdefault(entry["name"], []).append((when, said[1]))
        if rows:
            write_file(self._file, repr(self._last))
        attacks = intrusion.serious(self._threats, self._attack)
        if attacks:
            self._attack = attacks[-1][0]
            write_file(self._file.with_name("last-attack"), repr(self._attack))
        for entry in self._entries if attacks else ():
            if "attack" in entry["events"]:
                more = [(attacks[-1][0], f"And {len(attacks) - 10} more.")] if len(attacks) > 10 else []
                self._waiting.setdefault(entry["name"], []).extend(attacks[:10] + more)
        for entry in self._entries:
            waiting = [item for item in self._waiting.get(entry["name"], []) if now - item[0] < 86400]
            if not waiting:
                continue
            old = self._status.get(entry["name"])
            if old and not old["ok"] and now - old["time"] < 60:
                continue
            text = "\n".join(f"{time.strftime('%d %b %H:%M', time.localtime(when))}  {line}" for when, line in waiting)
            try:
                self._send(entry, f"Firewall {self._host}", text)
            except (ValueError, OSError) as error:
                self._status[entry["name"]] = {"ok": False, "text": str(error)[:200], "time": int(now)}
                self._waiting[entry["name"]] = waiting
                continue
            self._waiting[entry["name"]] = []
            self._status[entry["name"]] = {"ok": True, "text": f"{len(waiting)} sent" if len(waiting) > 1 else waiting[0][1], "time": int(now)}


# --- backups ---


def _upload(chosen: dict, secret: str, name: str, data: bytes) -> None:
    headers = {"Content-Type": "application/octet-stream"}
    if chosen["user"] or secret:
        headers["Authorization"] = "Basic " + b64encode(f"{chosen['user']}:{secret}".encode()).decode()
    _call(f"{chosen['url'].rstrip('/')}/{name}", data, headers, "PUT")


class Backups:
    """Sends the locked backup after every change. It cannot open it."""

    def __init__(self, chosen: dict, notices, status: dict, state: Path, folder: Path = Path("/etc/fwcore"), secrets: Path | None = None, upload=_upload, mail=_mail, host: str | None = None):
        self._chosen, self._status, self._file, self._folder, self._secrets, self._upload, self._mail = chosen, status, state / "last-backup.json", folder, secrets, upload, mail
        self._notice = next((entry for entry in notices if entry["name"] == chosen["notice"]), None)
        self._host = re.sub(r"[^A-Za-z0-9-]", "-", host or socket.gethostname())
        self._tried = float("-inf")
        self._where = [chosen["url"], chosen["user"], chosen["notice"]]
        try:
            self._done = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._done = {}

    def forget(self) -> None:
        self._done, self._tried = {}, float("-inf")

    def once(self, now: float) -> None:
        try:
            data = (self._folder / BACKUP_FILE).read_bytes()
            head = json.loads(data)
        except (OSError, ValueError):
            return
        this = {"version": head["version"], "locked": head["time"], "where": self._where}
        if {key: self._done.get(key) for key in this} == this:
            self._status["automatic backup"] = {"ok": True, "text": self._done["text"], "time": self._done["time"]}
            return
        if now - self._tried < RETRY_SECONDS:
            return
        self._tried = now
        name = f"firewall-{self._host}-{time.strftime('%Y-%m-%d', time.localtime(head['time']))}-v{head['version']}.fwbackup"
        try:
            if self._chosen["notice"]:
                if not self._notice:
                    raise ValueError("its email notification is gone")
                self._mail(self._notice, _secret(self._notice["secret"], self._secrets), f"Backup of the firewall {self._host}", "The settings of your firewall are in the file. It opens on the page Backup, with your passphrase.", (name, data))
            else:
                self._upload(self._chosen, _secret(self._chosen["secret"], self._secrets), name, data)
        except ValueError as error:
            self._status["automatic backup"] = {"ok": False, "text": str(error)[:200], "time": int(now)}
            log.warning("automatic backup: %s", error)
            return
        self._done = {**this, "text": name, "time": int(now)}
        self._status["automatic backup"] = {"ok": True, "text": name, "time": int(now)}
        write_file(self._file, json.dumps(self._done))


# --- other firewalls ---


def _watch(entries: list[dict], said: collections.deque, run: Path, state: Path, settings_from: str | None = None) -> None:
    """Does not return."""
    found = others.Others(entries, state, _secret)
    if settings_from is None:
        (run / GIVEN_FILE).unlink(missing_ok=True)
    while True:
        if not STANDBY.exists():  # of two firewalls, the one that works does it
            now = time.time()
            said.extend((now, text) for text in found.once(now))
            write_file(run / OTHERS_FILE, json.dumps(found.status), 0o640)
            if settings_from is not None:
                write_file(run / GIVEN_FILE, json.dumps(found.settings(settings_from)), 0o640)
        time.sleep(others.SECONDS)


# --- the log ---


def line_of(entry: dict, host: str) -> bytes:
    """One line of the journal in the format of syslog (RFC 5424)."""
    moment = int(entry.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6
    level = entry.get("PRIORITY", "6")
    level = int(level) if isinstance(level, str) and level in "01234567" and level else 6
    text = entry.get("MESSAGE", "")
    text = text if isinstance(text, str) else "".join(map(chr, text)) if isinstance(text, list) else ""
    name = re.sub(r"[^!-~]", "_", entry.get("SYSLOG_IDENTIFIER") or "firewall")[:48]
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(moment)) + f".{int(moment % 1 * 1000):03d}Z"
    return f"<{(0 if entry.get('_TRANSPORT') == 'kernel' else 3) * 8 + level}>1 {stamp} {host} {name} {entry.get('_PID', '-')} - - {' '.join(text.split())}".encode()[:8000]


def forward_log(chosen: dict, status: dict) -> None:
    """Send every line of the firewall to another machine. Does not return."""
    command = ["journalctl", "-f", "-n", "0", "-o", "json", "-u", "fwcore-*", "+", "_TRANSPORT=kernel"]
    host = re.sub(r"[^A-Za-z0-9.-]", "-", socket.gethostname()) or "firewall"
    while True:
        try:
            with _journal(command) as lines, _syslog(chosen) as out:
                status["remote log"] = {"ok": True, "text": f"sending to {chosen['server']}", "time": int(time.time())}
                for text in lines:
                    with contextlib.suppress(ValueError):
                        entry = json.loads(text)
                        if entry.get("_TRANSPORT") == "kernel" and not str(entry.get("MESSAGE", "")).startswith("fwcore "):
                            continue
                        line = line_of(entry, host)
                        out.sendall(line + b"\n" if chosen["protocol"] == "tcp" else line)
        except OSError as error:
            status["remote log"] = {"ok": False, "text": str(error)[:200], "time": int(time.time())}
        time.sleep(15)


@contextlib.contextmanager
def _journal(command):
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, errors="replace")
    try:
        yield process.stdout
    finally:
        process.kill()
        process.wait()
        process.stdout.close()


def _syslog(chosen: dict) -> socket.socket:
    kind = socket.SOCK_STREAM if chosen["protocol"] == "tcp" else socket.SOCK_DGRAM
    family, _, _, _, address = socket.getaddrinfo(chosen["server"], chosen["port"], socket.AF_INET, kind)[0]
    s = socket.socket(family, kind)
    try:
        s.settimeout(10)
        s.connect(address)
    except OSError:
        s.close()
        raise
    return s


def serve(settings: str, run: Path = RUN, state: Path = STATE) -> None:
    chosen = json.loads(Path(settings).read_text(encoding="utf-8"))
    status: dict[str, dict] = {}
    names, notices = Names(chosen["dns"], status, state), Notices(chosen["notices"], status, state)
    backups = Backups(chosen["backup"], chosen["notices"], status, state) if chosen.get("backup") else None
    if chosen["syslog"]:
        threading.Thread(target=forward_log, args=(chosen["syslog"], status), daemon=True).start()
    said: collections.deque = collections.deque(maxlen=200)
    (run / OTHERS_FILE).unlink(missing_ok=True)
    if chosen.get("others"):
        threading.Thread(target=_watch, args=(chosen["others"], said, run, state, chosen.get("settings_from")), daemon=True).start()
    looked, before = 0.0, None
    wake = threading.Event()  # the button "Send a test"
    signal.signal(signal.SIGUSR1, lambda *_: wake.set())
    while True:
        now = time.time()
        if wake.is_set():
            wake.clear()
            notices.test(now)
            names.forget()
            if backups:
                backups.forget()
            looked = 0.0
        if chosen["dns"] and (now - looked >= ADDRESS_SECONDS or now < looked):
            names.once(now)
            looked = now
        while said:
            when, text = said.popleft()
            notices.tell("firewall", text, when)
        notices.once(now)
        if backups:
            backups.once(now)
        text = json.dumps(dict(status))
        if text != before:
            write_file(run / "status.json", text, 0o640)
            before = text
        wake.wait(5)
