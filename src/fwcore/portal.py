"""The page where guests sign in before they reach the internet.

It runs as a service of its own, without any rights, because every guest can talk to it. It only writes down who
signed in; fwcore-helper reads that and opens the way. A guest is known by the hardware address of the device, so
somebody who copies the address of a signed-in device gets in too. No such page can prevent that.
"""
import datetime
import hmac
import html
import http.server
import json
import logging
import threading
import time
import urllib.parse
from pathlib import Path

from .model import PORTAL_PORT, Config
from .page import SECONDS, Server
from .store import write_file

PORTAL_FILE, ENDED_FILE = "portal.json", "portal-ended.json"
SESSIONS = Path("/var/lib/fwcore-portal/sessions.json")
WRONG, WRONG_NETWORK, WRONG_SECONDS = 10, 200, 600  # wrong codes of one device, and of a whole network, in this time
MOST_SESSIONS, MOST_BODY = 20000, 2000
log = logging.getLogger("fwcore")
_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>:root{{color-scheme:light dark;scrollbar-width:none}}body{{margin:0;background:#f6f7f9;color:#212327;font:16px/1.5 system-ui,sans-serif}}main{{max-width:26rem;margin:12vh auto 0;padding:2rem;box-sizing:border-box;background:#fff;border:1px solid #dcdee3;border-radius:6px}}
h1{{margin:0 0 1rem;font-size:1.4rem}}p{{margin:0 0 1rem;overflow-wrap:anywhere;white-space:pre-line}}label{{display:block;margin:0 0 1rem}}input{{display:block;width:100%;box-sizing:border-box;margin-top:.25rem;padding:.7rem;font:inherit;border:1px solid #868d9a;border-radius:4px;background:transparent;color:inherit}}
button{{width:100%;padding:.8rem;font:inherit;border:0;border-radius:4px;background:#006fff;color:#fff}}.bad{{color:#c0342b}}
@media(prefers-color-scheme:dark){{body{{background:#131416;color:#dee0e3}}main{{background:#1c1e21;border-color:#33363b}}.bad{{color:#ff8a80}}}}</style></head>
<body><main><h1>{title}</h1>{body}</main></body></html>
"""


def render(config: Config) -> dict[str, str]:
    portal = config.guest_portal
    if not portal:
        return {}
    return {PORTAL_FILE: json.dumps({"networks": list(portal.networks), "title": portal.title, "text": portal.text, "hours": portal.hours, "codes": list(portal.codes)}, indent=2) + "\n"}


def neighbor(address: str, table: str = "/proc/net/arp") -> tuple[str, str] | None:
    """(network, hardware address) of a device that just talked to us."""
    for line in Path(table).read_text(encoding="ascii").splitlines()[1:]:
        parts = line.split()
        if len(parts) == 6 and parts[0] == address and parts[3] != "00:00:00:00:00:00":
            return parts[5], parts[3].lower()
    return None


class Guests:
    """Who signed in, and until when."""

    def __init__(self, chosen: dict, file: Path = SESSIONS, ended: Path = Path("/etc/fwcore") / ENDED_FILE, clock=time.time):
        self._chosen, self._file, self._ended, self._clock = chosen, file, ended, clock
        self._mutex, self._wrong = threading.Lock(), []
        try:
            self._all = {(entry["network"], entry["mac"]): entry for entry in json.loads(file.read_text(encoding="utf-8"))}
        except (OSError, ValueError, TypeError, KeyError):
            self._all = {}

    def _now(self) -> dict:
        """Those whose time is not over, and whom no admin signed out."""
        now = self._clock()
        try:
            ended = json.loads(self._ended.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            ended = {}
        self._all = {key: entry for key, entry in self._all.items() if now < entry["until"] and entry["start"] > ended.get(" ".join(key), 0)}
        return self._all

    def until(self, device: tuple[str, str]) -> float | None:
        with self._mutex:
            entry = self._now().get(device)
            return entry["until"] if entry else None

    def sign_in(self, device: tuple[str, str], address: str, code: str) -> str | None:
        """Let the device in, or say why not."""
        now = self._clock()
        if device[0] not in self._chosen["networks"]:
            return "This network needs no sign-in."
        with self._mutex:
            everybody, entry, hours = self._now(), None, self._chosen["hours"]
            if self._chosen["codes"]:
                self._wrong = [(when, who) for when, who in self._wrong if now - when < WRONG_SECONDS]
                if sum(who == device for _, who in self._wrong) >= WRONG or sum(who[0] == device[0] for _, who in self._wrong) >= WRONG_NETWORK:
                    return "Too many wrong codes. Try again in a few minutes."
                typed = code.strip().lower().encode()
                entry = next((entry for entry in self._chosen["codes"] if hmac.compare_digest(entry["code"].lower().encode(), typed)), None)
                if not entry:
                    self._wrong.append((now, device))
                    return "This code is not right."
                if entry["until"] and datetime.datetime.fromtimestamp(now).date().isoformat() > entry["until"]:
                    return "This code is not valid any more."
                if entry["devices"] and sum(other["code"] == entry["name"] and key != device for key, other in everybody.items()) >= entry["devices"]:
                    return "This code is in use on as many devices as it allows."
                hours = entry["hours"]
            if len(everybody) >= MOST_SESSIONS:
                return "Too many devices are signed in. Ask the person who runs this network."
            end = now + hours * 3600
            if entry and entry["until"]:
                end = min(end, datetime.datetime.combine(datetime.date.fromisoformat(entry["until"]), datetime.time.max).timestamp())
            everybody[device] = {"network": device[0], "mac": device[1], "address": address, "code": entry["name"] if entry else None, "start": now, "until": end}
            write_file(self._file, json.dumps(list(everybody.values())), 0o644)
        log.info("guest %s (%s) on %s signed in%s", address, device[1], device[0], f" with {entry['name']}" if entry else "")
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    timeout = SECONDS
    server_version, sys_version = "firewall", ""

    def _send(self, status: int, body: str = "", **headers) -> None:
        self.close_connection = True
        title = html.escape(self.server.chosen["title"] or "Welcome")
        page = _PAGE.format(title=title, body=body).encode() if body else b""
        self.send_response(status)
        for name, value in {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(page)), "Cache-Control": "no-store", "Connection": "close", "Referrer-Policy": "no-referrer",
                            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", **headers}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)

    def _connected(self, until: float) -> None:
        self._send(200, f"<p>You are connected until {html.escape(time.strftime('%A, %B %d, %H:%M', time.localtime(until)))}. You can close this page.</p>")

    def _form(self, problem: str = "") -> None:
        chosen = self.server.chosen
        text = f"<p>{html.escape(chosen['text'])}</p>" if chosen["text"] else ""
        wrong = f'<p class="bad" role="alert">{html.escape(problem)}</p>' if problem else ""
        code = '<label>Code<input name="code" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus required></label>' if chosen["codes"] else ""
        self._send(200, f'{text}{wrong}<form method="post" action="/">{code}<button>{"Connect" if code else "Accept and connect"}</button></form>')

    def _here(self) -> bool:
        """Whether the browser asked for this page itself, and not for a site that led here."""
        return self.headers.get("Host", "") == "{}:{}".format(*self.connection.getsockname()[:2])

    def do_GET(self):
        if not self._here():
            return self._send(302, Location="http://{}:{}/".format(*self.connection.getsockname()[:2]))
        device = self.server.find(self.client_address[0])
        until = self.server.guests.until(device) if device else None
        return self._connected(until) if until else self._form()

    do_HEAD = do_GET

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not self._here() or self.headers.get("Origin", "null") not in ("null", f"http://{self.headers['Host']}") or not length.isdecimal() or int(length) > MOST_BODY:
            return self._send(400, "<p>This did not work. Open the page again.</p>")
        fields = urllib.parse.parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
        address = self.client_address[0]
        device = self.server.find(address)
        problem = self.server.guests.sign_in(device, address, fields.get("code", [""])[0]) if device else "The firewall does not see your device. Connect to the network again."
        return self._form(problem) if problem else self._connected(self.server.guests.until(device))

    def log_message(self, *_):
        pass


class Portal(Server):
    def __init__(self, chosen: dict, guests: Guests, address=("0.0.0.0", PORTAL_PORT), find=neighbor):  # noqa: S104  (nftables lets in only the guest networks)
        self.chosen, self.guests, self.find = chosen, guests, find
        super().__init__("", address)
        self.RequestHandlerClass = _Handler


def serve(settings: str) -> None:
    chosen = json.loads(Path(settings).read_text(encoding="utf-8"))
    Portal(chosen, Guests(chosen)).serve_forever()
