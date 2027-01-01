"""The unprivileged web app: HTTPS, login, and a small JSON API for the pages."""
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
from collections import Counter
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import segno

from . import __version__, countries, lists, others, page, pagecert, shared, speedtest, terminal
from .auth import ROLES, Auth, AuthError, Ignored, Locked
from .backup import BackupError, unseal
from .compiler import compile_config
from .diff import compare
from .engine import DEFAULT_SECONDS, MAX_ENTRIES, ApplyError
from .helper import SOCKET, ask
from .model import ConfigError, parse
from .monitor import RANGES, Reader
from .store import write_file
from . import ike, openvpn
from .vpn import device_file, device_networks, read_service, site_file

IDLE_SECONDS = 30 * 60
SESSION_SECONDS = 12 * 3600
MAX_BODY, MAX_UPDATE = 1024 * 1024, 24 * 1024 * 1024  # the file of a new version is larger than all else
MAX_CONNECTIONS, MAX_FROM_ONE = 64, 24  # in all, and from one address
COOKIE = "__Host-fwcore"
_STATIC = Path(__file__).parent / "static"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/vpn.js": ("vpn.js", "text/javascript; charset=utf-8"),
    "/look.js": ("look.js", "text/javascript; charset=utf-8"),
    "/devices.js": ("devices.js", "text/javascript; charset=utf-8"),
    "/ports.js": ("ports.js", "text/javascript; charset=utf-8"),
    "/others.js": ("others.js", "text/javascript; charset=utf-8"),
    "/map.js": ("map.js", "text/javascript; charset=utf-8"),
    "/pair.js": ("pair.js", "text/javascript; charset=utf-8"),
    "/intrusion.js": ("intrusion.js", "text/javascript; charset=utf-8"),
    "/extras.js": ("extras.js", "text/javascript; charset=utf-8"),
    "/icons.js": ("icons.js", "text/javascript; charset=utf-8"),
    "/policies.js": ("policies.js", "text/javascript; charset=utf-8"),
    "/removing.js": ("removing.js", "text/javascript; charset=utf-8"),
    "/search.js": ("search.js", "text/javascript; charset=utf-8"),
    "/updates.js": ("updates.js", "text/javascript; charset=utf-8"),
    "/vlans.js": ("vlans.js", "text/javascript; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
log = logging.getLogger("fwcore")


class Sessions:
    """Signed-in browsers. Kept in memory: a restart signs everyone out."""

    def __init__(self, clock=time.monotonic):
        self._clock, self._mutex, self._all = clock, threading.Lock(), {}

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def start(self, user: str) -> tuple[str, dict]:
        token, now = secrets.token_urlsafe(32), self._clock()
        session = {"user": user, "csrf": secrets.token_urlsafe(24), "started": now, "seen": now}
        with self._mutex:
            self._all[self._key(token)] = session
        return token, session

    def find(self, token: str | None, touch: bool = True) -> dict | None:
        if not token:
            return None
        with self._mutex:
            key, now = self._key(token), self._clock()
            session = self._all.get(key)
            if session is None:
                return None
            if now - session["seen"] > IDLE_SECONDS or now - session["started"] > SESSION_SECONDS:
                del self._all[key]
                return None
            if touch:
                session["seen"] = now
            return session

    def end(self, token: str | None) -> None:
        with self._mutex:
            self._all.pop(self._key(token or ""), None)

    def end_user(self, user: str) -> None:
        with self._mutex:
            self._all = {key: session for key, session in self._all.items() if session["user"] != user}

    def end_all(self) -> None:
        with self._mutex:
            self._all.clear()


class _Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class _Handler(BaseHTTPRequestHandler):
    timeout = 15
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "fwcore", ""

    # --- connection ---

    def setup(self):
        # Same clock as the privileged service: CLOCK_MONOTONIC is system-wide.
        self.opened_at = time.monotonic()
        self.request.settimeout(self.timeout)
        # The handshake runs in this thread, so a slow client holds up nobody else.
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        self.server.open_connections.add(self.request)
        super().setup()

    def finish(self):
        self.server.open_connections.discard(self.request)
        try:
            super().finish()
        finally:
            self.request.close()

    def _close_other_connections(self) -> None:
        """After a change, every browser has to come back over a new connection."""
        for other in list(self.server.open_connections):
            if other is not self.request:
                try:
                    other.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    # --- replies ---

    def _send(self, status: int, kind: str, body: bytes, cookie: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _POLICY)
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if cookie is not None:
            self.send_header("Set-Cookie", f"{COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict" + ("" if cookie else "; Max-Age=0"))
        if time.monotonic() < self.server.fresh_until:
            self.close_connection = True
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data, cookie: str | None = None) -> None:
        self._send(status, "application/json", json.dumps(data).encode(), cookie)

    # --- requests ---

    def do_GET(self):
        if self.path in FILES:
            name, kind = FILES[self.path]
            return self._send(200, kind, (_STATIC / name).read_bytes())
        self._route("GET", None)

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch("[0-9]{1,8}", length) or int(length) > (MAX_UPDATE if self.path == "/api/updates/file" and self.server.sessions.find(self._token()) else MAX_BODY):
            self.close_connection = True  # the body was not read
            return self._json(413, {"error": "The request is too large"})
        body = self.rfile.read(int(length))
        try:
            # Other sites can send plain forms, but not JSON with our origin.
            if self.headers.get_content_type() != "application/json":
                raise _Refused(415, "Send JSON")
            if self.headers.get("Origin") != "https://" + self.headers.get("Host", ""):
                raise _Refused(403, "This request came from another site")
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError
        except _Refused as error:
            return self._json(error.status, {"error": str(error)})
        except (ValueError, RecursionError):
            return self._json(400, {"error": "Bad request"})
        self._route("POST", data)

    def _route(self, method: str, data) -> None:
        action, needed = _ROUTES.get((method, self.path), (None, None))
        try:
            if action is None:
                raise _Refused(404, "Not found")
            # Background refreshes do not keep an unattended session alive.
            self.session = self.server.sessions.find(self._token(), touch=self.headers.get("X-Background") is None)
            self.role = self.server.auth.role(self.session["user"]) if self.session else None
            if self.role is None:
                self.session = None  # the user is gone
            if needed:
                if self.session is None:
                    raise _Refused(401, "Sign in first")
                if method == "POST" and not hmac.compare_digest(
                    self.headers.get("X-CSRF-Token", "").encode("latin-1", "replace"), self.session["csrf"].encode()
                ):
                    raise _Refused(403, "Reload the page and try again")
                if ROLES.index(self.role) < ROLES.index(needed):
                    raise _Refused(403, f"Your role is {self.role}. This needs the role {needed}")
            action(self, data)
        except _Refused as error:
            self._json(error.status, {"error": str(error)})
        except (ApplyError, ConfigError) as error:
            self._json(409, {"error": str(error)})
        except AuthError as error:
            self._json(403, {"error": str(error)})
        except (ConnectionError, TimeoutError, ssl.SSLError):
            raise  # the browser went away
        except Exception:
            log.exception("%s %s failed", method, self.path if action else "a request")
            self._json(500, {"error": "Something went wrong on the firewall. The system log says more: journalctl -u fwcore-web"})

    def _token(self) -> str | None:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        except CookieError:
            return None
        return cookie.value if cookie else None

    def _who(self, user: str | None = None) -> dict:
        return {"user": user or (self.session or {}).get("user") or "confirm link", "source": self.client_address[0]}

    def _ask(self, action: str, **arguments):
        return ask(action, self.server.helper, **arguments)

    def _record(self, event: str, user=None, detail: str = "") -> None:
        self._ask("audit_add", event=event, who=self._who(str(user)[:64] or "unknown" if user is not None else None), detail=detail)

    def log_message(self, *args):
        pass

    # --- actions ---

    def session_info(self, _):
        self._json(200, {
            "has_admin": self.server.auth.has_account(),
            "user": self.session["user"] if self.session else None,
            "role": self.role,
            "csrf": self.session["csrf"] if self.session else None,
        })

    def setup_start(self, data):
        setup = self.server.auth.setup(data.get("code"))
        link = f"otpauth://totp/Firewall:{setup['user'] or 'admin'}?secret={setup['secret']}&issuer=Firewall"
        self._json(200, {"user": setup["user"], "role": setup["role"], "outside": setup.get("outside", False), "secret": setup["secret"], "qr": segno.make(link, micro=False).svg_data_uri(scale=4, border=3, light="#fff")})

    def _signed_in(self, user: str) -> None:
        token, session = self.server.sessions.start(user)
        self._json(200, {"user": user, "csrf": session["csrf"]}, cookie=token)

    def setup_finish(self, data):
        invited = self.server.auth.setup(data.get("code"))["user"]
        user = self.server.auth.finish_setup(*(data.get(k) for k in ("code", "user", "password", "otp")))
        if invited:
            self.server.sessions.end_user(user)
        else:
            self.server.sessions.end_all()  # the console takes over: whoever was signed in is out
        self._record("login created" if invited else "admin set up", user)
        self._signed_in(user)

    def login(self, data):
        try:
            user = self.server.auth.login(*(data.get(k) for k in ("user", "password", "otp")), self.client_address[0])
        except Ignored:
            raise
        except AuthError as error:
            self._record("locked" if isinstance(error, Locked) else "login failed", data.get("user"))
            raise
        self._record("login", user)
        self._signed_in(user)

    def logout(self, _):
        self.server.sessions.end(self._token())
        self._record("logout")
        self._json(200, {}, cookie="")

    def users(self, _):
        self._json(200, self.server.auth.users())

    def user_invite(self, data):
        user = data.get("user")
        code = self.server.auth.invite(self.session["user"], user, data.get("role"), data.get("until"), data.get("outside"))
        self._record("login link made", detail=f"for {user}, {next(u['role'] for u in self.server.auth.users() if u['user'] == user)}")
        self._json(200, {"code": code})

    def user_role(self, data):
        user, role, until = data.get("user"), data.get("role"), data.get("until")
        self.server.auth.set_role(self.session["user"], user, role, until)
        self._record("role changed", detail=f"{user} is now {role}" + (f", until {until}" if until else ""))
        self._json(200, {})

    def user_delete(self, data):
        user = data.get("user")
        self.server.auth.remove(self.session["user"], user)
        self.server.sessions.end_user(user)
        self._record("user deleted", detail=user)
        self._json(200, {})

    def overview(self, _):
        found, days = self._ask("overview"), pagecert.show(self.server.folder)["days"]
        if days < pagecert.SOON:
            found["warnings"].append(f"the certificate of this page {'has ended' if days < 0 else f'ends in {days} days'}. See Network, Certificate of this page")
        self._json(200, found)

    def certificate(self, _):
        self._json(200, pagecert.show(self.server.folder))

    def change_certificate(self, data):
        way = data.get("way")
        try:
            if way == "bring":
                text = pagecert.read(data.get("certificate"), data.get("key"))
            elif way == "make":
                addresses = [address.split("/")[0] for item in self._ask("overview")["interfaces"] for address in item["addresses"]]
                name = socket.gethostname()
                text = pagecert.make([*([name] if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", name) else []), *(address for address in addresses if ":" not in address)])
            elif way == "first":
                text = None
            else:
                raise _Refused(400, "Bad request")
            pagecert.keep(self.server.tls, self.server.folder, text)
        except pagecert.CertificateError as error:
            raise _Refused(400, str(error)) from None
        self._record("certificate of the page", detail={"bring": "a new one was brought", "make": "a new one was made", "first": "the first one is back"}[way])
        self._json(200, pagecert.show(self.server.folder))

    def audit(self, _):
        self._json(200, self._ask("audit_read", limit=300))

    def preview(self, data):
        rules = compile_config(parse(data.get("config")))
        self._json(200, {"rules": rules, "changes": compare(self._ask("overview")["config"], data["config"])})

    def versions(self, _):
        self._json(200, self._ask("versions"))

    def programs(self, _):
        self._json(200, self._ask("programs"))

    def go_back(self, data):
        self._json(200, self._ask("go_back", program=data.get("version"), who=self._who()))

    def updates(self, _):
        self._json(200, self._ask("updates"))

    def _unlocked(self) -> bool:
        return time.monotonic() < self.session.get("admin_until", 0)

    def update_file(self, data):
        """A new version can do everything on this machine, so it needs the password and phone code again."""
        if not self._unlocked():
            return self._json(200, {"needs": "admin"})
        self._json(200, self._ask("take_update", file=data.get("file"), who=self._who()))

    def update(self, data):
        what = data.get("what")
        if what == "firewall" and not self._unlocked():
            return self._json(200, {"needs": "admin"})
        self._json(200, self._ask("update", what=what, sha256=data.get("sha256"), who=self._who()))

    def power(self, data):
        self._json(200, self._ask("power", what=data.get("what"), who=self._who()))

    def compare(self, data):
        self._json(200, self._ask("compare", old=data.get("old"), new=data.get("new")))

    def devices(self, _):
        self._json(200, self._ask("devices"))

    def leases(self, _):
        self._json(200, self._ask("leases"))

    def dashboard(self, _):
        reader, tested = self.server.reader, None
        try:
            tested = json.loads((self.server.folder / "speedtest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass  # there was no test yet
        self._json(200, {
            "machine": {"name": socket.gethostname(), "version": __version__, "uptime": int(time.clock_gettime(time.CLOCK_BOOTTIME))},
            "live": reader.live(), "series": reader.series(self.path.rpartition("/")[2]), "speedtest": tested, "devices": self._ask("devices"),
        })

    def speed_test(self, _):
        if not self.server.testing.acquire(blocking=False):
            raise ApplyError("A speed test is running already")
        try:
            found = speedtest.run()
            write_file(self.server.folder / "speedtest.json", json.dumps(found))
        except OSError as error:
            raise ApplyError(str(error)) from None
        finally:
            self.server.testing.release()
        self._json(200, found)

    def activity(self, data):
        hours, device = data.get("hours"), data.get("device")
        if hours not in (1, 24, 7 * 24, 30 * 24) or not isinstance(device, str | None):
            raise _Refused(400, "Bad request")
        self._json(200, {**self.server.reader.activity(hours, device), "devices_known": self._ask("devices")})

    def blocked(self, data):
        hours = data.get("hours")
        if hours not in (1, 24, 7 * 24, 30 * 24):
            raise _Refused(400, "Bad request")
        self._json(200, {"rows": self.server.reader.blocked(hours), "devices_known": self._ask("devices")})

    def block_certificate(self, _):
        self._json(200, page.certificate())

    def countries(self, _):
        self._json(200, countries.state())

    def lists(self, _):
        self._json(200, lists.state())

    def reports(self, _):
        self._json(200, self._ask("reports", test=False, who=self._who()))

    def test_reports(self, _):
        self._json(200, self._ask("reports", test=True, who=self._who()))

    def secret(self, data):
        self._json(200, self._ask("save_secret", value=data.get("value"), who=self._who()))

    def websites(self, _):
        self._json(200, self._ask("websites"))

    def others(self, _):
        self._json(200, self._ask("others"))

    def watch_code(self, _):
        code, keep = others.make_code(pagecert.current(self.server.folder), self.server.server_address[1])
        self._record("watch code made", detail="for another firewall that watches this one")
        self._json(200, {"code": code, "keep": keep})

    def watched(self, _):
        """For another firewall, which signs in with its code. Only a few numbers, no names and no addresses of devices."""
        if not others.allowed(self.headers.get("Authorization"), self._ask("watched_by")["code"]):
            raise _Refused(401, "This code does not count")
        reader, state = self.server.reader, self._ask("overview")
        live, rows = reader.live() or {}, reader.series("hour")["rows"]
        speed, answers = (live.get("speeds") or [[0, 0]])[-1], [ms for ms in (live.get("sites") or {}).values() if ms is not None]
        busy = rows[-1][-3:] if rows else [None] * 3
        self._json(200, {"name": socket.gethostname(), "version": __version__, "uptime": int(time.clock_gettime(time.CLOCK_BOOTTIME)), "pending": state["pending"] is not None, "warnings": len(state["warnings"]),
                         "devices": sum(1 for device in self._ask("devices") if device["online"]), "down": speed[0], "up": speed[1], "latency": min(answers, default=None),
                         "processor": busy[0], "memory": busy[1], "heat": busy[2], **({"internet": bool(answers)} if live else {})})

    def shared(self, _):
        """For another firewall too: the settings that the admin chose for it."""
        found = self._ask("settings_given")
        if not others.allowed(self.headers.get("Authorization"), found["code"]):
            raise _Refused(401, "This code does not count")
        self._json(200, found["settings"])

    def routing(self, _):
        self._json(200, self._ask("routing"))

    def pair(self, _):
        self._json(200, self._ask("pair"))

    def threats(self, _):
        self._json(200, self._ask("threats"))

    def guests(self, _):
        self._json(200, self._ask("guests"))

    def end_guest(self, data):
        self._json(200, self._ask("end_guest", network=data.get("network"), mac=data.get("mac"), who=self._who()))

    def wake(self, data):
        self._json(200, self._ask("wake", mac=data.get("mac"), who=self._who()))

    def dns_filter(self, _):
        self._json(200, self._ask("dns_filter"))

    def vpn(self, _):
        self._json(200, self._ask("vpn"))

    def vpn_device(self, data):
        """Add a device to a draft, and answer with its settings. The private key is not kept anywhere here."""
        key, public, app = "", data.get("public_key"), data.get("app")
        if app == "openvpn":
            name = "k" + secrets.token_hex(8)
            key, cert, public = openvpn.certificate(name, False)
        elif app in ("apple", "android"):
            key, cert, kept = ike.device(f"m{secrets.token_hex(8)}.vpn")
            public = kept["public_key"]
        elif not public:
            key = _wg("genkey")
            public = _wg("pubkey", key)
        draft = data.get("config")
        if not isinstance(draft, dict) or not isinstance(draft.get("vpn_devices"), list):
            raise ApplyError("Set up the VPN first")
        device = {"name": data.get("name"), "address": data.get("address"), "public_key": public, **({"user": data["user"]} if data.get("user") else {}), **({"openvpn": name} if app == "openvpn" else {})}
        if app in ("apple", "android"):
            device |= {**kept, "networks": ["0.0.0.0/0"]}
        config = parse({**draft, "vpn_devices": [*draft["vpn_devices"], device]})
        if config.vpn is None:
            raise ApplyError("Turn the VPN on first")
        if app == "openvpn" and config.openvpn is None:
            raise ApplyError("Turn OpenVPN on first")
        if app in ("apple", "android") and config.ike is None:
            raise ApplyError("Turn on the VPN that is built into devices first")
        part = config.openvpn if app == "openvpn" else config.ike if app in ("apple", "android") else config.vpn
        made = next((other for other in part.devices if other.name == device["name"]), None)
        if made is None:
            raise ApplyError("This user is turned off. Turn the user on first")
        if app == "openvpn":
            networks = device_networks(config, made, self._ask("overview")["interfaces"])
            self._json(200, {"device": device, "file": openvpn.device_file(config, key, cert, self._ask("openvpn"), networks, data.get("everything") is True), "qr": None})
            return
        if app in ("apple", "android"):
            if data.get("everything") is not True:
                device["networks"] = device_networks(config, made, self._ask("overview")["interfaces"])
            trust = base64.b64decode(self._ask("ike")["certificate"])
            file, password = (ike.apple(config.vpn.endpoint, config.ike.address, device["name"], key, cert, trust, device["networks"]), None) if app == "apple" else ike.android(config.vpn.endpoint, device["name"], key, cert, trust)
            self._json(200, {"device": device, "file": file.decode(), "password": password, "app": app, "qr": None})
            return
        text = device_file(config, made, key, self._ask("vpn")["public_key"], self._ask("overview")["interfaces"], data.get("everything") is True)
        qr = segno.make(text, micro=False).svg_data_uri(scale=4, border=3, light="#fff") if key else None
        self._json(200, {"device": device, "file": text, "qr": qr})

    def vpn_site(self, data):
        """The settings for the router of another site. Without a key we make one, and do not keep the private part."""
        key, draft, site = "", data.get("config"), data.get("site")
        if not isinstance(draft, dict) or not isinstance(draft.get("vpn_sites"), list) or not isinstance(site, dict):
            raise _Refused(400, "Bad request")
        if not site.get("public_key"):
            key = _wg("genkey")
            site = {**site, "public_key": _wg("pubkey", key)}
        config = parse({**draft, "vpn_sites": [*(other for other in draft["vpn_sites"] if not isinstance(other, dict) or other.get("name") != site.get("name")), {**site, "enabled": True}]})
        if config.vpn is None:
            raise ApplyError("Turn the VPN on first")
        made = next(other for other in config.vpn.sites if other.name == site["name"])
        text = site_file(config, made, key, self._ask("vpn")["public_key"], self._ask("overview")["interfaces"])
        self._json(200, {"site": site, "file": text, "made": bool(key)})

    def vpn_service(self, data):
        """Add a VPN service to a draft from its file. The private key goes to the privileged service, and nowhere else."""
        draft, made = data.get("config"), read_service(data.get("file"))
        if not isinstance(draft, dict) or not isinstance(draft.get("vpn_services"), list):
            raise _Refused(400, "Bad request")
        private, preshared = made.pop("private"), made.pop("preshared")
        service = {"name": data.get("name"), **made, "key": self._wg_public(private), "preshared": bool(preshared)}
        parse({**draft, "vpn_services": [*draft["vpn_services"], service]})
        self._ask("vpn_key", private=private, preshared=preshared, who=self._who())
        self._json(200, {"service": service})

    def port_login(self, data):
        """How a port signs in. The password or key goes to the privileged service, and nowhere else."""
        self._json(200, self._ask("save_port_login", method=data.get("method"), password=data.get("password") or "", certificates=data.get("certificates") or "", who=self._who()))

    def vpn_openvpn_site(self, data):
        """The file of another site. It holds keys, so it goes to the privileged service, and nowhere else."""
        self._json(200, self._ask("save_ovpn", file=data.get("file"), user=data.get("user") or "", password=data.get("password") or "", who=self._who()))

    def vlans(self, data):
        # The secrets are for those who set up the switches.
        self._json(200, self._ask("vlans", addresses=data.get("addresses") if self.role != "Auditor" else []))

    @staticmethod
    def _wg_public(private: str) -> str:
        return _wg("pubkey", private)

    def terminal(self, data):
        try:
            text = data.get("text")
            name = terminal.words_of(text)[0]
            command = terminal.COMMANDS[name]
            admin = self.role == "Admin" and self._unlocked()
            if command.admin and self.role != "Admin":
                raise terminal.TerminalError(f"Your role is {self.role}. This command needs the role Admin.")
            if command.admin and not admin:
                return self._json(200, {"needs": "admin"})
            if command.admin and data.get("yes") is not True:
                return self._json(200, {"needs": "yes", "warning": command.warning})
            if command.here:
                if not self.server.terminals.acquire(blocking=False):
                    raise terminal.TerminalError("Too many commands are running. Try again in a moment.")
                try:
                    return self._json(200, {"text": terminal.run(text)})
                finally:
                    self.server.terminals.release()
            self._json(200, {"text": self._ask("terminal", text=text, admin=admin, who=self._who())})
        except terminal.TerminalError as error:
            self._json(409, {"error": str(error)})

    def terminal_unlock(self, data):
        """The same check as signing in, with the same lock after wrong tries."""
        if data.get("lock") is True:
            self.session["admin_until"] = 0
            return self._json(200, {"seconds": 0})
        try:
            self.server.auth.login(self.session["user"], data.get("password"), data.get("otp"))
        except AuthError as error:
            self._record("locked" if isinstance(error, Locked) else "login failed")
            raise
        self.session["admin_until"] = time.monotonic() + terminal.ADMIN_SECONDS
        self._record("terminal unlocked")
        self._json(200, {"seconds": terminal.ADMIN_SECONDS})

    def traffic(self, _):
        self._json(200, self._with_countries(self._ask("traffic", limit=300)))

    def all_traffic(self, _):
        self._json(200, self._with_countries(self._ask("traffic", limit=MAX_ENTRIES, older=True)))

    def _with_countries(self, entries):
        found = self.server.places.countries(entry[key] for entry in entries for key in ("source", "destination"))
        return [{**entry, "source_country": found.get(entry["source"]), "destination_country": found.get(entry["destination"])} for entry in entries] if found else entries

    def events(self, _):
        self._json(200, self.server.reader.events())

    def all_audit(self, _):
        self._json(200, self._ask("audit_read", limit=MAX_ENTRIES))

    def backup(self, _):
        config = self._ask("overview")["config"]
        if config is None:
            raise ApplyError("There is no configuration to back up yet")
        self._record("backup")
        self._json(200, {"firewall_backup": 1, "created": int(time.time()), "config": config})

    def open_backup(self, data):
        """Check a backup file. It becomes a draft, so it goes through review and safe apply."""
        backup = data.get("backup")
        if isinstance(backup, dict) and backup.get("kind"):  # a locked one
            try:
                backup = json.loads(unseal(json.dumps(backup), str(data.get("passphrase") or "")))
            except BackupError as error:
                raise ApplyError(str(error)) from None
        if not isinstance(backup, dict) or backup.get("firewall_backup") != 1:
            raise ApplyError("This file is not a backup of this firewall")
        parse(backup.get("config"))
        self._record("backup opened")
        self._json(200, {"config": backup["config"]})

    def _changed(self, result: dict) -> None:
        # The addresses may change a moment later, so until the confirm no connection is used twice.
        self.server.fresh_until = time.monotonic() + result.get("seconds", 0)
        self._json(200, result)
        self._close_other_connections()

    def apply(self, data):
        config = parse(data.get("config"))
        port = self.server.server_address[1]
        if not any(low <= port <= high for low, high in config.management_ports):
            raise ApplyError(f"Keep port {port} in the management ports, or you cannot reach this page to confirm")
        self._changed(self._ask(
            "apply",
            text=json.dumps(data["config"], indent=2),
            seconds=data.get("seconds", DEFAULT_SECONDS),
            end_connections=data.get("end_connections") is True,
            keep_harmless=True,
            who=self._who(),
        ))

    def restore(self, data):
        self._changed(self._ask("restore", version=data.get("version"), who=self._who()))

    def cancel(self, _):
        self._changed(self._ask("cancel", who=self._who()))

    def confirm(self, data):
        # No login needed: the one-time code comes from whoever made the change.
        self.close_connection = True
        result = self._ask("confirm", token=data.get("token"), opened_at=self.opened_at, who=self._who())
        self.server.fresh_until = 0
        self._json(200, result)


# The role that each request needs at least. None: without signing in.
_ROUTES = {
    ("GET", "/api/session"): (_Handler.session_info, None),
    ("POST", "/api/setup/start"): (_Handler.setup_start, None),
    ("POST", "/api/setup/finish"): (_Handler.setup_finish, None),
    ("POST", "/api/login"): (_Handler.login, None),
    ("POST", "/api/confirm"): (_Handler.confirm, None),
    ("POST", "/api/logout"): (_Handler.logout, "Auditor"),
    ("GET", "/api/overview"): (_Handler.overview, "Auditor"),
    ("GET", "/api/audit"): (_Handler.audit, "Auditor"),
    ("GET", "/api/devices"): (_Handler.devices, "Auditor"),
    ("GET", "/api/leases"): (_Handler.leases, "Auditor"),
    **{("GET", f"/api/dashboard/{name}"): (_Handler.dashboard, "Auditor") for name in RANGES},
    ("POST", "/api/speedtest"): (_Handler.speed_test, "Operator"),
    ("POST", "/api/activity"): (_Handler.activity, "Admin"),
    ("POST", "/api/blocked"): (_Handler.blocked, "Admin"),
    ("GET", "/api/block-certificate"): (_Handler.block_certificate, "Operator"),
    ("GET", "/api/events"): (_Handler.events, "Auditor"),
    ("GET", "/api/countries"): (_Handler.countries, "Auditor"),
    ("GET", "/api/lists"): (_Handler.lists, "Auditor"),
    ("GET", "/api/reports"): (_Handler.reports, "Auditor"),
    ("POST", "/api/reports/test"): (_Handler.test_reports, "Operator"),
    ("POST", "/api/secret"): (_Handler.secret, "Operator"),
    ("GET", "/api/websites"): (_Handler.websites, "Auditor"),
    ("GET", "/api/others"): (_Handler.others, "Auditor"),
    ("POST", "/api/watched/code"): (_Handler.watch_code, "Admin"),
    ("GET", others.PATH): (_Handler.watched, None),
    ("GET", shared.PATH): (_Handler.shared, None),
    ("GET", "/api/routing"): (_Handler.routing, "Auditor"),
    ("GET", "/api/pair"): (_Handler.pair, "Auditor"),
    ("GET", "/api/threats"): (_Handler.threats, "Auditor"),
    ("GET", "/api/guests"): (_Handler.guests, "Auditor"),
    ("POST", "/api/guests/end"): (_Handler.end_guest, "Operator"),
    ("POST", "/api/wake"): (_Handler.wake, "Operator"),
    ("GET", "/api/filter"): (_Handler.dns_filter, "Auditor"),
    ("GET", "/api/vpn"): (_Handler.vpn, "Auditor"),
    ("POST", "/api/vlans"): (_Handler.vlans, "Auditor"),
    ("GET", "/api/traffic"): (_Handler.traffic, "Auditor"),
    ("GET", "/api/traffic/all"): (_Handler.all_traffic, "Auditor"),
    ("GET", "/api/audit/all"): (_Handler.all_audit, "Auditor"),
    ("GET", "/api/versions"): (_Handler.versions, "Auditor"),
    ("GET", "/api/certificate"): (_Handler.certificate, "Auditor"),
    ("POST", "/api/certificate"): (_Handler.change_certificate, "Admin"),
    ("GET", "/api/programs"): (_Handler.programs, "Auditor"),
    ("POST", "/api/programs/go-back"): (_Handler.go_back, "Admin"),
    ("GET", "/api/updates"): (_Handler.updates, "Auditor"),
    ("POST", "/api/updates"): (_Handler.update, "Admin"),
    ("POST", "/api/updates/file"): (_Handler.update_file, "Admin"),
    ("POST", "/api/power"): (_Handler.power, "Admin"),
    ("POST", "/api/versions/compare"): (_Handler.compare, "Auditor"),
    ("POST", "/api/vpn/device"): (_Handler.vpn_device, "Operator"),
    ("POST", "/api/vpn/site"): (_Handler.vpn_site, "Operator"),
    ("POST", "/api/port-login"): (_Handler.port_login, "Operator"),
    ("POST", "/api/vpn/openvpn-site"): (_Handler.vpn_openvpn_site, "Operator"),
    ("POST", "/api/vpn/service"): (_Handler.vpn_service, "Operator"),
    ("POST", "/api/terminal"): (_Handler.terminal, "Operator"),
    ("POST", "/api/terminal/unlock"): (_Handler.terminal_unlock, "Admin"),
    ("POST", "/api/backup"): (_Handler.backup, "Operator"),
    ("POST", "/api/backup/open"): (_Handler.open_backup, "Operator"),
    ("POST", "/api/preview"): (_Handler.preview, "Operator"),
    ("POST", "/api/apply"): (_Handler.apply, "Operator"),
    ("POST", "/api/restore"): (_Handler.restore, "Operator"),
    ("POST", "/api/cancel"): (_Handler.cancel, "Operator"),
    ("GET", "/api/users"): (_Handler.users, "Admin"),
    ("POST", "/api/users/invite"): (_Handler.user_invite, "Admin"),
    ("POST", "/api/users/role"): (_Handler.user_role, "Admin"),
    ("POST", "/api/users/delete"): (_Handler.user_delete, "Admin"),
}


def _wg(command: str, text: str = "") -> str:
    try:
        return subprocess.run(["wg", command], input=text, text=True, capture_output=True, timeout=10, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise ApplyError("Could not make a key for the device") from None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        with self.counting:
            full = self.clients[address[0]] >= MAX_FROM_ONE  # so one device cannot keep everyone else out
            self.clients[address[0]] += 1
        try:
            if full:
                self.shutdown_request(request)
                self._leave(address)
            else:
                super().process_request(request, address)
        except BaseException:
            self._leave(address)
            raise

    def _leave(self, address):
        with self.counting:
            self.clients[address[0]] -= 1
            if not self.clients[address[0]]:
                del self.clients[address[0]]
        self.slots.release()

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self._leave(address)

    def handle_error(self, request, address):
        pass  # broken connections and failed handshakes are normal


def make_server(directory: str | Path, port: int, helper: str = SOCKET, host: str = "0.0.0.0") -> _Server:
    # IPv4 only: the firewall blocks IPv6.
    folder = Path(directory)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    pagecert.use(tls, folder)
    server = _Server((host, port), _Handler)
    server.tls, server.helper, server.sessions = tls, helper, Sessions()
    server.auth = Auth(folder, elsewhere=lambda user, password: ask("check_password", helper, user=user, password=password)["good"])
    server.folder, server.reader, server.testing = folder, Reader(), threading.Lock()
    server.places, server.terminals = countries.Lookup(), threading.BoundedSemaphore(4)
    server.open_connections = set()
    server.fresh_until = 0.0  # while a change waits for a confirm
    server.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    server.clients, server.counting = Counter(), threading.Lock()
    return server
