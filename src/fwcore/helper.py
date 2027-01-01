"""The privileged service: owns the rules and the countdown.

It listens on a Unix socket only, open to root and the web app's group. The
web app can ask for a change, but the rules here always hold: a change must
compile, starts a countdown, and needs a confirm over a new connection.
"""
import grp
import json
import logging
import os
import signal
import socket
import socketserver
import struct
import threading

from .engine import ApplyError, Engine
from .kernel import KernelError
from .model import ConfigError

SOCKET = "/run/fwcore/helper.sock"
MAX_REQUEST = 25 * 1024 * 1024  # the file of a new version is the largest
_ARGUMENTS = {
    "status": (),
    "overview": (),
    "confirm": ("token", "opened_at", "who"),
    "apply": ("text", "seconds", "end_connections", "who", "keep_harmless"),
    "cancel": ("who",),
    "restore": ("version", "seconds", "who"),
    "versions": (),
    "compare": ("old", "new"),
    "traffic": ("limit", "older"),
    "leases": (),
    "vpn": (),
    "vlans": ("addresses",),
    "vpn_key": ("private", "preshared", "who"),
    "terminal": ("text", "admin", "who"),
    "dns_filter": (),
    "save_secret": ("value", "who"),
    "save_port_login": ("method", "password", "certificates", "who"),
    "save_ovpn": ("file", "user", "password", "who"),
    "reports": ("test", "who"),
    "routing": (),
    "threats": (),
    "websites": (),
    "others": (),
    "watched_by": (),
    "settings_given": (),
    "programs": (),
    "go_back": ("program", "who"),
    "updates": (),
    "take_update": ("file", "who"),
    "update": ("what", "sha256", "who"),
    "power": ("what", "who"),
    "openvpn": (),
    "ike": (),
    "check_password": ("user", "password"),
    "pair": (),
    "pair_give": (),
    "pair_take": ("text", "files", "opened_at"),
    "guests": (),
    "end_guest": ("network", "mac", "who"),
    "wake": ("mac", "who"),
    "devices": (),
    "audit_read": ("limit",),
    "audit_add": ("event", "who", "detail"),
}
_ROOT_ONLY = {"pair_give", "pair_take"}  # passwords; only fwcore-pair asks for them
log = logging.getLogger("fwcore")


def answer(engine: Engine, uid: int, line: bytes) -> dict:
    try:
        request = json.loads(line)
        if not isinstance(request, dict) or not isinstance(request.get("do"), str):
            raise ApplyError("bad request")
        action = request.pop("do")
        if action not in _ARGUMENTS or set(request) - set(_ARGUMENTS[action]):
            raise ApplyError("unknown request")
        if uid != 0 and action in _ROOT_ONLY:
            raise ApplyError("unknown request")
        if uid != 0 and "who" in _ARGUMENTS[action] and request.get("who", {}).get("user") in (None, "console", "firewall"):
            raise ApplyError("the web app must say which user it acts for")
        return {"ok": getattr(engine, action)(**request)}
    except (ApplyError, ConfigError, KernelError) as error:
        return {"error": str(error)}
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return {"error": "bad request"}
    except Exception:
        log.exception("request failed")
        return {"error": "internal error; see the service log"}


class _Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        credentials = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        uid = struct.unpack("3i", credentials)[1]
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            reply = {"error": "request too large"} if len(line) > MAX_REQUEST else answer(self.server.engine, uid, line)
            self.server.wake.set()  # the timer may have a new deadline
            self.wfile.write(json.dumps(reply).encode() + b"\n")
        except OSError:
            pass  # the client went away; the countdown decides


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def ask(action: str, path: str = SOCKET, **arguments) -> dict:
    """Send one request. Raises ApplyError with the service's message if it fails."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(60)
            s.connect(path)
            s.sendall(json.dumps({"do": action, **arguments}).encode() + b"\n")
            with s.makefile("rb") as file:
                reply = json.loads(file.readline() or b'{"error": "the firewall service closed the connection"}')
    except OSError as error:
        raise ApplyError(f"cannot reach the firewall service: {error}") from None
    if "error" in reply:
        raise ApplyError(reply["error"])
    return reply["ok"]


def listen(engine: Engine, path: str, group: str | None = None) -> _Server:
    """Answer requests on a Unix socket in the background."""
    if os.path.lexists(path):
        os.unlink(path)
    old = os.umask(0o177)
    try:
        server = _Server(path, _Handler)
    finally:
        os.umask(old)
    if group:
        os.chown(path, 0, grp.getgrnam(group).gr_gid)
        os.chmod(path, 0o660)
    server.engine, server.wake = engine, threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve(engine: Engine, path: str = SOCKET, group: str | None = None) -> None:
    stopping = threading.Event()
    engine.start()
    server = listen(engine, path, group)
    wake = server.wake
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: (stopping.set(), wake.set()))
    log.info("ready")
    # The countdown runs here, in the main thread, whatever clients do.
    while not stopping.is_set():
        try:
            waits = [engine.tick(), engine.follow_schedules(), engine.follow_friction(), engine.follow_countries(), engine.follow_lists(), engine.follow_lines(), engine.follow_priorities(), engine.follow_ipv6(), engine.follow_internet(), engine.follow_sites(), engine.follow_backup(), engine.follow_settings(), engine.follow_guests(), engine.follow_ports(), engine.follow_devices()]
            left = min((wait for wait in waits if wait is not None), default=None)
        except Exception:
            log.exception("changing the rules failed; trying again")
            left = 1
        wake.wait(left)
        wake.clear()
    server.shutdown()
    engine.stop()
