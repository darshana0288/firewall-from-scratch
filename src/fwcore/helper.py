"""The privileged service: owns the rules and the countdown.

It listens on a Unix socket only. Root may do everything. The web app runs
as its own user and may only read the status and pass on a confirm.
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
MAX_REQUEST = 1024 * 1024
WEB_MAY = ("status", "confirm")
_ARGUMENTS = {
    "status": (),
    "confirm": ("token", "opened_at"),
    "apply": ("text", "seconds", "end_connections"),
    "cancel": (),
    "restore": ("version", "seconds"),
}
log = logging.getLogger("fwcore")


def answer(engine: Engine, uid: int, line: bytes) -> dict:
    try:
        request = json.loads(line)
        if not isinstance(request, dict) or not isinstance(request.get("do"), str):
            raise ApplyError("bad request")
        action = request.pop("do")
        if action not in _ARGUMENTS or set(request) - set(_ARGUMENTS[action]):
            raise ApplyError("unknown request")
        if uid != 0 and action not in WEB_MAY:
            raise ApplyError("not allowed")
        return {"ok": getattr(engine, action)(**request)}
    except (ApplyError, ConfigError, KernelError) as error:
        return {"error": str(error)}
    except (ValueError, TypeError, RecursionError):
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


def serve(engine: Engine, path: str = SOCKET, group: str | None = None) -> None:
    stopping = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: (stopping.set(), wake.set()))
    wake = threading.Event()
    engine.start()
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
    server.engine, server.wake = engine, wake
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log.info("ready")
    # The countdown runs here, in the main thread, whatever clients do.
    while not stopping.is_set():
        try:
            left = engine.tick()
        except Exception:
            log.exception("rollback attempt failed; trying again")
            left = 1
        wake.wait(left)
        wake.clear()
    server.shutdown()
    engine.stop()
