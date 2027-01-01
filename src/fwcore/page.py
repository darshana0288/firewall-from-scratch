"""The page that a browser shows instead of a blocked site.

It runs as a service of its own, without any rights, because every device inside can talk to it.
nftables sends blocked visits to port 80 here. For https, a browser wants a certificate of the site. If the admin
turns that on, this service makes them with an authority of its own. They work only on devices where the admin
installs that authority. Whoever has its key can imitate any site for those devices, so the key never leaves here.
"""
import functools
import hashlib
import html
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .model import PAGE_PORT, PAGE_TLS_PORT, Config

PAGE_FILE = "page.json"
FOLDER = Path("/var/lib/fwcore-page")
MOST_AT_ONCE, SECONDS = 64, 10
# Devices visit these by themselves to see if the internet works. An answer would make them open a sign-in window.
_CHECKS = {"www.msftconnecttest.com", "ipv6.msftconnecttest.com", "www.msftncsi.com", "captive.apple.com", "connectivitycheck.gstatic.com",
           "connectivitycheck.android.com", "clients3.google.com", "detectportal.firefox.com", "nmcheck.gnome.org", "connectivity-check.ubuntu.com"}
_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Blocked by the firewall</title>
<style>html{{scrollbar-width:none}}body{{margin:0;background:#f6f7f9;color:#212327;font:16px/1.5 system-ui,sans-serif}}main{{max-width:34rem;margin:15vh auto 0;padding:2rem;box-sizing:border-box;background:#fff;border:1px solid #dcdee3;border-radius:6px}}
h1{{margin:0 0 1rem;font-size:1.4rem}}p{{margin:0 0 1rem;overflow-wrap:anywhere}}small{{color:#5c616b}}</style></head>
<body><main><h1>This site is blocked</h1><p><strong>{host}</strong> is blocked by the firewall of this network.</p>
<p>If you think this is a mistake, contact {contact}.</p><small>Your device: {device}</small></main></body></html>
"""
_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62}\.)*[a-z0-9_-]{1,63}")
_OPENSSL = """[req]
distinguished_name = name
prompt = no
x509_extensions = more
[name]
{name}
[more]
{more}
"""


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with the text of the page, or nothing when it is off."""
    return {PAGE_FILE: json.dumps({"contact": config.block_page.contact, "https": config.block_page.https}, indent=2) + "\n"} if config.block_page else {}


def text(host: str, device: str, contact: str) -> str:
    return _PAGE.format(host=html.escape(host[:253]) or "This site", device=html.escape(device), contact=html.escape(contact) or "the person who runs this network")


class _Handler(http.server.BaseHTTPRequestHandler):
    timeout = SECONDS
    server_version, sys_version = "firewall", ""

    def _answer(self):
        self.close_connection = True
        host = self.headers.get("Host", "").rpartition(":")[0] or self.headers.get("Host", "")
        if host.lower() in _CHECKS:
            return
        page = text(host, self.client_address[0], self.server.contact).encode()
        self.send_response(403)
        for name, value in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(page))), ("Cache-Control", "no-store"), ("Connection", "close"),
                            ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff")):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _answer

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, contact: str, address=("0.0.0.0", PAGE_PORT), tls: ssl.SSLContext | None = None):  # noqa: S104  (nftables lets in only what it sent here)
        self._tls = tls
        self.contact, self._free = contact, threading.Semaphore(MOST_AT_ONCE)
        super().__init__(address, _Handler)

    def process_request(self, request, client_address):
        if not self._free.acquire(blocking=False):
            return self.shutdown_request(request)
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        # A device that sends one letter at a time must not hold a place for ever.
        now = [request]
        end = threading.Timer(SECONDS, lambda: _close(now[0]))
        end.daemon = True
        end.start()
        try:
            if self._tls:
                try:
                    now[0] = self._tls.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
                    now[0].do_handshake()
                except OSError:  # most often a device that does not have the authority
                    self.shutdown_request(now[0])
                    return
            super().process_request_thread(now[0], client_address)
        finally:
            end.cancel()
            self._free.release()

    def handle_error(self, *_):
        pass  # the device went away


def _close(request: socket.socket) -> None:
    try:
        request.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class Authority:
    """Makes a certificate for each blocked site, when a device asks for it."""

    def __init__(self, folder: Path, work: Path):
        self._ca, self._key, self._work, self._mutex = folder / "ca.pem", folder / "ca.key", work, threading.Lock()
        if not self._ca.exists():
            new = work / "ca.pem"
            _make(new, self._new_key(self._key), work, "CN = Firewall, page for blocked sites\nOU = " + os.urandom(4).hex(),
                  "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign\nsubjectKeyIdentifier = hash", 1825)
            self._ca.write_bytes(new.read_bytes())
        self._leaf = self._new_key(work / "leaf.key")
        self._context = functools.lru_cache(500)(self._make_context)
        self.tls = self._make_context("blocked.invalid", 0)
        self.tls.sni_callback = self._choose

    @staticmethod
    def _new_key(path: Path) -> Path:
        path.unlink(missing_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(_openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout"))
        return path

    def _choose(self, connection, name, _) -> None:
        name = (name or "").lower().rstrip(".")
        if _HOST.fullmatch(name):
            with self._mutex:
                connection.context = self._context(name, int(time.time()) // (30 * 86400))

    def _make_context(self, name: str, _month: int) -> ssl.SSLContext:
        made = self._work / "leaf.pem"
        _make(made, self._leaf, self._work, "CN = Blocked by the firewall",
              f"basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nauthorityKeyIdentifier = keyid\nsubjectAltName = DNS:{name}",
              90, "-CA", str(self._ca), "-CAkey", str(self._key))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(made, self._leaf)
        context.set_alpn_protocols(["http/1.1"])
        return context


def _openssl(*args: str) -> bytes:
    return subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=10).stdout  # noqa: S607


def _make(made: Path, key: Path, work: Path, name: str, more: str, days: int, *signer: str) -> None:
    settings = work / "openssl.cnf"
    settings.write_text(_OPENSSL.format(name=name, more=more))
    _openssl("req", "-new", "-x509", "-sha256", "-config", str(settings), "-key", str(key), "-days", str(days), "-set_serial", str(int.from_bytes(os.urandom(15), "big") + 1), "-out", str(made), *signer)


def serve(settings: str, folder: Path = FOLDER) -> None:
    chosen = json.loads(Path(settings).read_text(encoding="utf-8"))
    if chosen["https"]:
        work = Path(tempfile.mkdtemp())
        tls = Server(chosen["contact"], ("0.0.0.0", PAGE_TLS_PORT), Authority(folder, work).tls)  # noqa: S104
        threading.Thread(target=tls.serve_forever, daemon=True).start()
    Server(chosen["contact"]).serve_forever()


def certificate(folder: Path = FOLDER) -> dict:
    """The public part of the authority, for the admin to install on devices."""
    try:
        text = (folder / "ca.pem").read_text(encoding="ascii")
        return {"certificate": text, "fingerprint": hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).digest().hex(":").upper()}
    except (OSError, ValueError):
        return {"certificate": None, "fingerprint": None}

