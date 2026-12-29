"""The unprivileged web app. For now it has one page: confirm a change.

Milestone M3 adds HTTPS and login. Until then the page shows no settings,
and confirming needs the one-time code from the apply command.
"""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .engine import ApplyError
from .helper import SOCKET, ask

PAGE = b"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Confirm firewall change</title>
<style>body{font:18px system-ui;max-width:32rem;margin:15vh auto;padding:0 1rem}
button{font:inherit;padding:.6rem 1.2rem}</style>
<h1>Keep the new firewall rules?</h1>
<p>This page loaded, so you can still reach the firewall. If you do nothing, the old rules come back.</p>
<button id="keep">Keep the new rules</button>
<p id="result" role="status"></p>
<script src="/confirm.js"></script>
</html>
"""
SCRIPT = b"""const button = document.getElementById("keep"), result = document.getElementById("result");
let token = "";
function readCode() {
  // Also runs when the full link is pasted into a tab that already shows this page.
  token = location.hash.slice(1);
  button.disabled = !token;
  result.textContent = token ? "" : "The code is missing. Copy the whole link printed by the apply command, including the part after #.";
}
window.addEventListener("hashchange", readCode);
readCode();
button.addEventListener("click", async () => {
  button.disabled = true;
  try {
    const reply = await fetch("/confirm", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({token}), signal: AbortSignal.timeout(10000)});
    const data = await reply.json();
    result.textContent = reply.ok ? "Done. Version " + data.version + " is now active." : "Not confirmed: " + data.error;
    button.disabled = reply.ok;
  } catch { result.textContent = "The firewall did not answer. Try again."; button.disabled = false; }
});
"""


class _Handler(BaseHTTPRequestHandler):
    timeout = 10
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "fwcore", ""

    def setup(self):
        # Same clock as the privileged service: CLOCK_MONOTONIC is system-wide.
        self.opened_at = time.monotonic()
        super().setup()

    def _send(self, status: int, kind: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, "application/json", json.dumps(data).encode())

    def do_GET(self):
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", PAGE)
        elif self.path == "/confirm.js":
            self._send(200, "text/javascript", SCRIPT)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        self.close_connection = True
        length = self.headers.get("Content-Length", "")
        if self.path != "/confirm":
            return self._json(404, {"error": "not found"})
        if not length.isascii() or not length.isdigit() or int(length) > 1000:
            return self._json(400, {"error": "bad request"})
        try:
            data = json.loads(self.rfile.read(int(length)))
            token = data["token"]
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "bad request"})
        try:
            self._json(200, ask("confirm", self.server.helper, token=token, opened_at=self.opened_at))
        except ApplyError as error:
            self._json(409, {"error": str(error)})

    def log_message(self, *args):
        pass


def serve(port: int, helper: str = SOCKET, host: str = "0.0.0.0") -> None:
    # IPv4 only: the firewall blocks IPv6.
    server = ThreadingHTTPServer((host, port), _Handler)
    server.helper = helper
    server.serve_forever()
