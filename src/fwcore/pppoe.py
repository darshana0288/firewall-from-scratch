"""Signs in at an internet provider that asks for a user name and a password (PPPoE), and keeps the connection up.

pppd does the work. It makes the interface pppoe0, which is the internet for all rules. This part starts it, gives it the
way to the internet and the DNS servers of the provider, and writes down how it is going.
"""
import json
import logging
import re
import signal
import subprocess
import time
from pathlib import Path

from .model import PPPOE_INTERFACE, Config
from .reporter import SECRETS
from .store import write_file

PPPOE_FILE = "pppoe.json"
RUN = Path("/run/fwcore-pppoe")
METRIC = "100"  # like the other internet ports
MOST = 1492  # bytes in a packet; the frame around it takes 8 of the usual 1500
_SAYS = {
    r"Unable to complete PPPoE Discovery|Timeout waiting for PAD": "No answer from the provider. Is the cable in the modem, and does the modem work as a bridge?",
    r"authentication failed|Failed to authenticate|peer refused to authenticate": "The provider did not accept the user name or the password",
    r"No response to \d+ echo-requests": "The provider stopped answering",
    r"Linux kernel does not support PPPoE|Couldn't open the /dev/ppp|kernel lacks": "This Linux cannot do PPPoE",
    r"Couldn't get channel|Failed to create PPPoE|nic-": "The port cannot be used",
}
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing without such a port."""
    for name, item in config.interface_addresses.items():
        if item.user:
            return {PPPOE_FILE: json.dumps({"port": name, "user": item.user, "secret": item.secret, "service": item.service, "dns": [str(server) for server in item.dns]}, indent=2) + "\n"}
    return {}


def _quoted(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def options(chosen: dict, password: str) -> str:
    """The settings of pppd. They hold the password, so they are only for root."""
    return "\n".join([
        "plugin pppoe.so", *([f"pppoe-service {_quoted(chosen['service'])}"] if chosen.get("service") else []), f"nic-{chosen['port']}",
        f"user {_quoted(chosen['user'])}", f"password {_quoted(password)}", "hide-password", "noauth", "nodetach",
        f"ifname {PPPOE_INTERFACE}", f"mtu {MOST}", f"mru {MOST}", "noipdefault", "ipcp-accept-local", "ipcp-accept-remote", "nodefaultroute", "usepeerdns",
        "noipv6", "noaccomp", "nopcomp", "noccp", "novj", "persist", "maxfail 0", "holdoff 10", "lcp-echo-interval 10", "lcp-echo-failure 3"]) + "\n"


class Session:
    """What pppd says, line by line."""

    def __init__(self, dns=(), run=subprocess.run, wall=time.time, write=None):
        self._run, self._wall, self._chosen = run, wall, list(dns)
        self._write = write or (lambda text: write_file(RUN / "status.json", text, 0o644))
        self.state, self.address, self.since, self.problem, self._names = "connecting", None, None, None, []

    def _tell(self, *command: str) -> bool:
        try:
            return self._run(command, capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _save(self) -> None:
        self._write(json.dumps({"state": self.state, "address": self.address, "since": self.since, "problem": self.problem}))

    def _dns(self) -> None:
        names = self._chosen or self._names
        if names:  # pppd names its two servers one by one
            self._tell("resolvectl", "dns", PPPOE_INTERFACE, *names)
            self._tell("resolvectl", "domain", PPPOE_INTERFACE, "~.")

    def hears(self, line: str) -> None:
        if found := re.search(r"local +IP address (\S+)", line):
            self.state, self.address, self.since, self.problem, self._names = "connected", found[1], int(self._wall()), None, []
            if not self._tell("ip", "route", "replace", "default", "dev", PPPOE_INTERFACE, "metric", METRIC):
                self.problem = "Connected, but the way to the internet could not be set"
            self._dns()
        elif found := re.search(r"(?:primary|secondary) +DNS address (\S+)", line):
            self._names.append(found[1])
            self._dns()
        elif re.search(r"Connection terminated|Modem hangup|LCP terminated|Connect time|No response to \d+ echo", line) and self.state == "connected":
            self.state, self.address, self.since = "connecting", None, int(self._wall())
        for pattern, words in _SAYS.items():
            if re.search(pattern, line, re.I):
                self.problem = words
        self._save()


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    session = Session(chosen.get("dns", ()))
    try:
        password = (SECRETS / chosen["secret"]).read_text(encoding="utf-8").strip()
    except OSError:
        session.problem = "The password is not on this machine. Choose Address on the page Network and type it again"
        session.hears("")
        log.error("%s", session.problem)
        signal.pause()
        return
    file = RUN / "options"
    write_file(file, options(chosen, password), 0o600)
    session.hears("")
    subprocess.run(["ip", "link", "set", chosen["port"], "up"], capture_output=True, timeout=10)
    pppd = subprocess.Popen(["pppd", "file", str(file)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    signal.signal(signal.SIGTERM, lambda *_: pppd.terminate())  # it says goodbye, so that the provider lets us in again at once
    for line in pppd.stdout:
        log.info("%s", line.rstrip())
        session.hears(line)
    session.hears("Connection terminated")
    raise SystemExit(pppd.wait() and 1)
