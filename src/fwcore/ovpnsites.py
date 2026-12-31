"""VPN to other sites whose firewall speaks only OpenVPN. This firewall is the client, and the other side gives it a file.

OpenVPN runs without any right: networkd makes the interface and the routes, and OpenVPN only moves the packets. Its settings
are written anew from the file, with nothing but the options known here, so a file cannot run programs or change the routes.
"""
import json
import logging
import os
import re
import shlex
import signal
import subprocess
import threading
import time
from pathlib import Path

from .model import Config
from .store import write_file

OVPN_SITES_FILE = "openvpn-sites.json"
RUN = Path("/run/fwcore-openvpn-sites")
SECRETS = Path("/etc/fwcore/secrets")
LONGEST = 40000
log = logging.getLogger("fwcore")

# What is taken over, and how each value may look.
_WORD = re.compile(r"[A-Za-z0-9._:@/=,+ *-]{1,200}")
_KEEP = {"cipher": 1, "data-ciphers": 1, "ncp-ciphers": 1, "data-ciphers-fallback": 1, "auth": 1, "tls-version-min": 1, "tls-cipher": 1, "tls-ciphersuites": 1, "remote-cert-tls": 1, "verify-x509-name": 2, "key-direction": 1,
         "reneg-sec": 1, "tun-mtu": 1, "mssfix": 1, "fragment": 1, "keepalive": 2, "ping": 1, "ping-restart": 1, "tls-timeout": 1, "tls-cert-profile": 1}
# What the firewall sets itself, or what makes no difference here.
_SKIP = {"client", "tls-client", "pull", "nobind", "persist-key", "persist-tun", "resolv-retry", "verb", "mute", "mute-replay-warnings", "topology", "explicit-exit-notify", "auth-nocache", "auth-retry", "route", "route-metric", "route-delay", "route-gateway", "route-nopull",
         "redirect-gateway", "redirect-private", "dhcp-option", "block-outside-dns", "block-ipv6", "register-dns", "setenv", "remote-random", "remote-random-hostname", "server-poll-timeout", "connect-retry", "connect-retry-max", "connect-timeout", "float", "script-security", "sndbuf", "rcvbuf",
         "ifconfig-nowarn", "user", "group", "lport", "tun-ipv6", "route-ipv6", "push-peer-info", "allow-compression", "ping-timer-rem", "ns-cert-type", "status", "log", "log-append", "disable-dco", "pull-filter", "data-ciphers-ignore", "ignore-unknown-option", "auth-user-pass", "management", "dev-node", "windows-driver", "engine", "up-delay", "tls-exit", "hand-window"}
_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs"}
_PEM = re.compile(r"-----BEGIN ([A-Za-z0-9 ]+)-----\n([A-Za-z0-9+/=\n]+)-----END \1-----")


class ProfileError(ValueError):
    pass


def read_profile(text, user: str = "", password: str = "") -> dict:
    """What the firewall keeps of a .ovpn file: {remotes, options, files, login}."""
    if not isinstance(text, str) or not text.strip():
        raise ProfileError("choose the file first")
    if len(text) > 4 * LONGEST:
        raise ProfileError("this file is too long for an OpenVPN file")
    files, remotes, plain, protocol, port, asks, inside = {}, [], [], "udp", 1194, False, None
    for line in text.replace("\r", "").splitlines():
        stripped = line.strip()
        if inside:
            if stripped == f"</{inside}>":
                inside = None
            else:
                files[inside] += stripped + "\n"
            continue
        block = re.fullmatch(r"<([a-z0-9-]+)>", stripped)
        if block:
            inside = block[1]
            if inside not in _BLOCKS and inside not in ("auth-user-pass", "connection"):
                raise ProfileError(f"the firewall does not know the part <{inside}> of this file")
            if inside == "connection":
                inside = None  # its lines are read like the others
                continue
            files[inside] = ""
            continue
        if stripped in ("", "</connection>") or stripped[0] in "#;":
            continue
        try:
            name, *values = shlex.split(stripped, comments=True)
        except ValueError:
            raise ProfileError(f"this line cannot be read: {stripped[:60]}") from None
        if name == "remote":
            if not values or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", values[0]):
                raise ProfileError("the address of the server cannot be read. The file must name it as in: remote 203.0.113.7 1194")
            remotes.append(values[:3])
        elif name in ("proto", "port", "rport"):
            if len(values) != 1:
                raise ProfileError(f"the line {name} cannot be read")
            protocol, port = (values[0], port) if name == "proto" else (protocol, values[0])
        elif name in ("dev", "dev-type"):
            if not values or not values[0].startswith("tun"):
                raise ProfileError("the other side uses a bridge (tap). Only a routed VPN (tun) works here")
        elif name in ("comp-lzo", "compress"):
            if values not in (["no"], ["stub"], ["stub-v2"], ["migrate"]) and (values or name == "comp-lzo"):
                raise ProfileError("the other side compresses. Turn that off there, because it weakens the encryption")
            plain.append([name, *values])
        elif name == "secret":
            raise ProfileError("this file uses one shared key for everything, which newer versions of OpenVPN refuse. Use certificates (SSL/TLS) on the other side")
        elif name in _BLOCKS:
            raise ProfileError(f"the file only names another file ({name}). Export it with everything inside, often called “inline”")
        elif name in _KEEP:
            if not 1 <= len(values) <= _KEEP[name] or not all(_WORD.fullmatch(value) for value in values):
                raise ProfileError(f"the line {name} cannot be read")
            plain.append([name, *values])
        elif name not in _SKIP:
            raise ProfileError(f"the firewall does not know the option “{name[:40]}” of this file")
        asks = asks or name == "auth-user-pass"
    if inside:
        raise ProfileError(f"the end of the part <{inside}> is missing")
    if not remotes:
        raise ProfileError("the file names no server (remote)")
    login = files.pop("auth-user-pass", "").strip().splitlines()
    if user or password:
        login = [user, password]
    if asks or login:
        if len(login) != 2 or not all(isinstance(value, str) and value.isprintable() and 0 < len(value) <= 128 for value in login):
            raise ProfileError("the other side asks for a user name and a password. Enter both")
    if "ca" not in files:
        raise ProfileError("the certificate of the other side (ca) is missing in the file")
    if ("cert" in files) != ("key" in files) or not login and "cert" not in files:
        raise ProfileError("the file needs a certificate and its key")
    for name, body in files.items():
        parts = _PEM.findall("".join(line + "\n" for line in body.splitlines() if line and ": " not in line and line[0] not in "#;"))
        if not parts:
            raise ProfileError(f"the part <{name}> of the file is damaged")
        if any("ENCRYPTED" in kind for kind, _ in parts):
            raise ProfileError("the key in the file is locked with a password. Export it without one")
        files[name] = "".join(f"-----BEGIN {kind}-----\n{body}-----END {kind}-----\n" for kind, body in parts)
    found = []
    for host, *rest in remotes:
        number, kind = str(rest[0] if rest else port), {"udp4": "udp", "tcp4": "tcp", "tcp-client": "tcp", "tcp4-client": "tcp"}.get(rest[1] if rest[1:] else protocol, rest[1] if rest[1:] else protocol)
        if not number.isdigit() or not 1 <= int(number) <= 65535 or kind not in ("udp", "tcp"):
            raise ProfileError(f"the port or the protocol of {host} cannot be read. IPv6 is not possible here")
        found.append([host, int(number), kind])
    kept = {"remotes": found[:8], "options": plain, "files": files, "login": login}
    if len(json.dumps(kept)) > LONGEST:
        raise ProfileError("this file is too long for an OpenVPN file")
    return kept


def render(config: Config) -> dict[str, str]:
    if not config.openvpn_sites:
        return {}
    return {OVPN_SITES_FILE: json.dumps([{"name": site.name, "interface": site.interface, "profile": site.profile} for site in config.openvpn_sites], indent=2) + "\n"}


def netdev(site) -> str:
    return f"[NetDev]\nName={site.interface}\nKind=tun\n\n[Tun]\nUser=fwcore-openvpn\nGroup=fwcore-openvpn\n"


def network(site) -> str:
    return (f"[Match]\nName={site.interface}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nConfigureWithoutCarrier=yes\nIgnoreCarrierLoss=yes\nIPv4ReversePathFilter=loose\n"
            + "".join(f"\n[Route]\nDestination={there}\nScope=link\n" for there in site.networks))


# --- the service ---

def settings(interface: str, profile: dict, folder: Path) -> str:
    lines = ["client", f"dev {interface}", "dev-type tun", "nobind", "persist-tun", "persist-key", "resolv-retry infinite", "connect-retry 5 60", "connect-timeout 20", "disable-dco", "ifconfig-noexec", "route-noexec",
             "script-security 0", "auth-nocache", "auth-retry nointeract", "verb 3", "suppress-timestamps", "allow-compression no", f"status {folder}/state 5", "status-version 1"]
    lines += [f"remote {host} {port} {'udp4' if kind == 'udp' else 'tcp4-client'}" for host, port, kind in profile["remotes"]]
    lines += [" ".join([name, *(f'"{value}"' if " " in value else value for value in values)]) for name, *values in profile["options"]]
    lines += [f"{name} {folder}/{name}" for name in profile["files"]]
    if not any(name in ("keepalive", "ping", "ping-restart") for name, *_ in profile["options"]):
        lines.append("keepalive 10 60")
    if not any(name in ("remote-cert-tls", "verify-x509-name") for name, *_ in profile["options"]):
        lines.append("remote-cert-tls server")  # otherwise every other client could pretend to be the server
    if profile["login"]:
        lines.append(f"auth-user-pass {folder}/login")
    return "\n".join(lines) + "\n"


# What a line of OpenVPN means for the person who set it up.
_PROBLEMS = [("AUTH_FAILED", "The other side refused the user name, the password or the certificate"), ("Cannot resolve host", "The name of the other side cannot be found"), ("RESOLVE: Cannot", "The name of the other side cannot be found"),
             ("VERIFY ERROR", "The certificate of the other side is not the one in the file"), ("certificate verify failed", "The certificate of the other side is not the one in the file"), ("VERIFY KU ERROR", "The other side does not show the certificate of a server"), ("VERIFY EKU ERROR", "The other side does not show the certificate of a server"),
             ("tls-crypt unwrap error", "The key for the first packets (tls-crypt) does not fit"), ("TLS key negotiation failed", "The other side does not answer"), ("Connection timed out", "The other side does not answer"),
             ("Connection refused", "Nothing answers at the port of the other side"), ("failed to negotiate cipher", "Both sides have no encryption in common"), ("Cannot ioctl TUNSETIFF", "The interface is not ready yet")]


class Tunnel:
    """One site: its OpenVPN, and what is known about it."""

    def __init__(self, entry: dict, folder: Path):
        self.name, self.interface, self.folder, self.process = entry["name"], entry["interface"], folder / entry["interface"], None
        self.state = {"connected": False, "since": None, "received": 0, "sent": 0, "problem": None}
        self._next, self._wait = 0.0, 3
        folder.mkdir(mode=0o755, exist_ok=True)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        profile = json.loads((SECRETS / entry["profile"]).read_text(encoding="utf-8"))
        for name, text in profile["files"].items():
            write_file(self.folder / name, text, 0o600)
        if profile["login"]:
            write_file(self.folder / "login", "\n".join(profile["login"]) + "\n", 0o600)
        write_file(self.folder / "openvpn.conf", settings(self.interface, profile, self.folder), 0o600)

    def check(self, now: float) -> None:
        if self.process and self.process.poll() is not None:
            self.state.update(connected=False, since=None)
            self.process, self._next, self._wait = None, now + self._wait, min(60, self._wait * 2)
        if not self.process and now >= self._next:
            (self.folder / "state").unlink(missing_ok=True)
            self.process = subprocess.Popen(["openvpn", "--config", str(self.folder / "openvpn.conf")], cwd=self.folder, env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")},
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            threading.Thread(target=self._watch, args=(self.process,), daemon=True).start()
        try:
            text = (self.folder / "state").read_text(encoding="utf-8")
        except OSError:
            return
        for key, what in (("received", "TCP/UDP read bytes"), ("sent", "TCP/UDP write bytes")):
            number = re.search(rf"^{what},(\d+)$", text, re.M)
            if number:
                self.state[key] = int(number[1])

    def _watch(self, process) -> None:
        for line in process.stdout:
            self.read(line.strip(), time.time())

    def read(self, line: str, now: float) -> None:
        if "Initialization Sequence Completed" in line:
            self.state.update(connected=True, since=int(now), problem=None)
            self._wait = 3
            log.info("openvpn to %s: connected", self.name)
        elif "process restarting" in line or "process exiting" in line:
            self.state.update(connected=False, since=None)
        else:
            problem = next((text for mark, text in _PROBLEMS if mark in line), None)
            if problem:
                if problem != self.state["problem"]:
                    log.warning("openvpn to %s: %s", self.name, line[:300])
                self.state["problem"] = problem

    def stop(self) -> None:
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()


def serve(path: str) -> None:
    stopping, status, tunnels = threading.Event(), RUN / "status.json", []
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    known = {}
    for entry in json.loads(Path(path).read_text(encoding="utf-8")):
        try:
            tunnels.append(Tunnel(entry, RUN))
        except (OSError, ValueError, KeyError) as error:
            log.warning("openvpn to %s: %s", entry["name"], error)
            known[entry["name"]] = {"connected": False, "since": None, "received": 0, "sent": 0, "problem": "Its file is missing on this firewall. Add the site again"}
    log.info("OpenVPN to %d sites", len(tunnels))
    try:
        while True:
            for tunnel in tunnels:
                tunnel.check(time.monotonic())
            write_file(status, json.dumps({**known, **{tunnel.name: tunnel.state for tunnel in tunnels}}), 0o644)
            if stopping.wait(2):
                return
    finally:
        for tunnel in tunnels:
            tunnel.stop()
        status.unlink(missing_ok=True)
