"""Signs in at a port where the provider or the switch asks for it before anything else goes through (802.1X).

wpa_supplicant does the work. This part writes its settings, one program for each port, asks for a new address when
a port opens, and writes down how it is going.
"""
import json
import logging
import re
import signal
import subprocess
import threading
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

from .model import Config
from .reporter import SECRETS
from .store import write_file

LOGIN_FILE = "port-logins.json"
RUN = Path("/run/fwcore-port-login")
METHODS = {"tls": "eap=TLS", "peap": 'eap=PEAP\n phase2="auth=MSCHAPV2"', "ttls": 'eap=TTLS\n phase2="auth=PAP"', "md5": "eap=MD5"}
LONGEST = 60000
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s[A-Za-z0-9+/=\s]+-----END \1-----")
log = logging.getLogger("fwcore")


class LoginError(ValueError):
    pass


def read_login(method, password, certificates) -> dict:
    """What the firewall keeps: {password} or {cert, key}, and {ca} to check the other side."""
    if method not in METHODS:
        raise LoginError("choose how the port signs in")
    if not isinstance(password, str) or not isinstance(certificates, str) or len(certificates) > LONGEST:
        raise LoginError("the files are too long, or cannot be read")
    kept, found, keys = {}, [], []
    for match in _PEM.finditer(certificates.replace("\r", "")):
        try:
            if match[1] == "CERTIFICATE":
                found.append((x509.load_pem_x509_certificate(match[0].encode()), match[0] + "\n"))
            elif match[1].endswith("PRIVATE KEY"):
                keys.append((load_pem_private_key(match[0].encode(), None), match[0] + "\n"))
        except TypeError:
            raise LoginError("the key is locked with a password. Export it without one") from None
        except (ValueError, UnsupportedAlgorithm):
            raise LoginError("a certificate or key in the files is damaged") from None
    if certificates.strip() and not found:
        raise LoginError("there is no certificate in the files. They must be text files (PEM) that start with BEGIN CERTIFICATE")

    def public(item) -> bytes:
        return item.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if method == "tls":
        if len(keys) != 1:
            raise LoginError("choose exactly one private key together with its certificate")
        own = [text for certificate, text in found if public(certificate.public_key()) == public(keys[0][0].public_key())]
        if not own:
            raise LoginError("the certificate that belongs to this private key is missing")
        kept |= {"cert": own[0], "key": keys[0][1]}
        found = [(certificate, text) for certificate, text in found if text not in own]
    else:
        if keys:
            raise LoginError("with a password, no private key is needed. Choose only the certificate of the other side")
        if not password or len(password) > 200 or not password.isprintable():
            raise LoginError("enter the password")
        kept["password"] = password
    if found:
        if method == "md5":
            raise LoginError("MD5 cannot check a certificate. Leave the files away")
        kept["ca"] = "".join(text for _, text in found)
    return kept


def render(config: Config) -> dict[str, str]:
    if not config.port_logins:
        return {}
    automatic = {name for name, item in config.interface_addresses.items() if not item.address and not item.user}
    return {LOGIN_FILE: json.dumps({item.port: {"method": item.method, "user": item.user, "secret": item.secret, "renew": sorted(name for name in automatic if name == item.port or name.startswith(item.port + "."))}
                                    for item in config.port_logins}, indent=2) + "\n"}


def settings(port: str, login: dict, kept: dict, run: Path) -> dict[str, str]:
    """{file: content} for wpa_supplicant. Names and passwords go in as numbers, so they cannot be read as settings."""
    files = {f"{port}.{name}": kept[name] for name in ("ca", "cert", "key") if name in kept}
    lines = [f"identity={login['user'].encode().hex()}", METHODS[login["method"]]]
    if "password" in kept:
        lines.append(f"password={kept['password'].encode().hex()}")
    if "ca" in kept:
        lines.append(f'ca_cert="{run}/{port}.ca"')
    if login["method"] == "tls":
        lines += [f'client_cert="{run}/{port}.cert"', f'private_key="{run}/{port}.key"']
    files[f"{port}.conf"] = f"ctrl_interface={run}/talk\nap_scan=0\nnetwork={{\n key_mgmt=IEEE8021X\n eapol_flags=0\n " + "\n ".join(lines) + "\n}\n"
    return files


def state(said: str) -> dict:
    """What `wpa_cli status` means."""
    now = dict(line.split("=", 1) for line in said.splitlines() if "=" in line)
    if now.get("Supplicant PAE state") == "AUTHENTICATED" and now.get("EAP state") == "SUCCESS":
        return {"open": True, "problem": None}
    if now.get("Supplicant PAE state") == "HELD" or now.get("EAP state") == "FAILURE":
        return {"open": False, "problem": "The other side did not accept the sign-in, or its certificate is not the one you gave"}
    if "Supplicant PAE state" not in now:
        return {"open": False, "problem": "Starting"}
    return {"open": False, "problem": "The other side has not asked for a sign-in yet"}


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    chosen, status, stopping, programs = json.loads(Path(path).read_text(encoding="utf-8")), {}, threading.Event(), []
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    for port, login in chosen.items():
        try:
            files = settings(port, login, json.loads((SECRETS / login["secret"]).read_text(encoding="utf-8")), RUN)
        except (OSError, ValueError):
            status[port] = {"open": False, "problem": "The password or certificate is not on this machine. Choose Change and enter it again"}
            continue
        for name, text in files.items():
            write_file(RUN / name, text, 0o600)
        subprocess.run(["ip", "link", "set", "dev", port, "up"], capture_output=True, timeout=10)
        programs.append(subprocess.Popen(["wpa_supplicant", "-D", "wired", "-i", port, "-c", str(RUN / f"{port}.conf")], stdin=subprocess.DEVNULL))
        status[port] = state("")
    ended, written = False, None
    while not ended and not stopping.is_set():
        for port in chosen:
            if (RUN / f"{port}.conf").exists():
                try:
                    said = subprocess.run(["wpa_cli", "-p", str(RUN / "talk"), "-i", port, "status"], capture_output=True, text=True, timeout=5).stdout
                except subprocess.TimeoutExpired:
                    continue
                before, status[port] = status[port], state(said)
                if status[port]["open"] and not before["open"]:
                    log.info("%s is open", port)
                    for name in chosen[port]["renew"]:  # it asked for an address while the port was closed, and would wait before it tries again
                        subprocess.run(["networkctl", "renew", name], capture_output=True, timeout=10)
        if status != written:
            write_file(RUN / "status.json", json.dumps(status), 0o644)
            written = json.loads(json.dumps(status))
        ended = any(program.poll() is not None for program in programs)
        stopping.wait(1)
    for program in programs:
        program.terminate()  # it signs out
    for program in programs:
        try:
            program.wait(5)
        except subprocess.TimeoutExpired:
            program.kill()
    raise SystemExit(1 if ended else 0)
