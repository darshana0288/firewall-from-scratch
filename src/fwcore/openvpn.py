"""VPN for devices that use the OpenVPN app, next to WireGuard. The users and the user groups are the same.

Each key is a certificate of its own. The server knows the fingerprints of the certificates that may come in, so there is
no authority whose loss would open the door. OpenVPN gives every certificate its fixed address, and lets it use no other.
"""
import base64
import datetime
import json
import logging
import os
import secrets
import signal
import subprocess
import threading
import time
from pathlib import Path

from .model import OPENVPN_INTERFACE, OPENVPN_PORT, Config
from .store import write_file

OPENVPN_FILE = "openvpn.json"
RUN = Path("/run/fwcore-openvpn")
KEY = Path("/etc/fwcore/openvpn.key")  # stays out of versions and backups, like the key of the other VPN
CIPHERS = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    chosen = config.openvpn
    if not chosen:
        return {}
    return {OPENVPN_FILE: json.dumps({"address": str(chosen.address), "protocol": chosen.protocol, "devices": [
        {"id": device.openvpn, "address": str(device.address), "key": device.public_key} for device in chosen.devices]}, indent=2) + "\n"}


# --- certificates ---

def certificate(name: str, server: bool) -> tuple[str, str, str]:
    """(private key, certificate, fingerprint as base64). It signs itself."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key, who, now = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), datetime.datetime.now(datetime.timezone.utc)
    made = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=2)).not_valid_after(now + datetime.timedelta(days=7300))
            # The device trusts exactly this certificate of the server, and some apps want an authority for that.
            .add_extension(x509.BasicConstraints(ca=server, path_length=0 if server else None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, True, server, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return private, made.public_bytes(serialization.Encoding.PEM).decode(), base64.b64encode(made.fingerprint(hashes.SHA256())).decode()


def server_keys() -> str:
    """What the server needs and never changes: its key, its certificate, and the key that hides the first packets."""
    private, cert, _ = certificate("firewall", True)
    raw = secrets.token_hex(256)
    shared = "-----BEGIN OpenVPN Static key V1-----\n" + "".join(raw[n:n + 32] + "\n" for n in range(0, 512, 32)) + "-----END OpenVPN Static key V1-----\n"
    return json.dumps({"key": private, "cert": cert, "shared": shared})


def device_file(config: Config, private: str, cert: str, server: dict, networks: list[str], everything: bool) -> str:
    """The profile for the OpenVPN app. Everything it needs is inside."""
    chosen = config.openvpn
    lines = ["client", "dev tun", f"proto {chosen.protocol}", f"remote {config.vpn.endpoint} {chosen.port}", "resolv-retry infinite", "nobind", "persist-key", "persist-tun", "remote-cert-tls server", f"data-ciphers {CIPHERS}",
             "auth-nocache", *(["explicit-exit-notify 1"] if chosen.protocol == "udp" else []), f"dhcp-option DNS {chosen.address.ip}", "dhcp-option DOMAIN lan"]
    if everything:
        lines += ["redirect-gateway def1", "block-ipv6"]  # IPv6 would bypass the VPN
    else:
        import ipaddress
        lines += [f"route {network.network_address} {network.netmask}" for network in map(ipaddress.IPv4Network, networks) if network != chosen.address.network]
    blocks = [("ca", server["cert"]), ("cert", cert), ("key", private), ("tls-crypt", server["shared"])]
    return "\n".join(lines) + "\n" + "".join(f"<{name}>\n{text.strip()}\n</{name}>\n" for name, text in blocks)


# --- the service ---

def settings(chosen: dict) -> str:
    """The settings of the server. The keys are files next to it."""
    address, _, bits = chosen["address"].partition("/")
    mask = _mask(int(bits))
    fingerprints = [":".join(f"{byte:02X}" for byte in base64.b64decode(device["key"])) for device in chosen["devices"]]
    return "\n".join([
        "mode server", "tls-server", f"dev {OPENVPN_INTERFACE}", "dev-type tun", "topology subnet", f"ifconfig {address} {mask}",
        f"proto {'udp4' if chosen['protocol'] == 'udp' else 'tcp4-server'}", f"port {OPENVPN_PORT}", *(["multihome"] if chosen["protocol"] == "udp" else []),
        f"cert {RUN}/cert", f"key {RUN}/key", f"tls-crypt {RUN}/shared", "dh none", "tls-version-min 1.2", "remote-cert-tls client",
        f"data-ciphers {CIPHERS}", "disable-dco", "keepalive 10 60", "persist-key", "persist-tun",
        f"client-config-dir {RUN}/clients", "ccd-exclusive", 'push "topology subnet"', f'push "route-gateway {address}"',
        f"max-clients {max(8, 2 * len(fingerprints))}", *(["connect-freq 20 10", "explicit-exit-notify 1"] if chosen["protocol"] == "udp" else []),
        f"status {RUN}/state 5", "status-version 3", "verb 3", "mute 10", "script-security 0", "suppress-timestamps",
        "<peer-fingerprint>", *fingerprints, "</peer-fingerprint>",
    ]) + "\n"


def _mask(bits: int) -> str:
    number = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    return ".".join(str(number >> shift & 255) for shift in (24, 16, 8, 0))


def clients(text: str) -> dict[str, dict]:
    """Who is there now, from the status file: {id: {from, seen, received, sent}}. What we received is what it sent."""
    found = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if parts[0] != "CLIENT_LIST" or len(parts) < 9 or not parts[3]:
            continue
        where = parts[2].removeprefix("udp4:").removeprefix("tcp4-server:").removeprefix("tcp4:")
        found[parts[1]] = {"from": where, "received": int(parts[5]), "sent": int(parts[6])}
    return found


def follow(before: dict, now_there: dict, now: float) -> dict:
    """The new status of every key. A key that left keeps when it was last there, and its data."""
    found = {name: {**entry, "online": False} for name, entry in before.items()}
    for name, entry in now_there.items():
        found[name] = {**entry, "seen": int(now), "online": True}
    return found


def _watch(process) -> None:
    for line in process.stdout:
        if any(word in line for word in ("ERROR", "error", "WARNING", "Options", "failed")) and "TLS Error: TLS" not in line and not line.startswith("Note:"):
            log.warning("openvpn: %s", line.strip()[:300])
        elif "Peer Connection Initiated" in line:
            log.info("openvpn: %s", line.strip()[:200])


def serve(path: str) -> None:
    chosen, keys, stopping = json.loads(Path(path).read_text(encoding="utf-8")), json.loads(KEY.read_text(encoding="utf-8")), threading.Event()
    status = RUN / "status.json"
    try:
        known = json.loads(status.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        known = {}
    known = {device["id"]: known[device["id"]] for device in chosen["devices"] if device["id"] in known}
    write_file(RUN / "cert", keys["cert"], 0o600)
    write_file(RUN / "key", keys["key"], 0o600)
    write_file(RUN / "shared", keys["shared"], 0o600)
    folder, mask = RUN / "clients", _mask(int(chosen["address"].partition("/")[2]))
    folder.mkdir(mode=0o700, exist_ok=True)
    for old in folder.iterdir():
        old.unlink()
    for device in chosen["devices"]:
        write_file(folder / device["id"], f"ifconfig-push {device['address']} {mask}\n", 0o600)
    (RUN / "state").unlink(missing_ok=True)
    write_file(RUN / "openvpn.conf", settings(chosen), 0o600)
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    if not chosen["devices"]:  # OpenVPN does not start without a key that it may let in
        write_file(status, "{}", 0o644)
        log.info("OpenVPN waits for the first key")
        stopping.wait()
        return
    process = subprocess.Popen(["openvpn", "--config", str(RUN / "openvpn.conf")], cwd=RUN, env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")},
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    threading.Thread(target=_watch, args=(process,), daemon=True).start()
    log.info("OpenVPN for %d keys", len(chosen["devices"]))
    try:
        while not stopping.wait(3):
            if process.poll() is not None:
                raise SystemExit("openvpn ended")
            try:
                there = clients((RUN / "state").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                there = {}
            known = follow(known, there, time.time())
            write_file(status, json.dumps(known), 0o644)
    finally:
        process.terminate()
        try:
            process.wait(6)
        except subprocess.TimeoutExpired:
            process.kill()
        write_file(status, json.dumps(follow(known, {}, time.time())), 0o644)
