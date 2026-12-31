"""VPN for the client that iPhones, iPads and Macs have built in (IKEv2), and for the strongSwan app on Android.

The users and the user groups are the same as for WireGuard. Each key is a certificate of its own, and strongSwan lets in
only the certificates it has, each with its fixed address. An authority made here signs the certificate of this firewall,
so that the devices know it. Whoever had that authority could pretend to be the firewall, but could not get in.
"""
import base64
import datetime
import hashlib
import ipaddress
import json
import plistlib
import re
import secrets
import uuid
from pathlib import Path

from .model import IKE_INTERFACE, Config

KEY = Path("/etc/fwcore/ike.key")  # the authority; stays out of versions and backups, like the keys of the other VPNs
ID = 43  # ties the connections to the interface
MTU = 1280  # Apple's own choice, and it fits through every line
FRESH = 300  # days until the certificate of the firewall is made anew; Apple takes none that counts for more than 825


def render(config: Config) -> dict | None:
    chosen = config.ike
    if not chosen:
        return None
    return {"address": str(chosen.address), "endpoint": config.vpn.endpoint, "devices": [
        {"id": device.ike, "address": str(device.address), "key": device.public_key, "certificate": device.certificate, "networks": [str(network) for network in device.networks]} for device in chosen.devices]}


# --- certificates ---

def _name(text: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _make(name: str, days: int, issuer=None, authority: bool = False, server: bool = False):
    """(private key, certificate). RSA, because the VPN of Android knows nothing else. Without an issuer, it signs itself."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID

    key, now = rsa.generate_private_key(public_exponent=65537, key_size=3072 if authority else 2048), datetime.datetime.now(datetime.timezone.utc)
    signer, by = issuer if issuer else (key, None)
    made = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(by.subject if by else _name(name)).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=2)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=authority, path_length=0 if authority else None), critical=True)
            .add_extension(x509.KeyUsage(not authority, False, False, False, False, authority, authority, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
    if not authority:
        try:
            known = x509.IPAddress(ipaddress.IPv4Address(name))
        except ValueError:
            known = x509.DNSName(name)
        made = (made.add_extension(x509.SubjectAlternativeName([known]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
    return key, made.sign(signer, hashes.SHA256())


def _pem(key) -> str:
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _der(certificate) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return certificate.public_bytes(serialization.Encoding.DER)


def authority() -> str:
    """The authority of this firewall, for its key file."""
    key, cert = _make(f"Firewall VPN {secrets.token_hex(3)}", 7300, authority=True)
    return json.dumps({"key": _pem(key), "certificate": base64.b64encode(_der(cert)).decode()})


def server(stored: dict, endpoint: str) -> tuple[str, bytes]:
    """(private key, certificate) of the firewall itself, for the name that the devices call."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    issuer = serialization.load_pem_private_key(stored["key"].encode(), None), x509.load_der_x509_certificate(base64.b64decode(stored["certificate"]))
    key, cert = _make(endpoint, FRESH + 90, issuer, server=True)
    return _pem(key), _der(cert)


def device(name: str) -> tuple[object, object, dict]:
    """A new key: (private key, certificate, what the settings keep of it)."""
    key, cert = _make(name, 7300)
    raw = _der(cert)
    return key, cert, {"ike": name, "certificate": base64.b64encode(raw).decode(), "public_key": base64.b64encode(hashlib.sha256(raw).digest()).decode()}


def _bundle(name: str, key, cert, password: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12
    # An old way to lock it, because older iPhones and Macs open no other. The password is in the same file anyway.
    lock = PrivateFormat.PKCS12.encryption_builder().kdf_rounds(20000).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(password.encode())  # noqa: S303
    return pkcs12.serialize_key_and_certificates(name.encode(), key, cert, None, lock)


# --- what a device gets ---

def apple(endpoint: str, address: ipaddress.IPv4Interface, name: str, key, cert, trust: bytes, networks: list[str]) -> bytes:
    """A profile for iPhone, iPad and Mac. Everything is inside."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    known, password = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, secrets.token_urlsafe(12)
    issuer = x509.load_der_x509_certificate(trust).subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    everything = "0.0.0.0/0" in networks
    safety = {"EncryptionAlgorithm": "AES-256-GCM", "IntegrityAlgorithm": "SHA2-256", "DiffieHellmanGroup": 19}

    def payload(kind: str, title: str, **more) -> dict:
        one = str(uuid.uuid4()).upper()
        return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": f"firewall.vpn.{known}.{one}", "PayloadUUID": one, "PayloadDisplayName": title, **more}
    mine = payload("com.apple.security.pkcs12", f"Key {name}", PayloadCertificateFileName=f"{name}.p12", Password=password, PayloadContent=_bundle(name, key, cert, password))
    root = payload("com.apple.security.root", issuer, PayloadCertificateFileName="firewall.cer", PayloadContent=trust)
    vpn = payload("com.apple.vpn.managed", f"VPN {name}", UserDefinedName=f"Firewall ({name})", VPNType="IKEv2", IPv4={"OverridePrimary": int(everything)},
                  DNS={"ServerAddresses": [str(address.ip)], "SupplementalMatchDomains": [""]},
                  IKEv2={"RemoteAddress": endpoint, "RemoteIdentifier": endpoint, "LocalIdentifier": known, "AuthenticationMethod": "Certificate", "CertificateType": "RSA", "PayloadCertificateUUID": mine["PayloadUUID"],
                         "ServerCertificateIssuerCommonName": issuer, "ServerCertificateCommonName": endpoint, "ExtendedAuthEnabled": 0, "DeadPeerDetectionRate": "Medium", "EnablePFS": 1, "DisableRedirect": 1,
                         "IKESecurityAssociationParameters": {**safety, "LifeTimeInMinutes": 1440}, "ChildSecurityAssociationParameters": {**safety, "LifeTimeInMinutes": 480}})
    return plistlib.dumps(payload("Configuration", f"Firewall VPN: {name}", PayloadDescription="Connects this device with your own firewall.", PayloadContent=[root, mine, vpn]))


def android(endpoint: str, name: str, key, cert, trust: bytes) -> tuple[bytes, str]:
    """(profile for the strongSwan app, the password it asks for)."""
    from cryptography.x509.oid import NameOID
    password = secrets.token_hex(4)
    known = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    return json.dumps({"uuid": str(uuid.uuid4()), "name": f"Firewall ({name})", "type": "ikev2-cert", "remote": {"addr": endpoint, "id": endpoint, "cert": base64.b64encode(trust).decode()},
                       "local": {"id": known, "p12": base64.b64encode(_bundle(name, key, cert, password)).decode()}}, indent=2).encode(), password


# --- for strongSwan ---

def connections(chosen: dict, prefix: str, ike: str, esp: str) -> tuple[str, str]:
    """(connections, pools). Each key has its own, so that it gets its own address and nobody else's."""
    lines, pools = [], []
    for number, entry in enumerate(chosen["devices"]):
        pools.append(f'  phone-{number} {{\n    addrs = {entry["address"]}/32\n    dns = {chosen["address"].partition("/")[0]}\n  }}\n')
        lines.append(f"""  phone-{number} {{
    version = 2
    proposals = {ike}
    pools = phone-{number}
    send_cert = always
    unique = replace
    fragmentation = yes
    dpd_delay = 30s
    rekey_time = 0s
    local {{
      auth = pubkey
      certs = {prefix}server.pem
      id = "{chosen["endpoint"]}"
    }}
    remote {{
      auth = pubkey
      certs = {prefix}{number}.pem
      id = "{entry["id"]}"
    }}
    children {{
      net {{
        local_ts = {",".join(entry["networks"])}
        if_id_in = {ID}
        if_id_out = {ID}
        esp_proposals = {esp}
        rekey_time = 0s
        dpd_action = clear
      }}
    }}
  }}
""")
    return "".join(lines), "".join(pools)


def pem(raw: bytes) -> str:
    text = base64.b64encode(raw).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "".join(text[n:n + 64] + "\n" for n in range(0, len(text), 64)) + "-----END CERTIFICATE-----\n"


def there(raw: str, chosen: dict) -> dict[str, dict]:
    """Who is connected now, from `swanctl --list-sas --raw`: {id: {from, received, sent}}."""
    found = {}
    for line in raw.splitlines():
        head = re.match(r"list-sa event \{phone-(\d+) \{(.*)", line.strip())
        if not head or int(head[1]) >= len(chosen["devices"]):
            continue
        ours, _, children = head[2].partition("child-sas")
        if not re.search(r"\bstate=ESTABLISHED\b", ours) or "state=INSTALLED" not in children:
            continue
        host, port = re.search(r"\bremote-host=(\S+)", ours), re.search(r"\bremote-port=(\d+)", ours)
        found[chosen["devices"][int(head[1])]["id"]] = {"from": f"{host[1]}:{port[1] if port else 500}" if host else "", "received": sum(map(int, re.findall(r"\bbytes-in=(\d+)", children))),
                                                       "sent": sum(map(int, re.findall(r"\bbytes-out=(\d+)", children)))}
    return found


def netdev() -> str:
    return f"[NetDev]\nName={IKE_INTERFACE}\nKind=xfrm\nMTUBytes={MTU}\n\n[Xfrm]\nInterfaceId={ID}\nIndependent=yes\n"
