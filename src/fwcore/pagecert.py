"""The certificate of the web page: the one from the installation, a newer one of our own, or one that the admin brings.

The one from the installation always stays. It is used again when the other one cannot be loaded, so a bad file never
locks anyone out.
"""
import datetime
import hashlib
import ipaddress
import logging
import ssl
from pathlib import Path

from .store import write_file

FILE = "page.pem"  # certificate, those above it, and the key: one file, so that they always fit together
LONGEST, SOON = 100_000, 30  # days
log = logging.getLogger("fwcore")


class CertificateError(ValueError):
    pass


def _ends(cert) -> datetime.datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)  # Ubuntu 24.04


def _names(cert) -> list[str]:
    from cryptography import x509

    try:
        found = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    return [*found.get_values_for_type(x509.DNSName), *map(str, found.get_values_for_type(x509.IPAddress))][:50]


def use(tls: ssl.SSLContext, folder: Path) -> None:
    """New connections get this certificate."""
    if (folder / FILE).exists():
        try:
            tls.load_cert_chain(folder / FILE)
            return
        except (OSError, ValueError) as error:  # SSLError is an OSError
            log.warning("the certificate of the web page cannot be used, so the first one is back: %s", error)
    tls.load_cert_chain(folder / "cert.pem", folder / "key.pem")


def current(folder: Path) -> str:
    """The certificate in use, as text."""
    try:
        text = (folder / FILE).read_text(encoding="ascii")
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(folder / FILE)
        return text[text.index("-----BEGIN CERTIFICATE-----"):text.index("-----END CERTIFICATE-----")] + "-----END CERTIFICATE-----\n"
    except (OSError, ValueError):
        return (folder / "cert.pem").read_text(encoding="ascii")


def show(folder: Path, now: datetime.datetime | None = None) -> dict:
    from cryptography import x509

    text = current(folder)
    cert, now = x509.load_pem_x509_certificate(text.encode()), now or datetime.datetime.now(datetime.timezone.utc)
    return {"names": _names(cert), "own": cert.issuer == cert.subject, "issuer": cert.issuer.rfc4514_string()[:200], "until": int(_ends(cert).timestamp()),
            "days": (_ends(cert) - now).days, "print": hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest(), "first": not (folder / FILE).exists()}


def read(certificate: str, key: str, now: datetime.datetime | None = None) -> str:
    """Check what the admin brings, and return the text of our file."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    if not isinstance(certificate, str) or not isinstance(key, str) or len(certificate) + len(key) > LONGEST:
        raise CertificateError("choose the file with the certificate and the file with its key")
    form = {"encoding": serialization.Encoding.PEM, "format": serialization.PublicFormat.SubjectPublicKeyInfo}
    try:
        chain = x509.load_pem_x509_certificates(certificate.encode())
    except ValueError:
        raise CertificateError("the first file is not a certificate in the PEM format. It starts with -----BEGIN CERTIFICATE-----") from None
    try:
        private = serialization.load_pem_private_key((key.strip() or certificate).encode(), None)
        ours = private.public_key().public_bytes(**form)
    except TypeError:
        raise CertificateError("the key is locked with a password. Bring it without one") from None
    except Exception:  # what this library says differs from version to version
        raise CertificateError("the second file is not a private key in the PEM format. It starts with -----BEGIN PRIVATE KEY----- or similar") from None
    leaf = next((cert for cert in chain if cert.public_key().public_bytes(**form) == ours), None)
    if leaf is None:
        raise CertificateError("this key does not belong to this certificate")
    if _ends(leaf) <= (now or datetime.datetime.now(datetime.timezone.utc)):
        raise CertificateError(f"this certificate ended on {_ends(leaf):%d %B %Y}")
    if not _names(leaf):
        raise CertificateError("this certificate names no address, so browsers refuse it. Ask for one with a SAN (subject alternative name)")
    return "".join(cert.public_bytes(serialization.Encoding.PEM).decode() for cert in (leaf, *(cert for cert in chain if cert is not leaf))) + private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def make(names: list[str], days: int = 825) -> str:
    """A new one of our own, for these names and addresses. Browsers warn about it until someone trusts it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(text):
        try:
            return x509.IPAddress(ipaddress.IPv4Address(text))
        except ValueError:
            return x509.DNSName(text)
    key, who, now = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Firewall")]), datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([name(text) for text in names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode() + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def keep(tls: ssl.SSLContext, folder: Path, text: str | None) -> None:
    """Use this one from now on, or the one from the installation again."""
    if text is None:
        (folder / FILE).unlink(missing_ok=True)
    else:
        trial = folder / "page.trial"
        try:
            write_file(trial, text)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(trial)
        except (OSError, ValueError) as error:
            raise CertificateError(f"the web page cannot use it: {error}") from None
        finally:
            trial.unlink(missing_ok=True)
        write_file(folder / FILE, text)
    use(tls, folder)
