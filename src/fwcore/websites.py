"""Websites on your own servers, found by their name, with a certificate that browsers trust.

All of them share one internet address and the ports 80 and 443. Caddy does the work: it gets the certificates from
Let's Encrypt (ACME), renews them, and passes each request on to the right server. This part writes its settings, starts
it, and writes down how each certificate is doing.
"""
import json
import logging
import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path

from .model import SITES_PORT, SITES_TLS_PORT, Config
from .store import write_file

WEBSITES_FILE = "websites.json"
RUN, STATE = Path("/run/fwcore-websites"), Path("/var/lib/fwcore-websites")
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing without a website."""
    if not config.websites:
        return {}
    return {WEBSITES_FILE: json.dumps([{"host": s.host, "address": str(s.address), "port": s.port, "https": s.https, "others": [str(other) for other in s.others], "spread": s.spread} for s in config.websites], indent=2) + "\n"}


def settings(sites: list[dict], state: Path, extra: str = "") -> str:
    """For Caddy. Names and addresses were checked by the model, so nothing in them can mean something else here."""
    parts = [f"""{{
	admin off
	skip_install_trust
	http_port {SITES_PORT}
	https_port {SITES_TLS_PORT}
	grace_period 3s
	storage file_system {state}
	log {{
		output stderr
		format json
		level INFO
	}}
	servers {{
		protocols h1 h2
		timeouts {{
			read_header 20s
			idle 2m
		}}
	}}
	{extra}
}}
"""]
    for site in sites:
        # A server inside often has a certificate that it made itself. The way to it is our own network.
        way = ["tls_insecure_skip_verify"] if site["https"] else []
        inner, servers = "", [site["address"], *site["others"]]
        if len(servers) > 1:
            # A visitor stays at one server, where the login is. One that does not answer is left out for half a minute.
            way.append("dial_timeout 2s")
            inner = f"\n\t\tlb_policy {'first' if site['spread'] == 'backup' else 'ip_hash'}\n\t\tlb_try_duration 8s\n\t\tfail_duration 30s"
        if way:
            inner += "\n\t\ttransport http {\n\t\t\t" + "\n\t\t\t".join(way) + "\n\t\t}"
        to = " ".join(f"{'https' if site['https'] else 'http'}://{server}:{site['port']}" for server in servers)
        parts.append(f"""{site["host"]} {{
	reverse_proxy {to} {{{inner}
	}}
}}
""")
    return "\n".join(parts)


def certificate(host: str, state: Path) -> int | None:
    """Until when the certificate for this name counts."""
    import datetime

    from cryptography import x509

    ends = []
    for path in state.glob(f"certificates/*/{host}/{host}.crt"):
        try:
            found = x509.load_pem_x509_certificate(path.read_bytes())
            until = getattr(found, "not_valid_after_utc", None) or found.not_valid_after.replace(tzinfo=datetime.timezone.utc)  # the library of Ubuntu 24.04 has only the second
            ends.append(int(until.timestamp()))
        except (OSError, ValueError):
            continue
    return max(ends, default=None)


def problem_of(line: str) -> tuple[str, str] | None:
    """(name, what to do) if this line of the log of Caddy says that a certificate did not come."""
    try:
        entry = json.loads(line)
        if entry.get("level") not in ("error", "warn") or not str(entry.get("logger", "")).startswith("tls"):
            return None
        host, said = str(entry.get("identifier") or (entry.get("identifiers") or [""])[0]), str(entry.get("error", ""))
    except (ValueError, AttributeError, IndexError):
        return None
    if not host or not said:
        return None
    for part, words in (("error:rateLimited", "Let's Encrypt was asked too often for this name. It tries again later by itself"),
                        ("error:dns", "This name does not lead to this firewall yet. Set it at the company where you have the name, or use dynamic DNS"),
                        ("error:connection", "Let's Encrypt could not reach this firewall. Ports 80 and 443 must arrive here: look at the router of your provider"),
                        ("error:unauthorized", "Another machine answered for this name. The name must lead to this firewall"),
                        ("dial tcp", "The firewall cannot reach Let's Encrypt. Is the internet there?")):
        if part in said:
            return host, words
    return host, re.sub(r"\s+", " ", said)[:200]


def _watch(process, problems: dict) -> None:
    for line in process.stderr:
        found = problem_of(line)
        if found:
            problems[found[0]] = found[1]
            log.warning("certificate for %s: %s", *found)
        elif '"level":"error"' in line or not line.startswith("{"):
            log.warning("caddy: %s", line.strip()[:400])


def status(hosts: list[str], problems: dict, now: float, state: Path) -> dict:
    found = {}
    for host in hosts:
        until = certificate(host, state)
        good = until is not None and until > now
        found[host] = {"until": until, "problem": None if good and until - now > 7 * 86400 else problems.get(host)}
    return found


def serve(path: str, extra: str = "") -> None:
    sites, problems, stopping = json.loads(Path(path).read_text(encoding="utf-8")), {}, threading.Event()
    file = RUN / "Caddyfile"
    write_file(file, settings(sites, STATE, extra), 0o600)
    home = {"HOME": str(STATE), "XDG_DATA_HOME": str(STATE), "XDG_CONFIG_HOME": str(STATE)}
    process = subprocess.Popen(["caddy", "run", "--config", str(file), "--adapter", "caddyfile"], env={**os.environ, **home}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    threading.Thread(target=_watch, args=(process, problems), daemon=True).start()
    log.info("%d websites", len(sites))
    try:
        while not stopping.wait(3):
            if process.poll() is not None:
                raise SystemExit("caddy ended")
            write_file(RUN / "status.json", json.dumps(status([site["host"] for site in sites], problems, time.time(), STATE)), 0o644)
    finally:
        process.terminate()
        try:
            process.wait(6)
        except subprocess.TimeoutExpired:
            process.kill()
        (RUN / "status.json").unlink(missing_ok=True)
