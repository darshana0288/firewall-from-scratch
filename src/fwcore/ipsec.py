"""VPN to routers and firewalls of other brands, with IPsec (IKEv2, or IKEv1 for old ones).

strongSwan does the work. The traffic goes through an interface of its own, ipsec0, so the rules are the same as for
the other VPN. This part writes the settings for strongSwan, starts it, and writes down how each connection is going.
"""
import base64
import json
import logging
import re
import signal
import subprocess
import time
from pathlib import Path

from . import ike, openvpn
from .model import IPSEC_INTERFACE, Config
from .reporter import SECRETS
from .store import write_file

IPSEC_FILE = "ipsec.json"
RUN = Path("/run/fwcore-ipsec")
CERTIFICATES, PRIVATE, PREFIX = Path("/etc/swanctl/x509"), Path("/etc/swanctl/private"), "fwcore-"
SETTINGS, CONNECTIONS, LOG = Path("/etc/strongswan.d/fwcore.conf"), Path("/etc/swanctl/conf.d/fwcore.conf"), Path("/run/charon.fwcore.log")  # AppArmor lets strongSwan use these
ID = 42  # ties the connections to the interface
MTU = 1400  # what is left of a packet, also behind NAT and PPPoE
_IKE = {2: "aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes128gcm16-prfsha256-ecp256,aes256-sha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha512-modp4096",
        1: "aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048"}
_ESP = {2: "aes256gcm16-ecp384,aes256gcm16-ecp256,aes128gcm16-ecp256,aes256gcm16-modp2048,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256gcm16,aes128gcm16,aes256-sha256",
        1: "aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha256,aes256-sha1"}
_SAYS = {
    r"peer not responding|giving up after \d+ retransmits|retransmit \d+ of request": "No answer. Is the address right, and does the other side allow UDP ports 500 and 4500?",
    r"unable to resolve|no address found|resolving .* failed": "The name of the other side has no address",
    r"AUTHENTICATION_FAILED|AUTH_FAILED|MAC mismatched|invalid HASH_V1|could not decrypt|no shared key found|no peer config found|no matching peer config|constraint check failed": "The key or the names (IDs) of the two sides do not match",
    r"NO_PROPOSAL_CHOSEN|no proposal found|received proposals unacceptable": "The other side wants another encryption. Allow AES-256 with SHA-256 and group 14 there",
    r"TS_UNACCEPTABLE|traffic selectors .* unacceptable|no matching CHILD_SA config|INVALID_ID_INFORMATION": "The networks of the two sides do not match. They must be the same on both, mirrored",
}
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    phones = ike.render(config)
    if not config.ipsec_sites and not phones:
        return {}
    ours = {name: str(item.address.network) for name, item in config.interface_addresses.items() if item.address}
    return {IPSEC_FILE: json.dumps({"sites": [{"name": site.name, "endpoint": site.endpoint, "version": site.version, "our_id": site.our_id, "their_id": site.their_id, "secret": site.secret,
                                     "ours": [ours[name] for name in site.ours], "networks": [str(network) for network in site.networks]} for site in config.ipsec_sites], "phones": phones}, indent=2) + "\n"}


def connections(sites: list, read, phones: dict | None = None) -> str:
    """The settings of strongSwan. read(name) gives the shared key. They are only for root."""
    parts, secrets = [], []
    for number, site in enumerate(sites):
        version, theirs = site["version"], site["their_id"] or site["endpoint"]
        begin = "trap|start" if site["endpoint"] else "trap"
        # One pair of networks for each connection inside, because many brands know only that.
        children = "".join(f"""
      net-{a}-{b} {{
        local_ts = {here}
        remote_ts = {there}
        if_id_in = {ID}
        if_id_out = {ID}
        esp_proposals = {_ESP[version]}
        start_action = {begin}
        close_action = trap
        dpd_action = {"restart" if site["endpoint"] else "clear"}
      }}""" for a, here in enumerate(site["ours"]) for b, there in enumerate(site["networks"]))
        parts.append(f"""  site-{number} {{
    version = {version}
    remote_addrs = {site["endpoint"] or "%any"}
    proposals = {_IKE[version]}
    dpd_delay = 15s
    keyingtries = 0
    unique = replace
    mobike = no
    local {{
      auth = psk{f'''
      id = "{site["our_id"]}"''' if site["our_id"] else ""}
    }}
    remote {{
      auth = psk
      id = "{theirs}"
    }}
    children {{{children}
    }}
  }}
""")
        secrets.append(f"""  ike-{number} {{
    id-1 = "{theirs}"
    secret = 0x{read(site["secret"]).encode().hex()}
  }}
""")
    more, pools = ike.connections(phones, PREFIX, _IKE[2], _ESP[2]) if phones else ("", "")
    return f"connections {{\n{''.join(parts)}{more}}}\nsecrets {{\n{''.join(secrets)}}}\n" + (f"pools {{\n{pools}}}\n" if pools else "")


def daemon() -> str:
    """How strongSwan itself behaves: the ways are ours, and it tells us what goes wrong."""
    return f"""charon {{
  install_routes = no
  install_virtual_ip = no
  retransmit_tries = 3
  filelog {{
    fwcore {{
      path = {LOG}
      append = yes
      flush_line = yes
      ike_name = yes
      default = 1
      knl = 0
      net = 0
      enc = 0
    }}
  }}
}}
"""


def states(raw: str, sites: list) -> dict:
    """What `swanctl --list-sas --raw` says about each site: connected or not, since when, and how much went through."""
    found = {site["name"]: {"connected": False, "since": None, "received": 0, "sent": 0} for site in sites}
    for line in raw.splitlines():
        head = re.match(r"list-sa event \{site-(\d+) \{(.*)", line.strip())
        if not head or int(head[1]) >= len(sites) or not re.search(r"\bstate=ESTABLISHED\b", head[2].split("child-sas", 1)[0]):
            continue
        entry = found[sites[int(head[1])]["name"]]
        children = head[2].split("child-sas", 1)[-1]
        if "state=INSTALLED" in children:
            entry["connected"] = True
            age = re.search(r"\bestablished=(\d+)", head[2])
            entry["since"] = int(age[1]) if age else 0
        entry["received"] += sum(map(int, re.findall(r"\bbytes-in=(\d+)", children)))
        entry["sent"] += sum(map(int, re.findall(r"\bbytes-out=(\d+)", children)))
    return found


def problems(text: str, sites: list) -> dict[str, str]:
    """The last thing that went wrong with each site, from the log of strongSwan."""
    found = {}
    for line in text.splitlines():
        words = next((words for pattern, words in _SAYS.items() if re.search(pattern, line, re.I)), None)
        if words:
            name = re.search(r"<site-(\d+)\|", line)
            if name:
                if int(name[1]) < len(sites):
                    found[sites[int(name[1])]["name"]] = words
            elif len(sites) == 1:  # somebody called, and it is not clear who
                found[sites[0]["name"]] = words
    return found


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    sites, phones = (chosen, None) if isinstance(chosen, list) else (chosen["sites"], chosen["phones"])  # up to 1.4.0~rc4 only the sites were there
    status = RUN / "status.json"

    def read(name: str) -> str:
        return (SECRETS / name).read_text(encoding="utf-8").strip()
    usable = []
    for site in sites:
        try:
            read(site["secret"])
            usable.append(site)
        except OSError:
            log.error("%s: the shared key is not on this machine", site["name"])
    lost = {site["name"]: {"connected": False, "since": None, "received": 0, "sent": 0, "problem": "The shared key is not on this machine. Choose Edit and type it again"} for site in sites if site not in usable}
    write_file(SETTINGS, daemon(), 0o644)
    write_file(CONNECTIONS, connections(usable, read, phones), 0o600)
    _clean()
    seen_file, seen, until = RUN / "phones.json", {}, time.time() + ike.FRESH * 86400
    if phones:
        key, mine = ike.server(json.loads(ike.KEY.read_text(encoding="utf-8")), phones["endpoint"])
        for folder, name, text in ((PRIVATE, "server", key), (CERTIFICATES, "server", ike.pem(mine)), *((CERTIFICATES, number, ike.pem(base64.b64decode(entry["certificate"]))) for number, entry in enumerate(phones["devices"]))):
            folder.mkdir(mode=0o700, exist_ok=True)
            write_file(folder / f"{PREFIX}{name}.pem", text, 0o600)
        try:
            seen = {entry["id"]: old[entry["id"]] for old in [json.loads(seen_file.read_text(encoding="utf-8"))] for entry in phones["devices"] if entry["id"] in old}
        except (OSError, ValueError):
            seen = {}
    LOG.unlink(missing_ok=True)
    charon = subprocess.Popen(["/usr/sbin/charon-systemd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    signal.signal(signal.SIGTERM, lambda *_: charon.terminate())  # it says goodbye to the other sides
    loaded, said, at = False, {}, 0
    try:
        while charon.poll() is None:
            if not loaded:
                done = _swanctl("--load-all", "--noprompt")
                loaded = done is not None and done.returncode == 0
                if done and done.returncode not in (0, 111) and "connecting to" not in done.stderr:  # 111: it is still starting
                    log.warning("%s", done.stderr.strip()[-500:])
            else:
                if LOG.exists():
                    with open(LOG, encoding="utf-8", errors="replace") as file:
                        file.seek(at if at <= LOG.stat().st_size else 0)
                        said |= problems(file.read(), usable)
                        at = file.tell()
                    if at > 500_000:
                        LOG.write_text("")
                        at = 0
                done = _swanctl("--list-sas", "--raw")
                if done and done.returncode == 0:
                    found = states(done.stdout, usable)
                    said = {name: words for name, words in said.items() if not found[name]["connected"]}
                    now = int(time.time())
                    if phones:
                        seen = openvpn.follow(seen, ike.there(done.stdout, phones), now)
                        write_file(seen_file, json.dumps(seen), 0o644)
                        if now > until:  # the certificate of the firewall gets old: start again with a new one
                            charon.terminate()
                    write_file(status, json.dumps({**{name: {**entry, "since": now - entry["since"] if entry["connected"] else None, "problem": said.get(name)} for name, entry in found.items()}, **lost}), 0o644)
            try:
                charon.wait(5 if loaded else 0.5)
            except subprocess.TimeoutExpired:
                continue
    finally:
        CONNECTIONS.unlink(missing_ok=True)
        _clean()
        if phones:
            write_file(seen_file, json.dumps(openvpn.follow(seen, {}, time.time())), 0o644)
        status.unlink(missing_ok=True)
    raise SystemExit(charon.wait() and 1)


def _clean() -> None:
    for folder in (CERTIFICATES, PRIVATE):
        for old in folder.glob(f"{PREFIX}*.pem"):
            old.unlink()


def _swanctl(*args: str):
    try:
        return subprocess.run(["/usr/sbin/swanctl", *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        log.warning("swanctl: %s", error)
        return None


def netdev() -> str:
    return f"[NetDev]\nName={IPSEC_INTERFACE}\nKind=xfrm\nMTUBytes={MTU}\n\n[Xfrm]\nInterfaceId={ID}\nIndependent=yes\n"
