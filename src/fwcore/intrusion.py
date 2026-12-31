"""Intrusion protection: looks into the traffic for known attacks and malware, and can stop it.

Suricata does the work, with the public rules of Emerging Threats. nftables hands it the first part of every connection
of the chosen networks. If Suricata is not there, the traffic passes; the other rules of the firewall always count.
This service has no rights but the one to receive that traffic. It downloads the rules once a day.
"""
import io
import ipaddress
import json
import logging
import re
import signal
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from .model import FILTER_PORT, INSPECT_QUEUE, Config
from .store import write_file

INTRUSION_FILE = "intrusion.json"
FOLDER, RUN = Path("/var/lib/fwcore-intrusion"), Path("/run/fwcore-intrusion")
URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
EVERY, RETRY = 24 * 3600, 1800
MOST_BYTES, MOST_RULES_BYTES, MOST_EVENTS, MOST_LOG = 60_000_000, 300_000_000, 500, 5_000_000
KEEP_SECONDS = 30 * 86400
# The files of the public list that belong to each choice.
GROUPS = {
    "malware": ("emerging-malware", "emerging-mobile_malware", "emerging-worm", "emerging-coinminer", "botcc", "botcc.portgrouped", "threatview_CS_c2"),
    "attacks": ("emerging-exploit", "emerging-exploit_kit", "emerging-attack_response", "emerging-current_events", "emerging-shellcode", "emerging-sql", "emerging-dos", "emerging-netbios", "emerging-web_client", "emerging-web_server", "emerging-web_specific_apps"),
    "phishing": ("emerging-phishing",),
    "addresses": ("compromised", "drop", "dshield", "ciarmy"),
}
_ALWAYS = {"botcc", "botcc.portgrouped", "compromised", "drop", "dshield", "ciarmy", "threatview_CS_c2"}  # whole lists of bad addresses
_RULE = re.compile(r"^alert (.*\bsid:\s*(\d+)\s*;.*)$")
_SETTINGS = """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[{home}]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: "1521"
    SSH_PORTS: "22"
    DNP3_PORTS: "20000"
    MODBUS_PORTS: "502"
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: "21"
    GENEVE_PORTS: "6081"
    VXLAN_PORTS: "4789"
    TEREDO_PORTS: "3544"
default-log-dir: {logs}
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: alerts.json
      append: yes
      types:
        - alert:
            metadata: no
            tagged-packets: no
logging:
  default-log-level: error
  outputs:
    - console:
        enabled: yes
unix-command:
  enabled: no
nfq:
  mode: accept
  fail-open: yes
max-pending-packets: 1024
runmode: workers
flow:
  memcap: 64mb
  hash-size: 32768
  prealloc: 2000
stream:
  memcap: 48mb
  checksum-validation: no
  midstream: true
  inline: auto
  reassembly:
    memcap: 96mb
    depth: 1mb
detect:
  profile: low
  sgh-mpm-context: single
mpm-algo: auto
spm-algo: auto
app-layer:
  protocols:
    tls: {{enabled: yes, detection-ports: {{dp: 443}}}}
    http: {{enabled: yes, libhtp: {{default-config: {{personality: IDS, request-body-limit: 100kb, response-body-limit: 100kb}}}}}}
    http2: {{enabled: yes}}
    quic: {{enabled: yes}}
    ssh: {{enabled: yes}}
    smtp: {{enabled: yes}}
    imap: {{enabled: detection-only}}
    pop3: {{enabled: detection-only}}
    ftp: {{enabled: yes}}
    tftp: {{enabled: yes}}
    smb: {{enabled: yes, detection-ports: {{dp: "139, 445"}}}}
    nfs: {{enabled: yes}}
    dcerpc: {{enabled: yes}}
    dns: {{tcp: {{enabled: yes, detection-ports: {{dp: "53, {names}"}}}}, udp: {{enabled: yes, detection-ports: {{dp: "53, {names}"}}}}}}
    rdp: {{enabled: yes}}
    rfb: {{enabled: yes, detection-ports: {{dp: "5900, 5901"}}}}
    snmp: {{enabled: yes}}
    sip: {{enabled: yes}}
    ntp: {{enabled: yes}}
    dhcp: {{enabled: yes}}
    ike: {{enabled: yes}}
    krb5: {{enabled: yes}}
    mqtt: {{enabled: yes}}
    modbus: {{enabled: no}}
    dnp3: {{enabled: no}}
    enip: {{enabled: no}}
default-rule-path: {rules}
rule-files:
  - firewall.rules
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
"""
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    chosen = config.intrusion
    if not chosen:
        return {}
    home = sorted({str(item.address.network) for name, item in config.interface_addresses.items() if item.address and config.interfaces.get(name) != "WAN"} | ({str(config.vpn.address.network)} if config.vpn else set()) | ({str(config.openvpn.address.network)} if config.openvpn else set()) | ({str(config.ike.address.network)} if config.ike else set()))
    return {INTRUSION_FILE: json.dumps({"home": home, "block": chosen.block, "groups": list(chosen.groups), "ignore": sorted(sid for sid, _ in chosen.ignore)}, indent=2) + "\n"}


def rules(archive: bytes, chosen: dict) -> tuple[str, int]:
    """(text, number) of the rules in use. Those that only fit serious things stop the traffic, if that is on."""
    wanted = {name for group in chosen["groups"] for name in GROUPS[group]}
    ignore, found, size = set(chosen["ignore"]), [], 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            name = Path(member.name).name.removesuffix(".rules")
            size += member.size
            if size > MOST_RULES_BYTES:
                raise ValueError("the rules are too big")
            if not member.isfile() or name not in wanted:
                continue
            for line in tar.extractfile(member).read().decode("utf-8", "replace").splitlines():
                rule = _RULE.match(line)
                if not rule or int(rule[2]) in ignore:
                    continue
                stops = chosen["block"] and (name in _ALWAYS or re.search(r"\bsignature_severity (Major|Critical)\b", rule[1]))
                found.append(f"{'drop' if stops else 'alert'} {rule[1]}")
    if not found:
        raise ValueError("there are no rules in it")
    return "\n".join(found) + "\n", len(found)


def settings(chosen: dict, folder: Path, run: Path) -> str:
    return _SETTINGS.format(home=",".join(chosen["home"]) or "192.168.0.0/16", logs=run, rules=folder, names=FILTER_PORT)


class Events:
    """What was found, the newest first. The same thing between the same two is one entry that counts."""

    def __init__(self, file: Path, home: list[str]):
        self._file, self._home, self.changed = file, [ipaddress.IPv4Network(network) for network in home], False
        try:
            self._all = {tuple(entry[key] for key in ("sid", "device", "other", "action")): entry for entry in reversed(json.loads(file.read_text(encoding="utf-8")))}
        except (OSError, ValueError, KeyError, TypeError):
            self._all = {}

    def _inside(self, text: str) -> bool:
        try:
            return any(ipaddress.ip_address(text) in network for network in self._home)
        except ValueError:
            return False

    def add(self, line: str) -> None:
        try:
            entry = json.loads(line)
            alert, when = entry["alert"], datetime.fromisoformat(entry["timestamp"]).timestamp()
            source, target = (entry["src_ip"], entry.get("src_port")), (entry["dest_ip"], entry.get("dest_port"))
            from_inside = self._inside(source[0]) or not self._inside(target[0])
            device, other = (source, target) if from_inside else (target, source)
            action = "blocked" if alert.get("action") == "blocked" else "seen"
            key = (int(alert["signature_id"]), device[0], other[0], action)
            old = self._all.pop(key, None)
            self._all[key] = {"sid": key[0], "name": str(alert["signature"])[:200], "category": str(alert.get("category", ""))[:100], "severity": int(alert.get("severity", 3)), "device": device[0], "other": other[0], "port": target[1], "protocol": str(entry.get("proto", ""))[:10],
                              "outgoing": from_inside, "action": action, "first": old["first"] if old else when, "last": when, "times": (old["times"] if old else 0) + 1}
        except (ValueError, KeyError, TypeError):
            return
        self.changed = True
        while len(self._all) > MOST_EVENTS:
            del self._all[next(iter(self._all))]

    def save(self, now: float) -> None:
        self._all = {key: entry for key, entry in self._all.items() if now - entry["last"] < KEEP_SECONDS}
        write_file(self._file, json.dumps(list(reversed(self._all.values()))), 0o644)
        self.changed = False


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "firewall"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=120) as reply:  # noqa: S310
        data = reply.read(MOST_BYTES + 1)
    if len(data) > MOST_BYTES:
        raise ValueError("the rules are too big")
    return data


def serious(folder: Path, since: float) -> list[tuple[float, str]]:
    """What the owner should hear about: new since then, and blocked or dangerous."""
    try:
        entries = json.loads((folder / "events.json").read_text(encoding="utf-8"))
        return sorted((e["first"], f"{'Blocked' if e['action'] == 'blocked' else 'Seen'}: {e['name']}. Device {e['device']}, other side {e['other']}.") for e in entries if e["first"] > since and (e["severity"] == 1 or e["action"] == "blocked"))
    except (OSError, ValueError, KeyError, TypeError):
        return []


class Watcher:
    def __init__(self, chosen: dict, folder: Path = FOLDER, run: Path = RUN, fetch=_fetch, clock=time.time):
        self._chosen, self._folder, self._run, self._fetch, self._clock = chosen, folder, run, fetch, clock
        self.events, self._log, self._at = Events(folder / "events.json", chosen["home"]), run / "alerts.json", 0
        self.status = {"state": "starting", "rules": 0, "updated": None, "problem": None}
        self._next = 0.0

    def update(self) -> bool:
        """Get newer rules if it is time. True: Suricata has to read them again."""
        now, archive, made = self._clock(), self._folder / "rules.tar.gz", self._folder / "firewall.rules"
        if now < self._next:
            return False
        fresh = archive.exists() and now - archive.stat().st_mtime < EVERY
        self._next, self.status["problem"] = now + 60, None
        if not fresh:
            try:
                data = self._fetch(URL)
                rules(data, {**self._chosen, "ignore": []})
                temporary = archive.with_suffix(".new")
                temporary.write_bytes(data)
                temporary.replace(archive)
                fresh = True
            except (OSError, ValueError, tarfile.TarError, urllib.error.URLError) as error:
                self.status["problem"] = f"The rules could not be downloaded: {error}"[:300]
                self._next = now + RETRY
                log.warning("%s", self.status["problem"])
        elif made.exists() and self.status["rules"]:
            self._next = archive.stat().st_mtime + EVERY
            return False
        if not archive.exists():
            return False
        try:
            text, number = rules(archive.read_bytes(), self._chosen)
        except (ValueError, tarfile.TarError, OSError) as error:
            archive.unlink(missing_ok=True)
            self.status["problem"] = f"The rules are damaged: {error}"[:300]
            return False
        same = made.exists() and self.status["rules"] and made.read_text(encoding="utf-8") == text
        if not same:
            write_file(made, text)
        self.status |= {"rules": number, "updated": int(archive.stat().st_mtime)}
        if fresh:
            self._next = archive.stat().st_mtime + EVERY
        return not same

    def read(self) -> None:
        """Take what Suricata wrote since the last look."""
        try:
            size = self._log.stat().st_size
        except OSError:
            return
        if size < self._at:
            self._at = 0
        with open(self._log, "rb") as file:
            file.seek(self._at)
            data = file.read(MOST_LOG)
        end = data.rfind(b"\n") + 1
        for line in data[:end].decode("utf-8", "replace").splitlines():
            self.events.add(line)
        self._at += end
        if self._at > MOST_LOG:
            with open(self._log, "r+b") as file:
                file.truncate(0)
            self._at = 0

    def say(self) -> None:
        write_file(self._run / "status.json", json.dumps(self.status), 0o644)


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    watcher, stopping, suricata, saved = Watcher(chosen), [], None, 0.0
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    write_file(RUN / "suricata.yaml", settings(chosen, FOLDER, RUN))
    watcher.say()
    while not stopping:
        new = watcher.update()
        if suricata is None and watcher.status["rules"]:
            suricata = subprocess.Popen(["/usr/bin/suricata", "-c", str(RUN / "suricata.yaml"), "-q", str(INSPECT_QUEUE), "-l", str(RUN)], stdin=subprocess.DEVNULL)
            watcher.status["state"] = "loading"
        elif suricata and new:
            suricata.send_signal(signal.SIGUSR2)
        if suricata and suricata.poll() is not None:
            watcher.status |= {"state": "stopped", "problem": "Suricata stopped. The log says why: journalctl -u fwcore-intrusion"}
            watcher.say()
            raise SystemExit(1)
        if watcher.status["state"] == "loading" and _listens():
            watcher.status["state"] = "on"
        watcher.read()
        now = time.monotonic()
        if watcher.events.changed and now - saved > 2:
            watcher.events.save(time.time())
            saved = now
        watcher.say()
        time.sleep(1)
    if suricata:
        suricata.terminate()
        try:
            suricata.wait(10)
        except subprocess.TimeoutExpired:
            suricata.kill()
    watcher.read()
    watcher.events.save(time.time())
    (RUN / "status.json").unlink(missing_ok=True)


def _listens(table: str = "/proc/net/netfilter/nfnetlink_queue") -> bool:
    """Whether Suricata takes the traffic already. Loading the rules can take a minute."""
    try:
        return any(line.split()[:1] == [str(INSPECT_QUEUE)] for line in Path(table).read_text(encoding="ascii").splitlines())
    except OSError:
        return False
