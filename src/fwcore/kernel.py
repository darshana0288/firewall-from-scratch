"""Everything that changes the running system. Needs root."""
import array
import contextlib
import fcntl
import grp
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from . import countries, lists
from .countries import COUNTRIES_FILE
from . import addresses
from .addresses import DEVICE, PREFIX, SUFFIX, VPN_FILE, VPN_KEY, key_file
from .backup import BACKUP_FILE
from .blocked import BLOCKED_FILE
from .compiler import TABLE
from .filter import FILTER_FILE
from .intrusion import FOLDER as INTRUSION_FOLDER
from .intrusion import INTRUSION_FILE
from .intrusion import RUN as INTRUSION_RUN
from .ipsec import IPSEC_FILE
from .ipsec import RUN as IPSEC_RUN
from .lists import LISTS_FILE
from .local import LOCAL_FILE
from .model import GROUP_KINDS, IKE_INTERFACE, IPSEC_INTERFACE, NAT64_INTERFACE, OPENVPN_SITE, SERVICE_PREFIX, VPN_INTERFACE
from .monitor import ACTIVITY_FILE, FAILOVER_FILE
from .monitor import RUN as MONITOR_RUN
from .pair import PAIR_FILE
from .pair import RUN as PAIR_RUN
from .page import PAGE_FILE
from .portal import ENDED_FILE, PORTAL_FILE, SESSIONS
from .portlogin import LOGIN_FILE
from .portlogin import RUN as LOGIN_RUN
from .pppoe import PPPOE_FILE
from .pppoe import RUN as PPPOE_RUN
from .reporter import GIVEN_FILE, OTHERS_FILE, REPORT_FILE, SECRETS
from .reporter import RUN as REPORT_RUN
from .routing import ROUTING_FILE
from .routing import RUN as ROUTING_RUN
from .securedns import SECURE_DNS_FILE
from .securedns import works as secure_dns_works
from .services import DNS_FILE, LEASES, VENDORS
from .store import write_file
from .flows import FLOWS_FILE
from . import ike, nat64, openvpn, ovpnsites, programs, updates
from .websites import RUN as WEBSITES_RUN
from .websites import WEBSITES_FILE
from .vlanserver import ASKED, VLANS_FILE, VLANS_KEY, secret

RELOAD_SECONDS = 20
_FORWARD = "/proc/sys/net/ipv4/ip_forward"
_FORWARD6 = Path("/proc/sys/net/ipv6/conf/all/forwarding")
_COUNT = Path("/proc/sys/net/netfilter/nf_conntrack_acct")
_TIMES = Path("/proc/sys/net/netfilter/nf_conntrack_timestamp")
NETWORK_FILES = Path("/etc/systemd/network")
DNS_FILES = Path("/etc/fwcore")
# The service that each file belongs to. The filter asks the first one, so it comes second. The monitor sees a change by itself.
UNITS = {SECURE_DNS_FILE: "fwcore-secure-dns.service", DNS_FILE: "fwcore-dns.service", FILTER_FILE: "fwcore-filter.service", ACTIVITY_FILE: None, COUNTRIES_FILE: None, FAILOVER_FILE: None, BLOCKED_FILE: None, PAGE_FILE: "fwcore-page.service", VLANS_FILE: "fwcore-vlans.service", LISTS_FILE: None, LOCAL_FILE: "fwcore-local.service", REPORT_FILE: "fwcore-report.service", PPPOE_FILE: "fwcore-pppoe.service", PORTAL_FILE: "fwcore-portal.service", IPSEC_FILE: "fwcore-ipsec.service", ROUTING_FILE: "fwcore-routing.service", INTRUSION_FILE: "fwcore-intrusion.service", PAIR_FILE: "fwcore-pair.service", openvpn.OPENVPN_FILE: "fwcore-openvpn.service", ovpnsites.OVPN_SITES_FILE: "fwcore-openvpn-sites.service", WEBSITES_FILE: "fwcore-websites.service", FLOWS_FILE: "fwcore-flows.service", LOGIN_FILE: "fwcore-port-login.service", nat64.NAT64_FILE: "fwcore-nat64.service"}
FILTER_STATUS = "/run/fwcore-filter/status.json"
FILTER_SITES = "/run/fwcore-filter/sites.json"
_NETWORKD_RUNS = Path("/run/systemd/netif/state")

# Used at boot when the confirmed version cannot be loaded: let nothing in or through.
EMERGENCY = f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
	chain input {{
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
	}}
	chain forward {{
		type filter hook forward priority filter; policy drop;
	}}
}}
"""


class KernelError(RuntimeError):
    """The system refused a change. The message says why."""


def _nft(*args: str, script: str | None = None) -> str:
    try:
        done = subprocess.run(["nft", *args], input=script, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not run nft: {error}") from None
    if done.returncode != 0:
        raise KernelError(f"nftables refused the rules: {done.stderr.strip()[:500]}")
    return done.stdout


def load(script: str) -> None:
    """Load a ruleset in one transaction: all of it or nothing."""
    _nft("-f", "-", script=script)


def check(script: str) -> None:
    """Ask nftables whether it would accept a ruleset, without changing anything."""
    _nft("-c", "-f", "-", script=script)


def hold(addresses: set[str], macs: set[str] = frozenset(), sites: set[tuple[str, str]] = frozenset()) -> None:
    """Friction Mode: drop everything of these devices, and what goes between a device and the address of a site. Nothing else is held then."""
    script = ""
    for name, found in (("friction", addresses), ("friction_macs", macs), ("friction_sites", [" . ".join(pair) for pair in sites])):
        script += f"flush set inet {TABLE} {name}\n"
        if found:
            script += f"add element inet {TABLE} {name} {{ {', '.join(sorted(found))} }}\n"
    _nft("-f", "-", script=script)


def let_in(devices: set[tuple[str, str]]) -> None:
    """Only these devices, as (network, hardware address), are signed in."""
    script = f"flush set inet {TABLE} signed_in\n"
    if devices:
        script += f"add element inet {TABLE} signed_in {{ {', '.join(f'{chr(34)}{port}{chr(34)} . {mac}' for port, mac in sorted(devices))} }}\n"
    _nft("-f", "-", script=script)


def guests() -> list[dict]:
    """The devices that signed in, as the service without rights wrote it down."""
    try:
        found = json.loads(SESSIONS.read_text(encoding="utf-8"))
        ended = json.loads((DNS_FILES / ENDED_FILE).read_text(encoding="utf-8")) if (DNS_FILES / ENDED_FILE).exists() else {}
        kept = []
        for entry in found:
            network, mac, start, until = str(entry["network"]), str(entry["mac"]), float(entry["start"]), float(entry["until"])
            if re.fullmatch("([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and start > ended.get(f"{network} {mac}", 0):
                kept.append({"network": network, "mac": mac, "start": start, "until": until, "address": str(ipaddress.IPv4Address(entry["address"])), "code": str(entry["code"])[:100] if entry["code"] else None})
        return kept
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        return []


def end_guest(network: str, mac: str, now: float) -> None:
    """Forget the sign-in of this device."""
    path = DNS_FILES / ENDED_FILE
    try:
        ended = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        ended = {key: when for key, when in ended.items() if now - when < 366 * 86400}  # no sign-in lasts longer
        write_file(path, json.dumps({**ended, f"{network} {mac}": now}), 0o644)
    except (OSError, ValueError) as error:
        raise KernelError(f"could not sign out the device: {error}") from None


def site_addresses() -> dict[str, dict[str, list[str]]]:
    """{device: {site: addresses}}, as the DNS service answered. Only for the sites in Friction Mode."""
    try:
        found = json.loads(Path(FILTER_SITES).read_text(encoding="utf-8"))
        # A service without root wrote this, and it goes into the rules.
        return {str(ipaddress.IPv4Address(client)): {str(site): [str(ipaddress.IPv4Address(a)) for a in addresses] for site, addresses in sites.items()} for client, sites in found.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def internet_works() -> dict[str, bool] | None:
    """{port: whether the internet answers there}, measured by the monitor. None if it does not measure now."""
    try:
        found = json.loads((MONITOR_RUN / "wan.json").read_text(encoding="utf-8"))
        return found["ports"] if time.time() - found["time"] < 60 else None
    except (OSError, ValueError, KeyError):
        return None


def use_backup(port: str | None) -> bool:
    """Send the traffic to the internet through this port, with a route that goes first, or take that route away. True if that is so now."""
    ours = ["proto", "88", "metric", "50"]
    now = json.loads(_tell("the way to the internet", "ip", "-j", "-4", "route", "show", "default", "proto", "88") or "[]")
    if port is None:
        try:
            if now:
                _tell("the way to the internet", "ip", "route", "del", "default", *ours)
        except KernelError:  # it can go by itself in this moment, with the port or its gateway
            if json.loads(_tell("the way to the internet", "ip", "-j", "-4", "route", "show", "default", "proto", "88") or "[]"):
                raise
        return True
    routes = json.loads(_tell("the way to the internet", "ip", "-j", "-4", "route", "show", "default", "dev", port) or "[]")
    router = next((route["gateway"] for route in routes if "gateway" in route and route.get("metric") != 50), None)
    if router is None:
        return False  # it has no cable or no address
    if not any(route.get("dev") == port and route.get("gateway") == router for route in now):
        _tell("the way to the internet", "ip", "route", "replace", "default", "via", router, "dev", port, *ours)
    return True


STEER_FIRST = 880  # the priority of our routing rules; the one for a mark comes after it, and its table is this number too


def use_choices(ports: dict[str, int], working: set[str]) -> None:
    """Send marked traffic through its port: {port: mark}. Without a way out there, it goes the normal way."""
    wanted = {STEER_FIRST, *(STEER_FIRST + mark for mark in ports.values())} if ports else set()
    now = {rule["priority"] for rule in json.loads(_tell("the way to the internet", "ip", "-j", "-4", "rule") or "[]") if STEER_FIRST <= rule["priority"] < STEER_FIRST + 10}
    for number in sorted(now - wanted):
        _tell("the way to the internet", "ip", "-4", "rule", "del", "priority", str(number))
    if wanted - now:
        # Our own networks and static routes go first; only the default route is another one.
        if STEER_FIRST not in now:
            _tell("the way to the internet", "ip", "-4", "rule", "add", "priority", str(STEER_FIRST), "lookup", "main", "suppress_prefixlength", "0")
        for mark in sorted(set(ports.values())):
            if STEER_FIRST + mark not in now:
                _tell("the way to the internet", "ip", "-4", "rule", "add", "priority", str(STEER_FIRST + mark), "fwmark", f"{mark}/0xff", "lookup", str(STEER_FIRST + mark))
    for port, mark in ports.items():
        table = ["table", str(STEER_FIRST + mark)]
        routes = json.loads(_tell("the way to the internet", "ip", "-j", "-4", "route", "show", "default", "dev", port) or "[]") if port in working else []
        router = next((route["gateway"] for route in routes if "gateway" in route), None)
        if router:
            _tell("the way to the internet", "ip", "route", "replace", "default", "via", router, "dev", port, "proto", "88", *table)
            # Answers come in on a port that is not the main one.
            strict = Path(f"/proc/sys/net/ipv4/conf/{port}/rp_filter")
            with contextlib.suppress(OSError):
                if strict.read_text(encoding="ascii").strip() == "1":
                    strict.write_text("2", encoding="ascii")
        else:
            subprocess.run(["ip", "route", "flush", *table], capture_output=True, timeout=RELOAD_SECONDS)  # noqa: S607  (an error means that it is empty)


def country_list() -> int | None:
    """When the list of countries was updated."""
    return countries.state()["updated"]


def country_ranges(codes) -> tuple:
    return countries.ranges(codes)


def country_ranges6(codes) -> tuple[tuple[int, int], ...]:
    return countries.ranges(codes, six=True)


def list_ranges6(entries) -> dict[str, tuple]:
    return {entry.name: lists.ranges(entry.name, entry.url, six=True) for entry in entries}


def neighbors() -> list[tuple[str, str, str]]:
    """(port, hardware address, IPv4 address) of the devices that the machine knows now."""
    try:
        done = subprocess.run(["ip", "-j", "-4", "neigh"], text=True, capture_output=True, timeout=10, check=True)
        return [(item["dev"], item["lladdr"], item["dst"]) for item in json.loads(done.stdout or "[]") if "lladdr" in item and not {"FAILED", "INCOMPLETE", "NOARP"} & set(item.get("state", []))]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        raise KernelError(f"could not list the devices: {error}") from None


def allow_ipv6(devices) -> None:
    """The devices, as (port, hardware address), that may use IPv6. All others may not."""
    elements = ", ".join(f'"{port}" . {mac}' for port, mac in sorted(devices))
    _nft("-f", "-", script=f"flush set inet {TABLE} ipv6_devices\n" + (f"add element inet {TABLE} ipv6_devices {{ {elements} }}\n" if elements else ""))


def lists_stamp() -> int | None:
    """Changes when an address list does."""
    return lists.stamp()


def list_ranges(entries) -> dict[str, tuple]:
    return {entry.name: lists.ranges(entry.name, entry.url) for entry in entries}


def remove() -> None:
    """Remove our table, whether or not it exists, and send no device to a VLAN."""
    with contextlib.suppress(KernelError):
        place_devices([])
        shape({})
    _nft("-f", "-", script=f"table inet {TABLE}\ndelete table inet {TABLE}\ndestroy table arp {TABLE}\ndestroy table bridge {TABLE}\n")


def set_forwarding(on: bool, six: bool = False, times: bool = False) -> None:
    """times: each connection knows when it began, for the records that go to other machines. Never together with a pair:
    a change of such a connection ends conntrackd of Ubuntu 26.04 (libnetfilter_conntrack 1.1.1 cannot copy ATTR_TIMESTAMP_EVENT)."""
    try:
        if six:
            _FORWARD6.write_text("1", encoding="ascii")  # stays on; without IPv6 in the settings, the rules stop all of it
        with open(_FORWARD, "w", encoding="ascii") as file:
            file.write("1" if on else "0")
        if on and _COUNT.exists():
            _COUNT.write_text("1", encoding="ascii")  # each connection counts its bytes, for the activity page
            _TIMES.write_text("1" if times else "0", encoding="ascii")
    except OSError as error:
        raise KernelError(f"could not change packet forwarding: {error}") from None


def _hyper_v(port: str) -> bool:
    try:
        return os.path.basename(os.readlink(f"/sys/class/net/{port}/device/driver")) == "hv_netvsc"
    except OSError:
        return False  # another kind of port, or none


def send_single_packets(ports) -> list[str]:
    """Let Linux cut large blocks into packets on Hyper-V ports, because Hyper-V can lose the ones it cuts. Return the ports that changed."""
    siocethtool, read, write = 0x8946, 0x1E, 0x1F  # ETHTOOL_GTSO and ETHTOOL_STSO: what "ethtool -K PORT tso off" uses
    changed = []
    for port in sorted(filter(_hyper_v, ports)):
        value = array.array("I", [read, 0])
        request = struct.pack("16sP", port.encode("ascii"), value.buffer_info()[0]).ljust(40, b"\0")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
                fcntl.ioctl(link, siocethtool, request)
                if value[1]:
                    value[0], value[1] = write, 0
                    fcntl.ioctl(link, siocethtool, request)
                    changed.append(port)
        except OSError as error:
            raise KernelError(f"could not change how {port} sends: {error}") from None
    return changed


# --- the queue of the internet line ---

INCOMING = "fwin"  # what comes from the internet waits in an interface of its own, because Linux can only queue what it sends
_SHAPE = 883


def _cake(kind: str, speed: float) -> list[str]:
    # Upload: the marks from the priorities count. Both ways: the devices share the line, however many connections each one has.
    return ["cake", "bandwidth", f"{round(speed * 1000)}kbit", *(["diffserv4", "dual-srchost"] if kind == "up" else ["besteffort", "dual-dsthost", "ingress"]), "nat"]


def shape(speeds: dict[str, tuple[float, float]]) -> bool:
    """Queue on our side of the internet line, not in the modem: {port: (down, up) in Mbit/s}. True if something changed."""
    index = {name: number for number, name in socket.if_nameindex()}
    now = {item["dev"]: item for item in json.loads(_tell("the line speed", "tc", "-j", "qdisc", "show") or "[]") if item.get("kind") == "cake" and item.get("root")}
    changed, wanted = False, {f"{INCOMING}{index[port]}": port for port in speeds if port in index}

    def right(dev: str, speed: float) -> bool:
        return dev in now and now[dev].get("options", {}).get("bandwidth") == round(speed * 1000) * 125

    for dev in [dev for dev in index if dev.startswith(INCOMING) and dev not in wanted]:
        _tell("the line speed", "ip", "link", "delete", "dev", dev)
        changed = True
    for dev in now:
        if not dev.startswith(INCOMING) and dev not in speeds and now[dev]["handle"] == "8f0:":
            _tell("the line speed", "tc", "qdisc", "delete", "dev", dev, "root")
            subprocess.run(["tc", "filter", "delete", "dev", dev, "ingress", "pref", str(_SHAPE)], capture_output=True, timeout=RELOAD_SECONDS)  # noqa: S607  (gone if the port was made new)
            changed = True
    for incoming, port in wanted.items():
        down, up = speeds[port]
        if not right(port, up):
            _tell("the line speed", "tc", "qdisc", "replace", "dev", port, "root", "handle", "8f0:", *_cake("up", up))
            changed = True
        if incoming not in index:
            _tell("the line speed", "ip", "link", "add", incoming, "type", "ifb")
            _tell("the line speed", "ip", "link", "set", incoming, "up")
        if not right(incoming, down):
            _tell("the line speed", "tc", "qdisc", "replace", "dev", incoming, "root", *_cake("down", down))
            changed = True
        if not any(item.get("kind") == "clsact" for item in json.loads(_tell("the line speed", "tc", "-j", "qdisc", "show", "dev", port) or "[]")):
            _tell("the line speed", "tc", "qdisc", "add", "dev", port, "clsact")
        if incoming not in _tell("the line speed", "tc", "filter", "show", "dev", port, "ingress", "pref", str(_SHAPE)):
            subprocess.run(["tc", "filter", "delete", "dev", port, "ingress", "pref", str(_SHAPE)], capture_output=True, timeout=RELOAD_SECONDS)  # noqa: S607
            _tell("the line speed", "tc", "filter", "add", "dev", port, "ingress", "pref", str(_SHAPE), "protocol", "all", "matchall", "action", "mirred", "egress", "redirect", "dev", incoming)
            changed = True
    return changed


def mark_vlans(wanted: dict[str, int]) -> bool:
    """Write the priority on what leaves through each VLAN, as some internet providers want: {interface: 0 to 7}."""
    changed = False
    for link in json.loads(_tell("the priority of a VLAN", "ip", "-d", "-j", "link", "show", "type", "vlan") or "[]"):
        name = link.get("ifname")
        if name not in wanted:
            continue
        now = {entry["from"]: entry["to"] for entry in link["linkinfo"]["info_data"].get("egress_qos", [])}
        if any(now.get(kind, 0) != wanted[name] for kind in range(8)):
            _tell("the priority of a VLAN", "ip", "link", "set", "dev", name, "type", "vlan", "egress-qos-map", *(f"{kind}:{wanted[name]}" for kind in range(8)))
            changed = True
    return changed


# The kernel keeps our filters apart from others by these numbers, and looks at the lowest first.
_TAGGED, _ONE, _EVERYONE = 880, 881, 882
BROADCAST = "ff:ff:ff:ff:ff:ff"


def _filters(port: str, way: str) -> dict[tuple[int, str, str], str]:
    """Our filters on a port: {(number, hardware address, port it goes to): handle}."""
    found = {}
    for item in json.loads(_tell("the VLANs of devices", "tc", "-j", "filter", "show", "dev", port, way) or "[]"):
        options = item.get("options")
        if options and item.get("pref") in (_TAGGED, _ONE, _EVERYONE):
            keys, action = options.get("keys", {}), options["actions"][0]
            found[item["pref"], keys.get("src_mac") or keys.get("dst_mac") or "", action.get("to_dev", "")] = str(options["handle"])
    return found


def place_devices(devices) -> bool:
    """Treat the untagged traffic of these devices as if it had the tag of their VLAN: [(port, VLAN interface, hardware address)].

    What comes in from the device goes to the VLAN interface, and what the VLAN interface sends to it leaves without a tag.
    So everything that counts for the VLAN counts for the device. Returns False if a port does not exist yet.
    """
    present = {name for _, name in socket.if_nameindex()}
    here = [entry for entry in devices if {entry[0], entry[1]} <= present]
    wanted: dict[tuple[str, str], dict] = {}
    for port, vlan, mac in here:
        # What a switch tagged already is left alone.
        wanted.setdefault((port, "ingress"), {(_TAGGED, "", ""): "protocol 802.1Q flower action pass"})[_ONE, mac, vlan] = f"protocol all flower src_mac {mac} action mirred ingress redirect dev {vlan}"
        out = wanted.setdefault((vlan, "egress"), {(_EVERYONE, BROADCAST, port): f"protocol all flower dst_mac {BROADCAST} action mirred egress mirror dev {port}"})
        out[_ONE, mac, port] = f"protocol all flower dst_mac {mac} action mirred egress redirect dev {port}"
    ready = {item["dev"] for item in json.loads(_tell("the VLANs of devices", "tc", "-j", "qdisc", "show") or "[]") if item.get("kind") == "clsact"}
    remove, add = [], []
    for port in sorted({port for port, _ in wanted} | ready):
        if port not in ready:
            add.append(f"qdisc add dev {port} clsact")
        for way in ("ingress", "egress"):
            now, then = _filters(port, way) if port in ready else {}, wanted.get((port, way), {})
            remove += [f"filter del dev {port} {way} pref {key[0]} handle {now[key]} flower" for key in now if key not in then]
            add += [f"filter add dev {port} {way} pref {key[0]} {then[key]}" for key in then if key not in now]
    if remove or add:
        try:
            done = subprocess.run(["tc", "-batch", "-"], input="\n".join(remove + add) + "\n", text=True, capture_output=True, timeout=RELOAD_SECONDS)  # noqa: S607
        except (OSError, subprocess.TimeoutExpired) as error:
            raise KernelError(f"could not move devices into their VLAN: {error}") from None
        if done.returncode != 0:
            raise KernelError(f"could not move devices into their VLAN: {done.stderr.strip()[:300]}")
    return len(here) == len(devices)


def end_connections() -> None:
    """Empty the connection table, so every open connection is checked again."""
    delete, request_ack, netfilter = (1 << 8) | 2, 0x1 | 0x4, 12
    message = struct.pack("=IHHII", 20, delete, request_ack, 1, 0) + bytes(4)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, netfilter) as link:
            link.settimeout(5)
            link.bind((0, 0))
            link.send(message)
            reply = link.recv(4096)
    except OSError as error:
        raise KernelError(f"could not end existing connections: {error}") from None
    code = struct.unpack_from("=i", reply, 16)[0]
    if code != 0:
        raise KernelError(f"could not end existing connections: {os.strerror(-code)}")


def interfaces() -> list[dict]:
    """The machine's network interfaces, without loopback."""
    try:
        done = subprocess.run(["ip", "-j", "addr"], text=True, capture_output=True, timeout=10, check=True)
        found = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise KernelError(f"could not list the interfaces: {error}") from None
    return [
        {
            "name": item["ifname"],
            "up": item.get("operstate") == "UP",
            "addresses": [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", []) if a.get("family") == "inet"],
            "ipv6": [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", []) if a.get("family") == "inet6" and a.get("scope") == "global"],
        }
        for item in found
        if item["ifname"] != "lo" and not item["ifname"].startswith((INCOMING, NAT64_INTERFACE))
    ]


def manages_addresses() -> bool:
    """Whether systemd-networkd, which our address files are for, runs this machine's network."""
    return _NETWORKD_RUNS.exists()


def _place(name: str) -> Path:
    return (DNS_FILES if name in UNITS else NETWORK_FILES) / name


def setting_files() -> dict[str, str]:
    """Our files with addresses, VLANs, the VPN, DHCP and DNS, as {name: content}."""
    try:
        found = [*NETWORK_FILES.glob(f"{PREFIX}*{SUFFIX}"), *NETWORK_FILES.glob(f"{PREFIX}*{DEVICE}"), *(DNS_FILES / name for name in UNITS if (DNS_FILES / name).exists())]
        return {p.name: p.read_text(encoding="utf-8") for p in found}
    except (OSError, UnicodeDecodeError) as error:
        raise KernelError(f"could not read the network settings: {error}") from None


def save_settings(files: dict[str, str]) -> None:
    """Make our files exactly these. They take effect at the next start or with use_settings."""
    try:
        if VPN_FILE in files:
            vpn_public_key()  # the file only names the key
        if VLANS_FILE in files:
            _vlans_key()
        if openvpn.OPENVPN_FILE in files:
            openvpn_keys()
        if any(IKE_INTERFACE in name for name in files):
            ike_certificate()
        for name, text in files.items():
            for path in re.findall(r"^(?:PrivateKeyFile|PresharedKeyFile)=(\S+)$", text, re.M) if name.startswith(PREFIX + SERVICE_PREFIX) else ():
                if not Path(path).exists():
                    raise KernelError("the private key of a VPN service is not on this machine; delete the service on the page VPN and add its file again")
        old = setting_files()
        for name in set(old) - set(files):
            _place(name).unlink()
        for name, text in files.items():
            if old.get(name) != text:
                _place(name).parent.mkdir(mode=0o755, exist_ok=True)
                write_file(_place(name), text, 0o644)  # networkd and dnsmasq do not run as root
    except OSError as error:
        raise KernelError(f"could not save the network settings: {error}") from None


def _tell(what: str, *command: str) -> str:
    try:
        done = subprocess.run(command, text=True, capture_output=True, timeout=RELOAD_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not change {what}: {error}") from None
    if done.returncode != 0:
        raise KernelError(f"could not change {what}: {done.stderr.strip()[:300]}")
    return done.stdout


def use_settings(changed: set[str], expected: dict[str, str]) -> None:
    """Let the services read the changed files. Expected are the fixed addresses the ports must have then."""
    try:
        if changed - set(UNITS):
            for name in sorted(addresses.created(changed)):
                if not _place(f"{PREFIX}{name}{DEVICE}").exists() or name.startswith((SERVICE_PREFIX, GROUP_KINDS["lacp"])):
                    _remove_device(name)  # networkd would leave it behind, or not see what changed in it
            if VPN_FILE in changed and _place(VPN_FILE).exists() and _exists(VPN_INTERFACE):
                _update_vpn(_place(VPN_FILE).read_text(encoding="utf-8"))
            _free_ports(changed)
            _tell("the addresses", "networkctl", "reload")
            _join_ports(changed)
            _wait_for(expected)
            for name in sorted(changed):  # newer versions of networkd leave IPv6 addresses behind
                if name.startswith(PREFIX) and name.endswith(SUFFIX) and _place(name).exists() and "LinkLocalAddressing=no" in _place(name).read_text(encoding="utf-8"):
                    subprocess.run(["ip", "-6", "addr", "flush", "dev", name[len(PREFIX):-len(SUFFIX)]], capture_output=True, timeout=5)
    finally:
        for name, unit in UNITS.items():
            if unit and (name in changed or name == ROUTING_FILE and changed - set(UNITS) and _place(name).exists()):  # networkd takes learned ways away when it reads its settings
                _tell("DHCP and DNS", "systemctl", "restart" if _place(name).exists() else "stop", unit)


def _free_ports(changed: set[str]) -> None:
    """Take ports out of a group that they no longer belong to. networkd only puts them in."""
    for name in changed:
        if name.startswith(PREFIX) and name.endswith(SUFFIX):
            port = name[len(PREFIX):-len(SUFFIX)]
            master = Path("/sys/class/net", port, "master")
            group = master.resolve().name if master.exists() else ""
            if group.startswith(tuple(GROUP_KINDS.values())) and not (_place(name).exists() and re.search(rf"^(?:Bridge|Bond)={re.escape(group)}$", _place(name).read_text(encoding="utf-8"), re.M)):
                _tell("the ports", "ip", "link", "set", "dev", port, "nomaster")


def _join_ports(changed: set[str], seconds: float = 15) -> None:
    """Wait until every port is in its group. networkd of Ubuntu 24.04 can try it before the group is there, and gives up."""
    wanted, renewed = {}, addresses.created(changed)
    for name, text in setting_files().items():
        if name.endswith(SUFFIX) and _exists(port := name[len(PREFIX):-len(SUFFIX)]):
            group = re.search(r"^(?:Bridge|Bond)=(\S+)$", text, re.M)
            if group and (name in changed or group[1] in renewed):  # a group made anew has lost its ports, though their files are the same
                wanted[port] = group[1]
    def outside() -> list[str]:
        found = {port: Path("/sys/class/net", port, "master") for port in wanted}
        return [port for port, group in sorted(wanted.items()) if (found[port].resolve().name if found[port].exists() else "") != group]
    end, again, why = time.monotonic() + seconds, time.monotonic() + 2, ""
    while missing := outside():
        if time.monotonic() > end:
            raise KernelError(f"{', '.join(missing)} could not be put together with the other ports{': ' if why else ''}{why}")
        if time.monotonic() > again and all(_exists(wanted[port]) for port in missing):
            for port in missing:
                if wanted[port].startswith(GROUP_KINDS["lacp"]):  # a line takes in only ports that are down, and networkd can bring them up too early, again and again
                    subprocess.run(["ip", "link", "set", "dev", port, "down"], capture_output=True, timeout=5)
                    done = subprocess.run(["ip", "link", "set", "dev", port, "master", wanted[port]], text=True, capture_output=True, timeout=5)
                    why = done.stderr.strip()[:200]
                    subprocess.run(["ip", "link", "set", "dev", port, "up"], capture_output=True, timeout=5)
                else:
                    _tell("the ports", "networkctl", "reconfigure", port)
            again = time.monotonic() + (1 if why else 4)
        time.sleep(0.1)


def _exists(name: str) -> bool:
    return name in {found for _, found in socket.if_nameindex()}


def _remove_device(name: str) -> None:
    if _exists(name):
        _tell("the VLANs and the VPN", "ip", "link", "delete", "dev", name, "type", "wireguard" if name == VPN_INTERFACE or name.startswith(SERVICE_PREFIX) else "xfrm" if name in (IPSEC_INTERFACE, IKE_INTERFACE) else "tun" if name.startswith((OPENVPN_SITE, NAT64_INTERFACE)) else "bridge" if name.startswith(GROUP_KINDS["switch"]) else "bond" if name.startswith(GROUP_KINDS["lacp"]) else "vlan")


# --- the VPN ---


def _update_vpn(text: str) -> None:
    """Change the running VPN. networkd would not, and making it anew would cut off every device."""
    port = re.search(r"^ListenPort=([0-9]+)$", text, re.M)[1]
    peers = re.findall(r"^PublicKey=(\S+)\nAllowedIPs=(\S+)(?:\nEndpoint=(\S+))?", text, re.M)
    wanted = {key: allowed for key, allowed, _ in peers}
    now = {line.split()[0] for line in _tell("the VPN", "wg", "show", VPN_INTERFACE, "peers").splitlines()}
    command = ["wg", "set", VPN_INTERFACE, "listen-port", port]
    for key in sorted(now - set(wanted)):
        command += ["peer", key, "remove"]
    for key, address, endpoint in peers:
        command += ["peer", key, "allowed-ips", address, "persistent-keepalive", "25" if endpoint else "0"]
    _tell("the VPN", *command)
    for key, _, endpoint in peers:
        if endpoint:
            call_site(key, endpoint)


def call_site(key: str, endpoint: str) -> None:
    """Tell WireGuard where another site is now. A name that has no address yet is tried again later."""
    try:
        subprocess.run(["wg", "set", VPN_INTERFACE, "peer", key, "endpoint", endpoint], capture_output=True, timeout=5, env={**os.environ, "WG_ENDPOINT_RESOLUTION_RETRIES": "1"})
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"could not look up the VPN site {endpoint}: {error}", file=sys.stderr)


def vpn_public_key() -> str:
    """The public key of this firewall. Makes the private key the first time."""
    path = Path(VPN_KEY)
    try:
        if not path.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
            write_file(path, _tell("the VPN", "wg", "genkey"), 0o600)
        if path.stat().st_mode & 0o777 != 0o640:
            os.chown(path, 0, grp.getgrnam("systemd-network").gr_gid)  # networkd reads it, nobody else
            path.chmod(0o640)
        done = subprocess.run(["wg", "pubkey"], input=path.read_text(encoding="ascii"), text=True, capture_output=True, timeout=10)
    except (OSError, KeyError, UnicodeDecodeError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not prepare the key of the VPN: {error}") from None
    if done.returncode != 0:
        raise KernelError(f"the key of the VPN in {path} is damaged")
    return done.stdout.strip()


def openvpn_keys() -> dict:
    """The certificate of the server for OpenVPN and the key that every profile holds. Makes them the first time."""
    path = openvpn.KEY
    try:
        if not path.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
            write_file(path, openvpn.server_keys(), 0o600)
        os.chown(path, 0, grp.getgrnam("fwcore-openvpn").gr_gid)
        path.chmod(0o640)
        found = json.loads(path.read_text(encoding="utf-8"))
        return {"cert": found["cert"], "shared": found["shared"]}
    except (OSError, KeyError, ValueError) as error:
        raise KernelError(f"could not prepare the key for OpenVPN: {error}") from None


def ike_certificate() -> str:
    """The certificate by which the built-in VPN of a device knows this firewall. Makes it the first time."""
    try:
        if not ike.KEY.exists():
            ike.KEY.parent.mkdir(mode=0o755, exist_ok=True)
            write_file(ike.KEY, ike.authority(), 0o600)
        return json.loads(ike.KEY.read_text(encoding="utf-8"))["certificate"]
    except (OSError, KeyError, ValueError) as error:
        raise KernelError(f"could not prepare the certificate of the VPN: {error}") from None


def ike_devices() -> list[dict]:
    """The same as vpn_devices, for the keys that use the built-in VPN of a device."""
    try:
        chosen = json.loads((DNS_FILES / IPSEC_FILE).read_text(encoding="utf-8"))
        devices = chosen["phones"]["devices"] if isinstance(chosen, dict) and chosen["phones"] else []
    except (OSError, ValueError):
        return []
    try:
        known = json.loads((IPSEC_RUN / "phones.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        known = {}
    return [{"public_key": device["key"], "from": "", "seen": 0, "received": 0, "sent": 0, "online": False, **known.get(device["id"], {})} for device in devices]


def openvpn_devices() -> list[dict]:
    """The same as vpn_devices, for the keys that use the OpenVPN app."""
    try:
        chosen = json.loads((DNS_FILES / openvpn.OPENVPN_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    try:
        known = json.loads((openvpn.RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        known = {}
    return [{"public_key": device["key"], "from": "", "seen": 0, "received": 0, "sent": 0, "online": False, **known.get(device["id"], {})} for device in chosen["devices"]]


def _vlans_key() -> str:
    """What the secrets for the switches are made from. Makes it the first time."""
    path = Path(VLANS_KEY)
    try:
        if not path.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
            write_file(path, secrets.token_hex(32) + "\n", 0o600)
        if path.stat().st_mode & 0o777 != 0o640:
            os.chown(path, 0, grp.getgrnam("fwcore-vlans").gr_gid)  # only its service reads it
            path.chmod(0o640)
        return path.read_text(encoding="ascii").strip()
    except (OSError, KeyError, UnicodeDecodeError) as error:
        raise KernelError(f"could not prepare the key for the switches: {error}") from None


def vlan_answers(addresses) -> dict:
    """The secret for each switch, and what the switches asked last."""
    found = {"switches": {}, "devices": {}}
    with contextlib.suppress(OSError, ValueError):
        found |= json.loads(Path(ASKED).read_text(encoding="utf-8"))
    key = _vlans_key() if addresses else ""
    try:
        return {**found, "secrets": {address: secret(key, address) for address in addresses}}
    except ValueError:
        raise KernelError("that is not an IP address") from None


def save_vpn_key(private: str, preshared: str = "") -> str:
    """Keep the private key for a VPN service that we use, and return the public one."""
    for key in (private, preshared):
        if key and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", key):
            raise KernelError("the file has no valid WireGuard key")
    try:
        done = subprocess.run(["wg", "pubkey"], input=private, text=True, capture_output=True, timeout=10)
        if done.returncode != 0:
            raise KernelError("the file has no valid WireGuard key")
        public = done.stdout.strip()
        for path, key in ((Path(key_file(public)), private), (Path(key_file(public) + ".psk"), preshared)):
            if key:
                path.parent.mkdir(mode=0o755, exist_ok=True)
                write_file(path, key + "\n", 0o600)
                os.chown(path, 0, grp.getgrnam("systemd-network").gr_gid)  # networkd reads it, nobody else
                path.chmod(0o640)
    except (OSError, KeyError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not save the key of the VPN service: {error}") from None
    return public


def vpn_services() -> list[dict]:
    """The VPN services that run, and when each answered last."""
    found = []
    for _, name in socket.if_nameindex():
        if name.startswith(SERVICE_PREFIX):
            for line in _tell("the VPN", "wg", "show", name, "dump").splitlines()[1:]:
                key, _, _, _, seen, received, sent, _ = line.split("\t")
                found.append({"interface": name, "public_key": key, "seen": int(seen), "received": int(received), "sent": int(sent)})
    return found


def vpn_devices() -> list[dict]:
    """The devices the running VPN knows, and when each was last there."""
    if not _exists(VPN_INTERFACE):
        return []
    found = []
    for line in _tell("the VPN", "wg", "show", VPN_INTERFACE, "dump").splitlines()[1:]:  # the first line holds the private key
        key, _, endpoint, _, seen, received, sent, _ = line.split("\t")
        found.append({"public_key": key, "from": "" if endpoint == "(none)" else endpoint, "seen": int(seen), "received": int(received), "sent": int(sent)})
    return found


# --- dynamic DNS and notifications ---


def save_secret(value: str, reader: str = "fwcore-report") -> str:
    """Keep a password, and return the name of its file."""
    name = "s" + secrets.token_hex(12)
    try:
        group = grp.getgrnam(reader).gr_gid  # only its service reads it
        SECRETS.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_file(SECRETS / name, value + "\n", 0o600)
        os.chown(SECRETS / name, 0, group)
        (SECRETS / name).chmod(0o640)
    except (OSError, KeyError) as error:
        raise KernelError(f"could not save the password: {error}") from None
    return name


_SECRET_FILE = re.compile(r"secrets/s[0-9a-f]{24}|vpn\.key|vlans\.key|openvpn\.key")


def pair_files(text: str) -> dict[str, str]:
    """The passwords and keys that belong to these settings, for the second firewall."""
    names = {f"secrets/{name}" for name in re.findall(r"\bs[0-9a-f]{24}\b", text)} | {"vpn.key", "vlans.key", "openvpn.key"}
    return {name: (DNS_FILES / name).read_text(encoding="utf-8") for name in sorted(names) if (DNS_FILES / name).exists()}


def take_pair_files(files: dict[str, str]) -> bool:
    """Keep what the first firewall sent. True: something was new."""
    new = False
    try:
        for name, text in files.items():
            if not _SECRET_FILE.fullmatch(name) or not isinstance(text, str) or len(text) > 4000:
                raise KernelError("the first firewall sent something unknown")
            path = DNS_FILES / name
            if path.exists() and path.read_text(encoding="utf-8") == text:
                continue
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_file(path, text, 0o600)
            if name.startswith("secrets/"):
                os.chown(path, 0, grp.getgrnam("fwcore-report").gr_gid)
                path.chmod(0o640)
            new = True
        if new and "vpn.key" in files:
            vpn_public_key()  # sets who may read it
        if new and "openvpn.key" in files:
            openvpn_keys()
        if new and "vlans.key" in files:
            _vlans_key()
    except (OSError, KeyError, UnicodeDecodeError) as error:
        raise KernelError(f"could not save the keys: {error}") from None
    return new


def pair_status() -> dict:
    try:
        return json.loads((PAIR_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def read_secret(name: str) -> str:
    try:
        return (SECRETS / name).read_text(encoding="utf-8").strip()
    except OSError:
        raise KernelError("a password is not on this machine; choose Change where it belongs and type it again") from None


def save_backup(text: str | None) -> None:
    """Put the locked backup where the service that sends it finds it."""
    path = DNS_FILES / BACKUP_FILE
    try:
        if text is None:
            path.unlink(missing_ok=True)
            return
        write_file(path, text, 0o600)
        os.chown(path, 0, grp.getgrnam("fwcore-report").gr_gid)
        path.chmod(0o640)
    except (OSError, KeyError) as error:
        raise KernelError(f"could not save the backup: {error}") from None


def pppoe_status() -> dict:
    try:
        return json.loads((PPPOE_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": "connecting", "address": None, "since": None, "problem": None}


def port_logins() -> dict:
    try:
        return json.loads((LOGIN_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def ipsec_status() -> dict:
    try:
        return json.loads((IPSEC_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def openvpn_sites() -> dict:
    try:
        return json.loads((ovpnsites.RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def routing_status() -> dict:
    try:
        return json.loads((ROUTING_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"neighbors": [], "routes": [], "problem": None}


def website_status() -> dict:
    try:
        return json.loads((WEBSITES_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def threats() -> dict:
    """How the intrusion protection is doing, and what it found."""
    found = {"status": {"state": "off", "rules": 0, "updated": None, "problem": None}, "events": []}
    with contextlib.suppress(OSError, ValueError):
        found["status"] = json.loads((INTRUSION_RUN / "status.json").read_text(encoding="utf-8"))
    with contextlib.suppress(OSError, ValueError):
        found["events"] = json.loads((INTRUSION_FOLDER / "events.json").read_text(encoding="utf-8"))
    with contextlib.suppress(OSError, ValueError, StopIteration):
        lines = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
        found["memory"] = int(next(line for line in lines if line.startswith("MemTotal")).split()[1]) // 1024
    return found


def report_status() -> dict:
    if not (DNS_FILES / REPORT_FILE).exists():
        return {}
    try:
        return json.loads((REPORT_RUN / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def other_firewalls() -> dict:
    try:
        return json.loads((REPORT_RUN / OTHERS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def given_settings() -> dict:
    """What another firewall gave to this one. Not checked."""
    try:
        return json.loads((REPORT_RUN / GIVEN_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def go_back(version: str, who: dict) -> None:
    """Start the service that installs an older program. It goes on while this one is stopped."""
    programs.ask_for(version, who)
    _tell("the version", "systemctl", "start", "--no-block", programs.UNIT)


def update(what: str, who: dict, sha256: str | None) -> None:
    """Start the service that installs updates. It goes on while this one is stopped."""
    updates.ask_for(what, who, sha256)
    try:
        _tell("the version", "systemctl", "start", "--no-block", updates.UNIT)
    except Exception:
        (updates.FOLDER / "wanted.json").unlink(missing_ok=True)  # or it would look like a running update for a while
        raise


def updating() -> bool:
    return updates.running()


def power(what: str) -> None:
    """Restart the whole machine, or shut it down. It returns at once; systemd does the rest."""
    _tell("the machine", "systemctl", "--no-block", what)


def send_test() -> bool:
    if not (DNS_FILES / REPORT_FILE).exists():
        return False
    _tell("the notifications", "systemctl", "kill", "-s", "USR1", "fwcore-report.service")
    return True


def wake(mac: str, ports) -> list[str]:
    """Send the packet that starts a sleeping device to these ports. Return those that could send it."""
    data, sent = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16, []
    for port in ports:
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, port.encode())
            s.sendto(data, ("255.255.255.255", 9))
            sent.append(port)
    return sent


def dns_works(port: str) -> bool:
    """Whether our own DNS service answers names from the internet."""
    from . import safesearch

    address = next((item["addresses"][0].split("/")[0] for item in interfaces() if item["name"] == port and item["addresses"]), None)
    if address is None:
        return True  # not to be asked now, for example a VPN without its address yet
    for name in ("www.google.com", "www.cloudflare.com", "www.wikipedia.org", "www.google.com"):
        with contextlib.suppress(OSError):
            if safesearch.look_up(name, lambda question: safesearch.ask(question, (address, 53), 4)):
                return True
        time.sleep(1)
    return False


def _wait_for(expected: dict[str, str], wait: float = 8) -> None:
    end = time.monotonic() + wait
    while True:
        # Exactly the expected one: networkd removes the old address a moment later.
        now = {item["name"]: item["addresses"] for item in interfaces()}
        if all(now.get(name) == [address] for name, address in expected.items()):
            return
        if time.monotonic() > end:
            missing = [name for name, address in expected.items() if address not in now.get(name, [])]
            if not missing:
                return
            raise KernelError(f"{missing[0]} did not get the address {expected[missing[0]]}")
        time.sleep(0.2)


def leases() -> list[dict]:
    """Devices that got an address from us, as dnsmasq wrote them down."""
    try:
        lines = Path(LEASES).read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []
    except OSError as error:
        raise KernelError(f"could not read the list of devices: {error}") from None
    found = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit():
            expires, mac, address, name = parts[:4]
            found.append({"expires": int(expires), "mac": mac, "address": address, "name": "" if name == "*" else name})
    return found


MAKERS = Path("/usr/share/ieee-data/oui.txt")  # from the package ieee-data, if it is there
_makers: dict[str, str] = {}


def maker(mac: str) -> str:
    """The company that made a network card, from the public list of the IEEE."""
    if not _makers and MAKERS.exists():
        with contextlib.suppress(OSError):
            for line in MAKERS.read_text(encoding="utf-8", errors="replace").splitlines():
                prefix, found, name = line.partition("(hex)")
                if found:
                    _makers[prefix.strip().replace("-", ":").lower()] = name.strip()
    return _makers.get(mac[:8].lower(), "")


def devices() -> list[dict]:
    """The devices in our networks: those with an address from us, and those the machine talked to."""
    try:
        done = subprocess.run(["ip", "-j", "-4", "neigh"], text=True, capture_output=True, timeout=10, check=True)
        near = json.loads(done.stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise KernelError(f"could not list the devices: {error}") from None
    found = {d["address"]: {"address": d["address"], "mac": d["mac"], "name": d["name"], "interface": "", "online": False} for d in leases()}
    for item in near:
        if "lladdr" in item and not {"FAILED", "INCOMPLETE", "NOARP"} & set(item.get("state", [])):
            device = found.setdefault(item["dst"], {"address": item["dst"], "mac": item["lladdr"], "name": ""})
            device |= {"interface": item["dev"], "online": True}
    systems = {}
    with contextlib.suppress(OSError):
        systems = dict(line.split(" ", 1) for line in Path(VENDORS).read_text(encoding="utf-8", errors="replace").splitlines() if " " in line)
    return [{**device, "maker": maker(device["mac"]), "system": systems.get(device["mac"], "")[:100]} for device in found.values()]


def filter_status() -> dict | None:
    if not _place(FILTER_FILE).exists():
        return None
    try:
        return json.loads(Path(FILTER_STATUS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None  # it is just starting


_LINE = re.compile(rf"{TABLE} (allow|deny|reject) (\*?[A-Za-z][A-Za-z0-9_-]*): (.*)")


def _read_line(entry: dict) -> dict | None:
    match = _LINE.match(str(entry.get("MESSAGE", "")))
    if not match:
        return None
    action, rule, rest = match.groups()
    values: dict[str, str] = {}
    for part in rest.split():
        key, _, value = part.partition("=")
        values.setdefault(key, value)  # an ICMP error repeats the fields of the packet it is about
    port = values.get("DPT", "")
    return {
        "time": int(entry["__REALTIME_TIMESTAMP"]) // 1_000_000,
        "action": action,
        "rule": rule,
        "in": values.get("IN", ""),
        "out": values.get("OUT", ""),
        "page": "PAGE" in values,  # answered with the page for blocked sites
        "source": values.get("SRC", ""),
        "destination": values.get("DST", ""),
        "protocol": values.get("PROTO", ""),
        "port": int(port) if port.isdigit() else None,
    }


def traffic(limit: int, older: bool = False) -> list[dict]:
    """Logged packets, newest first: since the last start, or all that the system log still has. Only the kernel can write these lines."""
    command = ["journalctl", "_TRANSPORT=kernel" if older else "-k", "-r", "-q", "--no-pager", "-n", str(limit), "-g", f"^{TABLE} ",
               "-o", "json", "--output-fields=MESSAGE"]
    try:
        done = subprocess.run(command, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not read the log: {error}") from None
    if done.returncode not in (0, 1):  # 1 means that nothing matched
        raise KernelError(f"could not read the log: {done.stderr.strip()[:300]}")
    found = (_read_line(json.loads(line)) for line in done.stdout.splitlines())
    return [entry for entry in found if entry]


def warnings(interfaces) -> list[str]:
    """Things that can make the rules behave differently from what they say."""
    found = []
    present = {name for _, name in socket.if_nameindex()}
    for name in sorted(set(interfaces) - present):
        found.append(f"interface {name} does not exist on this machine")
    for item in json.loads(_nft("-j", "list", "chains"))["nftables"]:
        chain = item.get("chain", {})
        ours = chain.get("table") == TABLE
        if not ours and chain.get("type") == "filter" and chain.get("hook") in ("input", "forward"):
            found.append(
                f"another firewall also filters traffic: chain {chain['name']} in table "
                f"{chain['family']} {chain['table']}; it can drop what these rules allow"
            )
    return found
