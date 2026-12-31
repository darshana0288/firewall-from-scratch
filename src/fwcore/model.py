"""Configuration model and strict validation.

Every value that ends up in the ruleset is checked against a narrow pattern
or parsed into a typed value here, so the compiler never emits raw user text.
"""
import base64
import binascii
import functools
import hashlib
import datetime
import ipaddress
import json
import re
from dataclasses import dataclass, replace

from .schedule import DAYS, Schedule, minutes

from .apps import APPS, SHARED
from .safesearch import SAFE

PORT_ZONES = ("WAN", "LAN", "DMZ", "MGMT")
ZONES = (*PORT_ZONES, "VPN")
INSIDE, ANYWHERE = "INSIDE", "ANY"  # in a rule: every zone but WAN, and every zone
SERVICE_PREFIX = "vpnout-"  # for the VPN services that we use
PPPOE_INTERFACE = "pppoe0"  # the internet behind a port where the provider asks for a user name
GROUP_KINDS = {"switch": "sw-", "lacp": "lag-", "backup": "lag-"}  # several ports used as one, and the start of their common name
OPENVPN_SITE = "ovs-"  # and the start of its file: a site that we reach with OpenVPN
IPSEC_INTERFACE = "ipsec0"  # to the firewalls of other brands
OPENVPN_INTERFACE = "ovpn0"  # the devices with the OpenVPN app; in the settings, vpn0 means all three
IKE_INTERFACE = "ike0"  # the devices that use what they have built in (IKEv2)
VPN_INTERFACE = "vpn0"  # the only one in the VPN zone; made by us, not a port
VPN_INTERFACES = (VPN_INTERFACE, OPENVPN_INTERFACE, IKE_INTERFACE)
MANAGEMENT_ZONES = ("LAN", "MGMT")
ACTIONS = ("allow", "deny", "reject")
MAX_IP = 2**32 - 1
MAX_LEASES = 1000  # dnsmasq does not hand out more
FILTER_PORT = 5300  # where the DNS filter listens; nftables sends the lookups there
PAGE_PORT = 5380  # where the page for blocked sites listens; nftables sends the visits there
PAGE_TLS_PORT = 5381  # the same page over https, with a certificate made here
NAT64_INTERFACE = "nat64-"  # and a number: where the traffic of devices without IPv4 becomes IPv4 (see nat64.py)
NAT64_PORT = 5305  # where these devices ask for names; nftables sends the lookups there
PAIR_PORT, CONNECTIONS_PORT = 5391, 3780  # where the second firewall gets the settings, and (UDP) the open connections
SITES_PORT, SITES_TLS_PORT = 5382, 5383  # where the websites of your own servers arrive; nftables sends them there
OPENVPN_PORT = 5384  # where OpenVPN listens; nftables sends the port of your choice there
PORTAL_PORT = 5390  # where guests sign in; nftables sends the first page they open there
INSPECT_QUEUE = 10  # where Suricata takes the packets
PAGE_ADDRESS = "192.0.2.1"  # the answer for a blocked name. It belongs to nobody; nftables catches it
EXCEPTION_PORT = 5310  # and the ones after it: the filter for devices with exceptions of their own
MOST_VPN_SERVICES = 5
MOST_PLACED = 500  # devices with a VLAN of their own
VLAN_PORT = 1812  # where switches and access points ask for the VLAN of a device (RADIUS)
MOST_EXCEPTIONS = 10  # different sets of allowed sites; each one is a filter with all the names in memory
TEMPLATE_PORT = 5320  # and the ones after it: the filter for each network template
MOST_TEMPLATES = 10  # with rules about names; each one is a filter with all the names in memory
WATCH_PORT = 5301  # the same without block lists, for networks whose activity is recorded
SECURE_DNS_PORT = 5304  # where dnsmasq asks when lookups go to the internet encrypted
# The providers for that: the name in their certificate, and their addresses.
SECURE_DNS = {"cloudflare": ("cloudflare-dns.com", "1.1.1.1", "1.0.0.1"), "quad9": ("dns.quad9.net", "9.9.9.9", "149.112.112.112"), "google": ("dns.google", "8.8.8.8", "8.8.4.4")}
# What a device can be. The web page has a picture for each.
DEVICE_KINDS = ("windows-pc", "windows-laptop", "mac", "macbook", "linux-pc", "laptop", "computer", "iphone", "ipad", "android", "phone", "tablet", "watch", "tv", "console", "speaker", "camera", "printer", "smart-home",
                "server", "storage", "router", "switch", "access-point", "virtual-machine", "other")
LISTS = ("ads", "ads_strict", "threats", "adult", "gambling", "social")

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_DASHED_MAC = re.compile(r"[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}")
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
_CERTIFICATES = re.compile(r"\s*(-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*){1,10}")
_HOST_NAME = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
_IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")

Range = tuple[int, int]


class ConfigError(ValueError):
    """The configuration is invalid. The message is safe to show to an admin."""


@dataclass(frozen=True)
class Service:
    protocol: str
    ports: tuple[Range, ...] = ()


@dataclass(frozen=True)
class Rule:
    name: str
    src_zone: str
    dst_zone: str
    source: tuple[Range, ...]  # empty means any
    destination: tuple[Range, ...]  # empty means any
    services: tuple[Service, ...]  # empty means any
    action: str
    log: bool
    enabled: bool
    schedule: Schedule | None = None  # always on
    source_macs: tuple[str, ...] = ()  # a device matches by either one
    source_lists: tuple[str, ...] = ()  # and by the address lists from the internet
    destination_lists: tuple[str, ...] = ()
    from_networks: tuple[str, ...] = ()  # only these ports of the zone; empty means all of them
    to_networks: tuple[str, ...] = ()


@dataclass(frozen=True)
class AddressList:
    """Addresses from the internet, downloaded every day."""

    name: str
    url: str


@dataclass(frozen=True)
class OneToOne:
    """A public address that belongs to one device inside, in both directions."""

    name: str
    port: str
    public: ipaddress.IPv4Address
    address: ipaddress.IPv4Address


@dataclass(frozen=True)
class WanGuard:
    """What can not really come from the internet."""

    private: bool  # addresses that nobody has on the internet
    spoofed: bool  # addresses of our own networks


@dataclass(frozen=True)
class Priority:
    """Uploads that go first, or last, when the line is full. It needs the speed of the line."""

    name: str
    source: tuple[Range, ...]
    source_macs: tuple[str, ...]
    services: tuple[Service, ...]
    first: bool


@dataclass(frozen=True)
class DnsName:
    """A name of our own."""

    name: str
    address: ipaddress.IPv4Address
    everything: bool  # also every name under it


@dataclass(frozen=True)
class DynamicDns:
    """A public name that follows our internet address."""

    name: str
    provider: str
    host: str
    user: str
    secret: str | None  # the name of a file with the password


@dataclass(frozen=True)
class Notice:
    """Who is told when something happens."""

    name: str
    kind: str
    to: str
    server: str
    port: int
    user: str
    sender: str
    secret: str | None
    events: tuple[str, ...]


@dataclass(frozen=True)
class Syslog:
    server: str
    port: int
    protocol: str


@dataclass(frozen=True)
class Website:
    """A website on a server inside, which the internet reaches by its name."""

    name: str
    host: str
    address: ipaddress.IPv4Address
    port: int
    https: bool  # how the server itself speaks
    others: tuple[ipaddress.IPv4Address, ...] = ()  # more servers with the same website
    spread: str = "share"  # what the others are for


@dataclass(frozen=True)
class FlowExport:
    """Another machine that gets a record of every connection."""

    server: ipaddress.IPv4Address
    port: int
    kind: str  # netflow or ipfix
    networks: tuple[str, ...]


@dataclass(frozen=True)
class OtherFirewall:
    """A firewall at another place that this one watches."""

    name: str
    address: str
    port: int
    certificate: str  # its fingerprint
    secret: str


SHARED_PARTS = ("filter", "dns", "names", "page")  # what shared.py can take from one firewall to another


@dataclass(frozen=True)
class SettingsFrom:
    """Some settings come from another firewall."""

    firewall: str  # the name of one of the other firewalls
    parts: tuple[str, ...]


@dataclass(frozen=True)
class SignInServer:
    """A RADIUS or LDAP server that checks the passwords of some users of the web page."""

    server: str
    port: int
    secret: str | None  # RADIUS
    kind: str = "radius"
    account: str = ""  # LDAP: the name of a person there, with {user} in it
    certificate: str = ""  # LDAP: whom to believe, as PEM. Empty means the authorities that Ubuntu knows


@dataclass(frozen=True)
class AutoBackup:
    """Where a locked backup goes after every change: to a folder on a web server (WebDAV), or with an email."""

    passphrase: str  # the file with it
    url: str
    user: str
    secret: str | None
    notice: str | None


@dataclass(frozen=True)
class GuestPortal:
    """Devices in these networks reach nothing until somebody pressed a button or typed a code."""

    networks: tuple[str, ...]
    title: str
    text: str
    hours: int  # with the button
    codes: tuple[dict, ...]  # name, code, hours, devices, until. None: the button is enough
    exempt: tuple[Range, ...]
    exempt_macs: tuple[str, ...]


@dataclass(frozen=True)
class Opening:
    """One port of a device that the internet may reach with IPv6. The device keeps the last half of its address when the provider changes the first."""

    name: str
    network: str
    device: int
    protocol: str
    port: int


@dataclass(frozen=True)
class Ipv6:
    """IPv6 from one internet port for some of our networks."""

    port: str
    networks: tuple[str, ...]
    address: ipaddress.IPv6Interface | None  # None: the provider tells everything
    gateway: ipaddress.IPv6Address | None
    prefix: ipaddress.IPv6Network | None
    openings: tuple[Opening, ...] = ()
    translated: tuple[str, ...] = ()  # the networks where devices without IPv4 still reach servers that have only IPv4

    def network(self, name: str) -> ipaddress.IPv6Network:
        """The part of a fixed prefix for one of our networks."""
        first, number = int(self.prefix.network_address), self.networks.index(name)
        return ipaddress.IPv6Network((first + (number << 64), 64))


@dataclass(frozen=True)
class OutboundNat:
    name: str
    src_zone: str
    snat_to: int | None  # None means masquerade


@dataclass(frozen=True)
class PortForward:
    name: str
    protocol: str
    port: int
    to_zone: str
    to_address: int
    to_port: int
    log: bool


@dataclass(frozen=True)
class Guest:
    """A template: these addresses may reach the internet and nothing else."""

    name: str
    zone: str
    addresses: Range


@dataclass(frozen=True)
class InterfaceAddress:
    """How one network port gets its own address."""

    address: ipaddress.IPv4Interface | None  # None means automatic (DHCP)
    gateway: ipaddress.IPv4Address | None = None
    dns: tuple[ipaddress.IPv4Address, ...] = ()
    user: str | None = None  # with PPPoE; then all traffic goes through PPPOE_INTERFACE
    secret: str | None = None  # the file with the password
    service: str | None = None


@dataclass(frozen=True)
class Vlan:
    """A separate network on the same cable, told apart by a number (802.1Q)."""

    name: str
    port: str
    number: int
    priority: int = 0  # written on every packet that leaves through it (802.1p)

    @property
    def interface(self) -> str:
        return f"{self.port}.{self.number}"


@dataclass(frozen=True)
class InsideRule:
    """A rule inside one network. It looks at the hardware addresses, before anything else does."""

    name: str
    networks: tuple[str, ...]
    allow: bool
    source: tuple[str, ...]
    destination: tuple[str, ...]
    kind: str


@dataclass(frozen=True)
class PortGroup:
    """Several ports that work as one: like a switch, or as one faster or safer line (LACP, or one that waits)."""

    name: str
    kind: str
    ports: tuple[str, ...]
    apart: bool = False  # devices at different ports of the switch reach only the firewall

    @property
    def interface(self) -> str:
        return GROUP_KINDS[self.kind] + self.name


@dataclass(frozen=True)
class PortLogin:
    """A port where the provider or the switch asks who we are, before anything else goes through (802.1X)."""

    port: str
    method: str
    user: str
    secret: str


@dataclass(frozen=True)
class Placed:
    """A device that belongs in a VLAN, by its hardware address."""

    mac: str
    vlan: Vlan
    by_switch: bool  # its switch or access point asks us and tags its traffic; otherwise we move untagged traffic ourselves


@dataclass(frozen=True)
class Switch:
    """A switch or access point that asks us for the VLAN of each device (RADIUS)."""

    name: str
    address: ipaddress.IPv4Address
    unsigned: bool  # it cannot sign its questions, as old ones


@dataclass(frozen=True)
class Route:
    """The way to a network behind another router."""

    name: str
    destination: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address
    interface: str  # the port that shares a network with the gateway


@dataclass(frozen=True)
class VpnDevice:
    """One key: the settings on one phone or computer. It can belong to a user."""

    name: str
    address: ipaddress.IPv4Address
    public_key: str  # with OpenVPN, the fingerprint of its certificate
    user: str | None = None
    openvpn: str | None = None  # the name in its certificate; None is WireGuard
    ike: str | None = None  # the same, for the VPN that a device has built in
    certificate: str = ""  # only there
    networks: tuple[ipaddress.IPv4Network, ...] = ()  # only there: what goes through the VPN


@dataclass(frozen=True)
class VpnAccess:
    """What the users of one VPN user group reach. It counts after the rules, so a rule can still block something."""

    name: str
    users: tuple[str, ...]
    source: tuple[Range, ...]
    networks: tuple[str, ...]  # interfaces
    destination: tuple[Range, ...]  # single devices, wherever they are inside
    services: tuple[Service, ...]  # empty means any; it does not count for the internet
    internet: bool


@dataclass(frozen=True)
class VpnSite:
    """Another router or firewall, with whole networks behind it."""

    name: str
    public_key: str
    networks: tuple[ipaddress.IPv4Network, ...]  # there
    address: ipaddress.IPv4Address | None  # of the router there inside our VPN, if it has one
    endpoint: str | None  # name:port. Without it, the other side has to call us
    ours: tuple[str, ...]  # our networks it is connected with
    start: str  # who may start connections: both, here or there
    services: tuple[Service, ...]  # what they may use here; empty means any


@dataclass(frozen=True)
class IpsecSite:
    """The same with IPsec, for routers and firewalls that do not know WireGuard."""

    name: str
    networks: tuple[ipaddress.IPv4Network, ...]
    endpoint: str | None  # address or name. Without it, the other side has to call us
    ours: tuple[str, ...]
    start: str
    services: tuple[Service, ...]
    secret: str  # the file with the shared key
    version: int  # of IKE
    our_id: str
    their_id: str


@dataclass(frozen=True)
class OpenvpnSite:
    """The same with OpenVPN. We are the client, with a file from the other side."""

    name: str
    networks: tuple[ipaddress.IPv4Network, ...]
    ours: tuple[str, ...]
    start: str
    services: tuple[Service, ...]
    profile: str  # the secret file that holds what was in the file

    @property
    def interface(self) -> str:
        return OPENVPN_SITE + self.profile[1:9]


@dataclass(frozen=True)
class BgpNeighbor:
    name: str
    address: ipaddress.IPv4Address
    number: int  # of its autonomous system
    secret: str | None


@dataclass(frozen=True)
class Routing:
    """Other routers that tell us the way to their networks, and learn the way to ours."""

    announce: tuple[str, ...]  # our networks
    ospf_networks: tuple[str, ...]  # where routers with OSPF are
    area: int
    secret: str | None  # for OSPF
    number: int | None  # of our autonomous system, for BGP
    neighbors: tuple[BgpNeighbor, ...]
    rip_networks: tuple[str, ...] = ()  # where routers with RIP are
    rip_secret: str | None = None


@dataclass(frozen=True)
class Intrusion:
    """Look into the traffic of these networks for known attacks."""

    networks: tuple[str, ...]
    block: bool  # or only tell
    groups: tuple[str, ...]
    ignore: tuple[tuple[int, str], ...]  # (number, name) of rules that are off


@dataclass(frozen=True)
class Shared:
    """An address that belongs to both firewalls of a pair. The one that works has it."""

    port: str
    shared: ipaddress.IPv4Address
    other: ipaddress.IPv4Address  # the own address of the other firewall there


@dataclass(frozen=True)
class Pair:
    """Another firewall that takes over when this one is gone."""

    second: bool  # it gets its settings from the first one
    port: str  # the cable between the two
    peer: ipaddress.IPv4Address
    secret: str
    addresses: tuple[Shared, ...]


@dataclass(frozen=True)
class Vpn:
    """A WireGuard server for devices that are somewhere else."""

    address: ipaddress.IPv4Interface  # of the firewall inside the VPN
    port: int
    endpoint: str  # how the devices find the firewall on the internet
    devices: tuple[VpnDevice, ...]
    sites: tuple[VpnSite, ...] = ()


@dataclass(frozen=True)
class OpenVpn:
    """The same VPN for devices with the OpenVPN app."""

    address: ipaddress.IPv4Interface
    port: int  # on the internet side
    protocol: str
    devices: tuple[VpnDevice, ...]


@dataclass(frozen=True)
class IkeVpn:
    """The same VPN for the client that iPhones, iPads and Macs have built in."""

    address: ipaddress.IPv4Interface
    devices: tuple[VpnDevice, ...]


@dataclass(frozen=True)
class NetworkService:
    """DNS for the devices behind one port, and addresses for them (DHCP) if there is a range."""

    address: ipaddress.IPv4Interface  # of the port itself
    first: ipaddress.IPv4Address | None = None
    last: ipaddress.IPv4Address | None = None


@dataclass(frozen=True)
class Reservation:
    """A device that always gets the same address."""

    name: str
    mac: str
    address: ipaddress.IPv4Address


@dataclass(frozen=True)
class DnsFilter:
    """Names that do not exist for the devices of these networks."""

    networks: tuple[str, ...]
    lists: tuple[str, ...]
    allow: tuple[str, ...]  # each with everything under it
    block: tuple[str, ...]
    apps: tuple[str, ...]  # blocked too, by the names of their servers
    skip: tuple[Range, ...]  # devices without the filter
    skip_macs: tuple[str, ...] = ()
    safe: tuple[str, ...] = ()  # which sites must leave out what is not for children
    allow_for: tuple[tuple[tuple[Range, ...], tuple[str, ...], str], ...] = ()  # (addresses, hardware addresses, site): only these devices may open it

    @functools.cached_property
    def exceptions(self) -> list[tuple[int, tuple[Range, ...], tuple[str, ...], tuple[str, ...]]]:
        """(port, addresses, hardware addresses, sites) for the devices with allowed sites of their own; the first match counts.
        One with both kinds of addresses is for a device that matches both. The same sites have the same port."""
        # Between two of these points, every address has the same sites.
        points = sorted({point for ranges, _, _ in self.allow_for for low, high in ranges for point in (low, high + 1)})
        by_ip: dict[tuple[str, ...], list[Range]] = {}
        for low, end in zip(points, points[1:], strict=False):
            sites = {site for ranges, _, site in self.allow_for if any(first <= low <= last for first, last in ranges)}
            if sites:
                by_ip.setdefault(tuple(sorted(sites)), []).append((low, end - 1))
        by_mac: dict[tuple[str, ...], list[str]] = {}
        for mac in sorted({mac for _, macs, _ in self.allow_for for mac in macs}):
            by_mac.setdefault(tuple(sorted({site for _, macs, site in self.allow_for if mac in macs})), []).append(mac)
        found = [(merge(ranges), tuple(macs), tuple(sorted({*some, *more}))) for some, ranges in by_ip.items() for more, macs in by_mac.items() if some != more]
        found += [((), tuple(macs), sites) for sites, macs in by_mac.items()] + [(merge(ranges), (), sites) for sites, ranges in by_ip.items()]
        ports = {sites: EXCEPTION_PORT + n for n, sites in enumerate(sorted({sites for *_, sites in found}))}
        return [(ports[sites], ranges, macs, sites) for ranges, macs, sites in found]


@dataclass(frozen=True)
class BlockPage:
    """The page that a browser shows instead of a blocked site."""

    contact: str
    https: bool = False


@dataclass(frozen=True)
class Blocked:
    """Records of what was blocked."""

    days: int


@dataclass(frozen=True)
class Countries:
    """Countries whose addresses are blocked."""

    codes: tuple[str, ...]
    incoming: bool  # connections that start there
    outgoing: bool  # connections that go there
    show: bool  # the country of addresses in the log


@dataclass(frozen=True)
class Decoy:
    """An address without a device. Whoever tries it is looking around in the network."""

    name: str
    address: ipaddress.IPv4Address
    interface: str


@dataclass(frozen=True)
class Friction:
    """Devices whose connection keeps dropping, or only their connection to some sites."""

    name: str
    addresses: tuple[Range, ...]
    macs: tuple[str, ...]  # a device matches by either one
    sites: tuple[str, ...]  # empty means everything
    works: int  # seconds, on average
    stops: int
    schedule: Schedule | None


@dataclass(frozen=True)
class Limit:
    """Devices or networks that get only a part of the speed of the internet connection."""

    name: str
    addresses: tuple[Range, ...]
    macs: tuple[str, ...]  # a device matches by either one
    down: float | None  # megabits per second, or None for no limit
    up: float | None
    together: bool  # they share it; otherwise each device gets this speed
    schedule: Schedule | None
    networks: tuple[str, ...] = ()  # everything behind these ports too


@dataclass(frozen=True)
class VpnService:
    """A WireGuard server of somebody else, which carries traffic to the internet."""

    name: str
    server: str
    port: int
    public_key: str
    address: ipaddress.IPv4Interface  # of this firewall there
    key: str  # our public key; the private one is in a file, out of versions and backups
    preshared: bool

    @property
    def interface(self) -> str:
        return f"{SERVICE_PREFIX}{hashlib.sha256(self.name.encode()).hexdigest()[:8]}"


@dataclass(frozen=True)
class Template:
    """What a network, or some devices, may do on the internet. The most exact choice of a device counts: itself, then its group or range, then its network."""

    name: str
    networks: tuple[str, ...]
    singles: tuple[tuple[Range, ...], tuple[str, ...]]  # (addresses, hardware addresses) that were chosen one by one
    groups: tuple[tuple[Range, ...], tuple[str, ...]]
    only: bool  # nothing but these apps and sites works; otherwise these apps are blocked
    apps: tuple[str, ...]
    allow: tuple[str, ...]
    block: tuple[str, ...]
    lists: tuple[str, ...]
    safe: tuple[str, ...]
    vpn: str  # which VPNs its devices may use themselves: allow, block or only
    vpn_servers: tuple[Range, ...]
    service: VpnService | None  # carries all its traffic to the internet
    down: float | None
    up: float | None
    together: bool

    @property
    def filters(self) -> bool:
        """Whether it has a DNS filter of its own, instead of the settings for ad blocking."""
        return bool(self.only or self.apps or self.block or self.lists or self.safe or self.vpn != "allow")

    @property
    def used(self) -> bool:
        return bool(self.networks or any(self.singles) or any(self.groups))


@dataclass(frozen=True)
class WanChoice:
    """Traffic that goes to the internet through a chosen port."""

    name: str
    port: str
    source: tuple[Range, ...]
    source_macs: tuple[str, ...]  # a device matches by either one
    destination: tuple[Range, ...]
    services: tuple[Service, ...]


@dataclass(frozen=True)
class Activity:
    """Networks where the firewall records which sites the devices use."""

    networks: tuple[str, ...]
    days: int  # how long the records are kept


@dataclass(frozen=True)
class Config:
    interfaces: dict[str, str]
    management_zones: tuple[str, ...]
    management_ports: tuple[Range, ...]
    rules: tuple[Rule, ...]
    outbound_nat: tuple[OutboundNat, ...]
    port_forwards: tuple[PortForward, ...]
    isolated: tuple[Range, ...]
    isolated_macs: tuple[str, ...]
    friction: tuple[Friction, ...]
    countries: Countries | None
    block_page: BlockPage | None
    blocked: Blocked | None
    decoys: tuple[Decoy, ...]
    failover: tuple[str, str] | None  # the WAN port that is used, and the one for when it fails
    wan_choices: tuple[WanChoice, ...]  # the first match counts
    limits: tuple[Limit, ...]
    templates: tuple[Template, ...]  # only those that something uses
    vpn_services: tuple[VpnService, ...]
    guests: tuple[Guest, ...]
    interface_addresses: dict[str, InterfaceAddress]  # a port that is not listed keeps its settings from Ubuntu
    vlans: tuple[Vlan, ...]
    placed: tuple[Placed, ...]
    switches: tuple[Switch, ...]
    refuse_others: bool  # whether a switch hears "no" about a device without a VLAN
    routes: tuple[Route, ...]
    vpn: Vpn | None  # None also when it is switched off
    vpn_access: tuple[VpnAccess, ...]
    network_services: dict[str, NetworkService]
    reservations: tuple[Reservation, ...]
    secure_dns: str | None  # the provider, instead of dns_servers
    dns_servers: tuple[ipaddress.IPv4Address, ...]  # empty means the ones that the internet side gave us
    dns_filter: DnsFilter | None  # None also when no network uses it
    activity: Activity | None
    address_lists: tuple[AddressList, ...] = ()
    one_to_one: tuple[OneToOne, ...] = ()
    nat_reflection: bool = False
    wan_guard: WanGuard | None = None
    share: int = 0  # percent of the connections that use the backup port also while the main one works
    line_speeds: tuple[tuple[str, float, float], ...] = ()  # (port, down, up) in Mbit/s, to keep the line quick when it is full
    priorities: tuple[Priority, ...] = ()
    dns_names: tuple[DnsName, ...] = ()
    dnssec: bool = False
    time_networks: tuple[str, ...] = ()
    mdns_networks: tuple[str, ...] = ()
    dynamic_dns: tuple[DynamicDns, ...] = ()
    notices: tuple[Notice, ...] = ()
    syslog: Syslog | None = None
    auto_backup: AutoBackup | None = None
    guest_portal: GuestPortal | None = None
    ipsec_sites: tuple[IpsecSite, ...] = ()
    openvpn_sites: tuple[OpenvpnSite, ...] = ()
    port_groups: tuple[PortGroup, ...] = ()
    port_logins: tuple[PortLogin, ...] = ()
    inside_rules: tuple[InsideRule, ...] = ()
    routing: Routing | None = None
    openvpn: OpenVpn | None = None
    ike: IkeVpn | None = None
    websites: tuple[Website, ...] = ()
    flow_export: FlowExport | None = None
    sign_in_server: SignInServer | None = None
    other_firewalls: tuple[OtherFirewall, ...] = ()
    watched_by: str | None = None  # the hash of the code that lets another firewall ask how this one is
    settings_given: tuple[str, ...] = ()  # what whoever has this code may also read
    settings_from: SettingsFrom | None = None
    intrusion: Intrusion | None = None
    pair: Pair | None = None
    ipv6: Ipv6 | None = None

    @property
    def watched(self) -> tuple[str, ...]:
        """The networks whose name lookups the monitor needs."""
        return tuple(sorted(self.network_services)) if self.blocked else self.activity.networks if self.activity else ()

    @property
    def filtering(self) -> tuple[tuple[int, Template], ...]:
        """(port, template) for the templates with a DNS filter of their own."""
        return tuple((TEMPLATE_PORT + n, template) for n, template in enumerate(template for template in self.templates if template.filters))

    @property
    def interrupted(self) -> tuple[Friction, ...]:
        """Friction Mode for some sites only. It needs the addresses that the devices get for these names."""
        return tuple(entry for entry in self.friction if entry.sites)

    def zone_interfaces(self, zone: str) -> list[str]:
        return sorted(name for name, z in self.interfaces.items() if in_zone(zone, z))

    def rule_ports(self, rule: Rule) -> tuple[list[str], list[str]]:
        """The ports that a rule is about: where traffic comes in, and where it leaves."""
        return ([name for name in self.zone_interfaces(rule.src_zone) if not rule.from_networks or name in rule.from_networks],
                [name for name in self.zone_interfaces(rule.dst_zone) if not rule.to_networks or name in rule.to_networks])


def in_zone(wanted: str, zone: str) -> bool:
    """Whether a rule for the first one is about the second one."""
    return zone == wanted or wanted == ANYWHERE or wanted == INSIDE and zone != "WAN"


def merge(ranges) -> tuple[Range, ...]:
    """Merge overlapping or adjacent ranges; nftables rejects overlaps."""
    merged: list[Range] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


# --- helpers for untrusted values -----------------------------------------


def _fields(value, where: str, required: tuple, optional: dict) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected an object")
    unknown = set(value) - set(required) - set(optional)
    if unknown:
        raise ConfigError(f"{where}: unknown field {sorted(unknown)[0]!r}")
    for key in required:
        if key not in value:
            raise ConfigError(f"{where}: missing field {key!r}")
    return {**optional, **value}


def _list(value, where: str) -> list:
    if not isinstance(value, list):
        raise ConfigError(f"{where}: expected a list")
    return value


def _choice(value, where: str, choices) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ConfigError(f"{where}: {value!r} is not one of {', '.join(choices)}")
    return value


def _name(value, where: str) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ConfigError(
            f"{where}: {value!r} is not a valid name (start with a letter; "
            "letters, digits, '-' and '_'; at most 32 characters)"
        )
    if value.lower() == "any":
        raise ConfigError(f"{where}: 'any' is reserved; leave the list empty instead")
    return value


def _bool(value, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: expected true or false")
    return value


def _port(value, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f"{where}: {value!r} is not a port (1-65535)")
    return value


def _port_range(value, where: str) -> Range:
    if isinstance(value, str):
        match = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", value)
        if not match:
            raise ConfigError(f"{where}: {value!r} is not a port or a range like '8000-8010'")
        low, high = (_port(int(part), where) for part in match.groups())
        if low > high:
            raise ConfigError(f"{where}: range {value!r} is backwards")
        return low, high
    port = _port(value, where)
    return port, port


def _host(value, where: str) -> int:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected an IPv4 address")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ConfigError(f"{where}: {value!r} is not an IPv4 address") from None
    if ip.version != 4:
        raise ConfigError(f"{where}: enter an IPv4 address here. IPv6 has its own part on the page Network")
    return int(ip)


def _address(value, where: str) -> Range:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected an address, network or range")
    if "-" in value:
        low, _, high = value.partition("-")
        first, last = _host(low.strip(), where), _host(high.strip(), where)
        if first > last:
            raise ConfigError(f"{where}: range {value!r} is backwards")
        return first, last
    if "/" in value:
        try:
            network = ipaddress.ip_network(value)
        except ValueError as error:
            raise ConfigError(f"{where}: {error}") from None
        if network.version != 4:
            raise ConfigError(f"{where}: enter an IPv4 address here. IPv6 has its own part on the page Network")
        return int(network.network_address), int(network.broadcast_address)
    host = _host(value, where)
    return host, host


def _own_address(text, where: str) -> ipaddress.IPv4Interface:
    """An address for the firewall itself, with the size of its network."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", text):
        raise ConfigError(f"{where}: enter an address with its network size, such as 192.168.50.1/24")
    try:
        address = ipaddress.IPv4Interface(text)
    except ValueError:
        raise ConfigError(f"{where}: {text!r} is not an IPv4 address with a network size") from None
    network = address.network
    if not 8 <= network.prefixlen <= 30:
        raise ConfigError(f"{where}: the network size must be /8 to /30")
    if address.ip in (network.network_address, network.broadcast_address):
        raise ConfigError(f"{where}: {address.ip} is the first or last address of its network, which no device can use")
    if address.ip.is_multicast or address.ip.is_loopback or address.ip.is_link_local or address.ip.is_reserved or int(address.ip) < 2**24:
        raise ConfigError(f"{where}: {address.ip} cannot be used for a network port")
    return address


def _interface_address(item, iface: str, zone: str | None) -> InterfaceAddress:
    where = f"address of {iface}"
    item = _fields(item, where, ("mode",), {"address": None, "gateway": None, "dns": [], "user": None, "secret": None, "service": None})
    mode = _choice(item["mode"], f"{where}: mode", ("dhcp", "static", "pppoe"))
    if zone is None:
        raise ConfigError(f"{where}: choose a zone for {iface} first")
    if mode != "pppoe" and (item["user"] or item["secret"] or item["service"]):
        raise ConfigError(f"{where}: only PPPoE has a user name")
    if mode == "dhcp":
        if item["address"] or item["gateway"] or item["dns"]:
            raise ConfigError(f"{where}: an automatic address has no other settings")
        return InterfaceAddress(None)
    if mode == "pppoe":
        if zone != "WAN":
            raise ConfigError(f"{where}: signing in with a user name (PPPoE) is only for an internet port (zone WAN)")
        if item["address"] or item["gateway"]:
            raise ConfigError(f"{where}: with PPPoE, the provider gives the address and the gateway")
        for key, name, needed in (("user", "user name", True), ("service", "name of the service", False)):
            if item[key] is None and not needed:
                continue
            if not isinstance(item[key], str) or not item[key].isprintable() or not 1 <= len(item[key]) <= 200:
                raise ConfigError(f"{where}: enter the {name} from your internet provider")
        if item["secret"] is None:
            raise ConfigError(f"{where}: enter the password from your internet provider")
        dns = tuple(ipaddress.IPv4Address(_host(server, f"{where}: DNS")) for server in _list(item["dns"], f"{where}: DNS"))
        return InterfaceAddress(None, None, dns, item["user"], _secret(item["secret"], where), item["service"])
    address = _own_address(item["address"], where)
    network = address.network
    if zone != "WAN" and (item["gateway"] is not None or item["dns"]):
        raise ConfigError(f"{where}: only a WAN port has a gateway and DNS servers")
    gateway = None
    if item["gateway"] is not None:
        gateway = ipaddress.IPv4Address(_host(item["gateway"], f"{where}: gateway"))
        if gateway not in network or gateway in (address.ip, network.network_address, network.broadcast_address):
            raise ConfigError(f"{where}: the gateway must be another device in {network}")
    dns = tuple(ipaddress.IPv4Address(_host(server, f"{where}: DNS")) for server in _list(item["dns"], f"{where}: DNS"))
    return InterfaceAddress(address, gateway, dns)


def _interface_addresses(items, interfaces: dict[str, str], gateways: int) -> dict[str, InterfaceAddress]:
    if not isinstance(items, dict):
        raise ConfigError("interface_addresses: expected an object of interface: settings")
    found: dict[str, InterfaceAddress] = {}
    for iface, item in items.items():
        if not _IFACE.fullmatch(iface) or iface == "lo":
            raise ConfigError(f"interface_addresses: {iface!r} cannot get an address")
        found[iface] = _interface_address(item, iface, interfaces.get(iface))
    fixed = [(name, a.address.network) for name, a in found.items() if a.address]
    for index, (name, network) in enumerate(fixed):
        for other, taken in fixed[:index]:
            if network.overlaps(taken):
                raise ConfigError(f"address of {name}: {network} overlaps the network of {other}; every port needs its own network")
    if sum(a.user is not None for a in found.values()) > 1:
        raise ConfigError("interface_addresses: only one port can sign in with PPPoE")
    if sum(a.gateway is not None for a in found.values()) > gateways:
        raise ConfigError("interface_addresses: only one port can have a gateway, unless one of two is the backup")
    return found


def _failover(item, zones: dict[str, str]) -> tuple[str, str] | None:
    if item is None:
        return None
    where = "backup connection"
    item = _fields(item, where, ("backup",), {"share": 0})
    backup, share = item["backup"], item["share"]
    if isinstance(share, bool) or not isinstance(share, int) or not 0 <= share <= 90:
        raise ConfigError(f"{where}: the share must be 0 to 90 percent")
    ports = sorted(name for name, zone in zones.items() if zone == "WAN")
    if len(ports) != 2 or backup not in ports:
        raise ConfigError(f"{where}: this needs exactly two ports in the zone WAN, and one of them is the backup")
    return next(name for name in ports if name != backup), backup


def _wan_port(value, where: str, zones: dict[str, str]) -> str:
    if not isinstance(value, str) or zones.get(value) != "WAN":
        raise ConfigError(f"{where}: {value!r} is not an internet port (zone WAN)")
    return value


def _one_to_one(items, zones: dict[str, str], ports: dict[str, InterfaceAddress]) -> tuple[OneToOne, ...]:
    found: list[OneToOne] = []
    for name, item, label in _named(items, "1:1 NAT"):
        item = _fields(item, label, ("name", "port", "public", "address"), {})
        port = _wan_port(item["port"], label, zones)
        public, address = (ipaddress.IPv4Address(_host(item[key], label)) for key in ("public", "address"))
        if port not in ports:
            raise ConfigError(f"{label}: set the address of {port} on the page Network first, automatic or fixed, so that the firewall can add {public} there")
        if any(own.address and own.address.ip in (public, address) for own in ports.values()):
            raise ConfigError(f"{label}: that is the address of the firewall itself; use another public address from your provider")
        if any(own.address and zones.get(other) != "WAN" and public in own.address.network for other, own in ports.items()):
            raise ConfigError(f"{label}: {public} is in one of your own networks; enter the public address here")
        if public == address or public.is_multicast or public.is_loopback or public.is_unspecified or address.is_multicast or address.is_loopback or address.is_unspecified:
            raise ConfigError(f"{label}: enter one public address and the address of one device inside")
        if any(public == other.public or address == other.address for other in found):
            raise ConfigError(f"{label}: one of these addresses is in another entry already")
        found.append(OneToOne(name, port, public, address))
    return tuple(found)


def _openings(items, networks: list[str]) -> tuple[Opening, ...]:
    found = []
    for name, item, label in _named(items, "IPv6 opening"):
        item = _fields(item, label, ("name", "network", "device", "protocol", "port"), {})
        if item["network"] not in networks:
            raise ConfigError(f"{label}: turn on IPv6 for {item['network']} first")
        try:
            device = int(ipaddress.IPv6Address(item["device"]))
        except (ValueError, TypeError):
            raise ConfigError(f"{label}: enter an IPv6 address of the device, such as 2001:db8:5::25, or only its end, such as ::25") from None
        half = device & (1 << 64) - 1
        if not isinstance(item["device"], str) or half < 2 or device >> 118 == 0xfe80 >> 6:
            raise ConfigError(f"{label}: enter an address that the internet can reach. It starts with 2 or 3, or enter only the end, such as ::25")
        found.append(Opening(name, item["network"], half, _choice(item["protocol"], f"{label}: protocol", ("tcp", "udp")), _port(item["port"], f"{label}: port")))
    return tuple(found)


def _ipv6(item, zones: dict[str, str], ports: dict[str, InterfaceAddress], services: dict[str, NetworkService]) -> Ipv6 | None:
    if item is None:
        return None
    where = "IPv6"
    item = _fields(item, where, ("port",), {"networks": [], "address": None, "gateway": None, "prefix": None, "openings": [], "nat64": []})
    port = _wan_port(item["port"], where, zones)
    if port not in ports:
        raise ConfigError(f"{where}: set the address of {port} on the page Network first, automatic or fixed")
    networks = []
    for name in _list(item["networks"], f"{where}: networks"):
        if not isinstance(name, str) or zones.get(name) in (None, "WAN", "VPN") or name not in ports or not ports[name].address:
            raise ConfigError(f"{where}: {name!r} is not one of your networks with a fixed address")
        if name not in networks:
            networks.append(name)
    openings = _openings(item["openings"], networks)
    translated = []
    for name in _list(item["nat64"], f"{where}: nat64"):
        if name not in networks:
            raise ConfigError(f"{where}: turn on IPv6 for {name} before its devices can do without IPv4")
        if name not in services:
            raise ConfigError(f"{where}: turn on DNS for {name} first. Devices without IPv4 need the firewall for their lookups")
        if name not in translated:
            translated.append(name)
    if len(translated) > 32:
        raise ConfigError(f"{where}: at most 32 networks can have devices without IPv4")
    if not any((item["address"], item["gateway"], item["prefix"])):
        return Ipv6(port, tuple(sorted(networks)), None, None, None, openings, tuple(sorted(translated)))
    try:
        address, gateway, prefix = ipaddress.IPv6Interface(item["address"]), ipaddress.IPv6Address(item["gateway"]), ipaddress.IPv6Network(item["prefix"])
    except (ValueError, TypeError):
        raise ConfigError(f"{where}: enter the address with its size, the gateway and your prefix as your provider wrote them, such as 2001:db8:1::2/64, 2001:db8:1::1 and 2001:db8:5::/56") from None
    if gateway == address.ip or gateway not in address.network and not gateway.is_link_local:
        raise ConfigError(f"{where}: the gateway must be another device in {address.network}")
    if not 32 <= prefix.prefixlen <= 64 or prefix.overlaps(address.network):
        raise ConfigError(f"{where}: the prefix is for your own networks. It is /48 to /64, and not the network of the internet port")
    if len(networks) > 1 << 64 - prefix.prefixlen:
        raise ConfigError(f"{where}: {prefix} is enough for {1 << 64 - prefix.prefixlen} networks only")
    return Ipv6(port, tuple(networks), address, gateway, prefix, openings, tuple(sorted(translated)))


def _wan_guard(item) -> WanGuard | None:
    if item is None:
        return None
    item = _fields(item, "protection of the internet ports", (), {"private": False, "spoofed": False})
    guard = WanGuard(*(_bool(item[key], f"protection of the internet ports: {key}") for key in ("private", "spoofed")))
    return guard if guard.private or guard.spoofed else None


def _address_lists(items, taken) -> tuple[AddressList, ...]:
    found = []
    for name, item, label in _named(items, "address list"):
        item = _fields(item, label, ("name", "url"), {})
        if name in taken:
            raise ConfigError(f"{label}: an address, a group or a VPN user has this name already")
        if not isinstance(item["url"], str) or len(item["url"]) > 500 or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[!-~]*)?", item["url"]):
            raise ConfigError(f"{label}: enter the full address of the list, such as https://www.spamhaus.org/drop/drop.txt")
        found.append(AddressList(name, item["url"]))
    if len(found) > 20:
        raise ConfigError("address lists: at most 20")
    return tuple(found)


def _line_speeds(items, zones: dict[str, str]) -> tuple[tuple[str, float, float], ...]:
    if not isinstance(items, dict):
        raise ConfigError("line speed: expected an object of port: speeds")
    found = []
    for port, item in sorted(items.items()):
        label = f"line speed of {port}"
        _wan_port(port, label, zones)
        item = _fields(item, label, ("down", "up"), {})
        for key in ("down", "up"):
            speed = item[key]
            if isinstance(speed, bool) or not isinstance(speed, int | float) or not 0.1 <= speed <= 100_000:
                raise ConfigError(f"{label}: a speed must be 0.1 to 100000 Mbit/s")
        found.append((port, item["down"], item["up"]))
    return tuple(found)


def _priorities(items, known: dict, services: dict) -> tuple[Priority, ...]:
    found = []
    for name, item, label in _named(items, "priority"):
        item = _fields(item, label, ("name",), {"devices": [], "services": [], "level": "first"})
        ranges, macs = _devices(item["devices"], known, f"{label}: devices")
        chosen = _resolve(item["services"], services, f"{label}: services")
        if not ranges and not macs and not chosen:
            raise ConfigError(f"{label}: choose at least one device or service")
        found.append(Priority(name, ranges, macs, chosen, _choice(item["level"], f"{label}: level", ("first", "last")) == "first"))
    return tuple(found)


def _dns_names(items) -> tuple[DnsName, ...]:
    found: list[DnsName] = []
    for item in _list(items, "own names"):
        item = _fields(item, "own names", ("name", "address"), {"everything": False})
        name = item["name"].strip().rstrip(".").lower() if isinstance(item["name"], str) else ""
        if not _HOST_NAME.fullmatch(name) or name.replace(".", "").isdigit():
            raise ConfigError(f"own names: {item['name']!r} is not a name, such as nas or cloud.home.lan")
        if any(name == other.name for other in found):
            raise ConfigError(f"own names: {name!r} is used twice")
        found.append(DnsName(name, ipaddress.IPv4Address(_host(item["address"], f"own name {name!r}")), _bool(item["everything"], f"own name {name!r}")))
    return tuple(found)


def _secret(value, where: str) -> str | None:
    if value is not None and (not isinstance(value, str) or not re.fullmatch(r"s[0-9a-f]{24}", value)):
        raise ConfigError(f"{where}: type the password again")
    return value


def _line(value, where: str, most: int = 200) -> str:
    if not isinstance(value, str) or len(value) > most or not value.isprintable():
        raise ConfigError(f"{where}: enter one line of text")
    return value.strip()


def _server(value, where: str) -> str:
    value = value.strip().lower() if isinstance(value, str) else ""
    if not _HOST_NAME.fullmatch(value):
        raise ConfigError(f"{where}: enter the name or the address, such as smtp.gmail.com or 192.168.70.1")
    return value


DNS_PROVIDERS = {"duckdns": "DuckDNS", "cloudflare": "Cloudflare", "noip": "No-IP", "dynv6": "dynv6", "dyndns": "Dyn", "ovh": "OVH"}
NOTICE_KINDS = ("email", "telegram", "pushover", "webhook")
NOTICE_EVENTS = ("internet", "device", "machine", "attack", "firewall")
INTRUSION_GROUPS = ("malware", "attacks", "phishing", "addresses")


def _dynamic_dns(items) -> tuple[DynamicDns, ...]:
    found = []
    for name, item, label in _named(items, "dynamic DNS"):
        item = _fields(item, label, ("name", "provider", "host"), {"user": "", "secret": None})
        provider = _choice(item["provider"], f"{label}: provider", tuple(DNS_PROVIDERS))
        host = item["host"].strip().lower().rstrip(".") if isinstance(item["host"], str) else ""
        if not _HOST_NAME.fullmatch(host) or ("." not in host and provider != "duckdns"):
            raise ConfigError(f"{label}: enter the whole name, such as home.duckdns.org")
        secret, user = _secret(item["secret"], label), _line(item["user"], f"{label}: user")
        if not secret:
            raise ConfigError(f"{label}: enter the password or token from {DNS_PROVIDERS[provider]}")
        if provider in ("noip", "dyndns", "ovh") and not user:
            raise ConfigError(f"{label}: {DNS_PROVIDERS[provider]} needs a user name too")
        found.append(DynamicDns(name, provider, host, user, secret))
    return tuple(found)


def _notices(items, names) -> tuple[Notice, ...]:
    found = []
    taken = {item.get("name") for item in names if isinstance(item, dict)} if isinstance(names, list) else set()
    for name, item, label in _named(items, "notification"):
        item = _fields(item, label, ("name", "kind"), {"to": "", "server": "", "port": 587, "user": "", "sender": "", "secret": None, "events": ["internet"]})
        if name in taken:
            raise ConfigError(f"{label}: an entry for dynamic DNS has this name already")
        kind, secret = _choice(item["kind"], f"{label}: kind", NOTICE_KINDS), _secret(item["secret"], label)
        to, user, sender = (_line(item[key], f"{label}: {key}") for key in ("to", "user", "sender"))
        server = _server(item["server"], label) if kind == "email" else ""
        if kind == "email" and not re.fullmatch(r"[^@\s,]+@[^@\s,]+", to):
            raise ConfigError(f"{label}: enter the email address that gets the notices")
        if kind == "email" and not re.fullmatch(r"[^@\s,]+@[^@\s,]+", sender or user):
            raise ConfigError(f"{label}: enter the email address that sends the notices")
        if kind in ("telegram", "pushover") and not re.fullmatch(r"@?[A-Za-z0-9_-]+", to):
            raise ConfigError(f"{label}: enter the {'chat ID, such as 123456789' if kind == 'telegram' else 'user key of Pushover'}")
        if not secret and (kind != "email" or user):
            raise ConfigError(f"{label}: enter the {'address (URL)' if kind == 'webhook' else 'password or token'}")
        events = _list(item["events"], f"{label}: events")
        if not events or any(event not in NOTICE_EVENTS for event in events):
            raise ConfigError(f"{label}: choose what it tells")
        found.append(Notice(name, kind, to, server, _port(item["port"], label), user, sender, secret, tuple(sorted(set(events)))))
    return tuple(found)


def _syslog(item) -> Syslog | None:
    if item is None:
        return None
    item = _fields(item, "remote log", ("server",), {"port": 514, "protocol": "udp"})
    return Syslog(_server(item["server"], "remote log"), _port(item["port"], "remote log"), _choice(item["protocol"], "remote log: protocol", ("udp", "tcp")))


def _websites(items, taken: dict) -> tuple[Website, ...]:
    found, hosts = [], set()
    for name, item, label in _named(items, "website"):
        item = _fields(item, label, ("name", "host", "to_address"), {"to_port": 80, "https": False, "more": [], "spread": "share"})
        host = item["host"].strip().lower().rstrip(".") if isinstance(item["host"], str) else ""
        if not _HOST_NAME.fullmatch(host) or "." not in host or _is_address(host) or host.endswith((".local", ".lan", ".internal", ".localhost", ".home")):
            raise ConfigError(f"{label}: enter the whole name that people type, without https, such as cloud.duckdns.org. It must be a name on the internet")
        if host in hosts:
            raise ConfigError(f"{label}: another website has the name {host} already")
        hosts.add(host)
        first, *others = [ipaddress.IPv4Address(_host(one, f"{label}: address of the server")) for one in (item["to_address"], *_list(item["more"], f"{label}: more servers"))]
        if len({first, *others}) != len(others) + 1:
            raise ConfigError(f"{label}: each server can be there only once")
        if len(others) > 9:
            raise ConfigError(f"{label}: at most 10 servers for one website")
        found.append(Website(name, host, first, _port(item["to_port"], label), _bool(item["https"], f"{label}: https"), tuple(others), _choice(item["spread"], f"{label}: use of the servers", ("share", "backup"))))
    for port in (80, 443) if found else ():
        if ("tcp", port) in taken:
            raise ConfigError(f"websites: TCP port {port} is already used by {taken['tcp', port]!r}. Delete that port forward and add its server as a website, or choose another port there")
    return tuple(found)


def _flow_export(item, zones: dict[str, str], ports: dict[str, InterfaceAddress]) -> FlowExport | None:
    if item is None:
        return None
    where = "records of connections"
    item = _fields(item, where, ("server", "networks"), {"port": 2055, "kind": "netflow"})
    networks = _list(item["networks"], where)
    if not networks:
        raise ConfigError(f"{where}: choose at least one network")
    for name in networks:
        if not isinstance(name, str) or zones.get(name, "WAN") == "WAN":
            raise ConfigError(f"{where}: {name!r} is not one of your networks")
        if name not in VPN_INTERFACES and (name not in ports or not ports[name].address):
            raise ConfigError(f"{where}: give {name} a fixed address on the page Network first")
    return FlowExport(ipaddress.IPv4Address(_host(item["server"], f"{where}: server")), _port(item["port"], where), _choice(item["kind"], f"{where}: kind", ("netflow", "ipfix")), tuple(sorted(set(networks))))


def _other_firewalls(items) -> tuple[OtherFirewall, ...]:
    found = []
    for name, item, label in _named(items, "other firewall"):
        item = _fields(item, label, ("name", "address", "certificate", "secret"), {"port": 443})
        if not isinstance(item["certificate"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["certificate"]) or not _secret(item["secret"], label):
            raise ConfigError(f"{label}: enter the code that the other firewall shows")
        found.append(OtherFirewall(name, _server(item["address"], label), _port(item["port"], label), item["certificate"], item["secret"]))
    if len(found) > 50:
        raise ConfigError("at most 50 other firewalls")
    return tuple(found)


def _watched_by(value) -> str | None:
    if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
        raise ConfigError("the code for another firewall: make a new one")
    return value


def _shared_parts(items, where: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(_choice(name, where, SHARED_PARTS) for name in _list(items, where)))


def _settings_from(item, others: tuple[OtherFirewall, ...]) -> SettingsFrom | None:
    if item is None:
        return None
    where = "settings from another firewall"
    item = _fields(item, where, ("firewall", "parts"), {})
    if item["firewall"] not in [other.name for other in others]:
        raise ConfigError(f"{where}: add this firewall first, on the page Other firewalls")
    parts = _shared_parts(item["parts"], where)
    if not parts:
        raise ConfigError(f"{where}: choose what to take over")
    return SettingsFrom(item["firewall"], parts)


def _sign_in_server(item) -> SignInServer | None:
    if item is None:
        return None
    where = "server for logins"
    item = _fields(item, where, ("server",), {"kind": "radius", "secret": None, "port": None, "account": "", "certificate": ""})
    if _choice(item["kind"], f"{where}: kind", ("radius", "ldap")) == "ldap":
        server, account, certificate = item["server"], _line(item["account"], f"{where}: account", 300), item["certificate"]
        if not isinstance(server, str) or not _HOST_NAME.fullmatch(server) or server.replace(".", "").isdigit() and not _is_address(server):
            raise ConfigError(f"{where}: {server!r} is not a name or address of a server")
        if account.count("{user}") != 1 or "@" not in account and "=" not in account:
            raise ConfigError(f"{where}: the account needs {{user}} once, for example {{user}}@office.lan for Windows or uid={{user}},ou=people,dc=office,dc=lan")
        if not isinstance(certificate, str) or len(certificate) > 20000 or certificate and not _CERTIFICATES.fullmatch(certificate):
            raise ConfigError(f"{where}: paste the certificate as text. It starts with -----BEGIN CERTIFICATE-----. Never paste a private key")
        return SignInServer(server, _port(636 if item["port"] is None else item["port"], where), None, "ldap", account, certificate)
    secret = _secret(item["secret"], where)
    if secret is None:
        raise ConfigError(f"{where}: type the secret that the server knows too")
    return SignInServer(str(ipaddress.IPv4Address(_host(item["server"], where))), _port(1812 if item["port"] is None else item["port"], where), secret)


def _auto_backup(item, notices) -> AutoBackup | None:
    if item is None:
        return None
    where = "automatic backup"
    item = _fields(item, where, ("passphrase",), {"url": "", "user": "", "secret": None, "notice": None})
    passphrase, secret = _secret(item["passphrase"], f"{where}: passphrase"), _secret(item["secret"], where)
    if passphrase is None:
        raise ConfigError(f"{where}: choose a passphrase")
    if item["notice"] is not None:
        if not any(notice.name == item["notice"] and notice.kind == "email" for notice in notices):
            raise ConfigError(f"{where}: {item['notice']!r} is not an email notification. Add one on the page Alerts first")
        if item["url"]:
            raise ConfigError(f"{where}: choose one way, a folder or an email")
    elif not isinstance(item["url"], str) or len(item["url"]) > 500 or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[!-~]*)?", item["url"]):
        raise ConfigError(f"{where}: enter the full address of the folder, such as https://192.168.50.20:5006/backup")
    return AutoBackup(passphrase, item["url"], _line(item["user"], f"{where}: user name"), secret, item["notice"])


def _some_networks(item, where: str, services: dict[str, NetworkService]) -> tuple[str, ...]:
    if item is None:
        return ()
    networks = _list(_fields(item, where, (), {"networks": []})["networks"], where)
    for name in networks:
        if not isinstance(name, str) or name not in services:
            raise ConfigError(f"{where}: {name!r} does not use DHCP or DNS from this firewall; turn that on first, on the page DHCP and DNS")
    return tuple(sorted(set(networks)))


def _guest_portal(item, known: dict, services: dict[str, NetworkService]) -> GuestPortal | None:
    if item is None:
        return None
    where = "guest sign-in page"
    item = _fields(item, where, ("networks",), {"title": "", "text": "", "hours": 12, "codes": [], "exempt": []})
    networks = _some_networks({"networks": item["networks"]}, where, services)
    if not networks:
        raise ConfigError(f"{where}: choose at least one network")
    if VPN_INTERFACE in networks:
        raise ConfigError(f"{where}: VPN devices signed in with their key already; choose another network")
    text = item["text"]
    if not isinstance(text, str) or len(text) > 2000 or not text.replace("\n", "").isprintable():
        raise ConfigError(f"{where}: the text can have up to 2000 characters")

    def hours(value, label: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 8760:
            raise ConfigError(f"{label}: choose 1 to 8760 hours")
        return value

    codes, seen = [], set()
    for name, code, label in _named(item["codes"], "code"):
        code = _fields(code, label, ("name", "code"), {"hours": 24, "devices": None, "until": None})
        value = code["code"]
        if not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9-]{6,40}", value):
            raise ConfigError(f"{label}: use 6 to 40 letters, digits and dashes")
        if value.lower() in seen:
            raise ConfigError(f"{label}: another entry has the same code")
        seen.add(value.lower())
        most, until = code["devices"], code["until"]
        if most is not None and (isinstance(most, bool) or not isinstance(most, int) or not 1 <= most <= 1000):
            raise ConfigError(f"{label}: choose 1 to 1000 devices, or nothing for any number")
        if until is not None:
            try:
                until = datetime.date.fromisoformat(until).isoformat()
            except (TypeError, ValueError):
                raise ConfigError(f"{label}: the last day is not a date") from None
        codes.append({"name": name, "code": value, "hours": hours(code["hours"], label), "devices": most, "until": until})
    if len(codes) > 500:
        raise ConfigError(f"{where}: at most 500 codes")
    exempt, macs = _devices(item["exempt"], known, where)
    return GuestPortal(networks, _line(item["title"], f"{where}: title", 100), text.strip(), hours(item["hours"], where), tuple(codes), exempt, macs)


def _wan_choices(items, failover: tuple[str, str] | None, known: dict, services: dict) -> tuple[WanChoice, ...]:
    found = []
    for name, item, label in _named(items, "internet choice"):
        item = _fields(item, label, ("name", "port"), {"source": [], "destination": [], "services": []})
        if not failover:
            raise ConfigError(f"{label}: this needs two internet ports; choose the main one on the page Network first")
        source, source_macs = _devices(item["source"], known, f"{label}: devices")
        destination, macs = _devices(item["destination"], known, f"{label}: destination")
        if macs:
            raise ConfigError(f"{label}: a hardware (MAC) address only works for the devices, not for the destination")
        found.append(WanChoice(name, _choice(item["port"], f"{label}: port", failover), source, source_macs, destination, _resolve(item["services"], services, f"{label}: services")))
    return tuple(found)


def _vlans(items, ports: dict[str, InterfaceAddress]) -> tuple[Vlan, ...]:
    found: list[Vlan] = []
    for name, item, label in _named(items, "VLANs"):
        item = _fields(item, label, ("name", "port", "id"), {"priority": 0})
        port, number, priority = item["port"], item["id"], item["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 7:
            raise ConfigError(f"{label}: the priority is a number from 0 to 7")
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 4094:
            raise ConfigError(f"{label}: {number!r} is not a VLAN number (1-4094)")
        if not isinstance(port, str) or port not in ports:
            # Only then does the port have a file of ours, which must list its VLANs.
            raise ConfigError(f"{label}: choose a port whose address is set on this page, not in the system")
        entry = Vlan(name, port, number, priority)
        if not _IFACE.fullmatch(entry.interface):
            raise ConfigError(f"{label}: the name {entry.interface} is too long for a network interface")
        if any(entry.interface == other.interface for other in found):
            raise ConfigError(f"{label}: VLAN {number} on {port} exists already")
        found.append(entry)
    for entry in found:
        if any(entry.port == other.interface for other in found):
            raise ConfigError(f"VLANs {entry.name!r}: {entry.port} is a VLAN itself; choose a real port")
    return tuple(found)


def _port_logins(items, groups: tuple[PortGroup, ...]) -> tuple[PortLogin, ...]:
    if not isinstance(items, dict):
        raise ConfigError("sign-in at a port: expected an object of port: settings")
    found = []
    for port, item in sorted(items.items()):
        label = f"sign-in at {port}"
        item = _fields(item, label, ("method", "user", "secret"), {})
        if not _IFACE.fullmatch(port) or "." in port or port in ("lo", *VPN_INTERFACES, PPPOE_INTERFACE, IPSEC_INTERFACE) or port.startswith((SERVICE_PREFIX, OPENVPN_SITE, NAT64_INTERFACE, *GROUP_KINDS.values())):
            raise ConfigError(f"{label}: choose a real network port, not a VLAN or a group")
        if group := next((group for group in groups if port in group.ports), None):
            raise ConfigError(f"{label}: {port} belongs to {group.name}. A port in a group cannot sign in")
        user, secret = _line(item["user"], f"{label}: user name"), _secret(item["secret"], label)
        if not user.strip() or not secret:
            raise ConfigError(f"{label}: enter the user name, and the password or the certificate")
        found.append(PortLogin(port, _choice(item["method"], f"{label}: method", ("tls", "peap", "ttls", "md5")), user, secret))
    return tuple(found)


def _port_groups(items, interfaces: dict[str, str], top: dict) -> tuple[PortGroup, ...]:
    found: list[PortGroup] = []
    vlans = {f"{item.get('port')}.{item.get('id')}" for item in top["vlans"] if isinstance(item, dict)} if isinstance(top["vlans"], list) else set()
    parents = {item.get("port") for item in top["vlans"] if isinstance(item, dict) and isinstance(item.get("port"), str)} if isinstance(top["vlans"], list) else set()
    for name, item, label in _named(items, "port groups"):
        item = _fields(item, label, ("name", "kind", "ports"), {"apart": False})
        kind, ports = _choice(item["kind"], f"{label}: kind", tuple(GROUP_KINDS)), _list(item["ports"], f"{label}: ports")
        if len(name) > 10:
            raise ConfigError(f"{label}: use at most 10 characters for the name")
        if len(ports) < 2 or len(ports) > 16 or not all(isinstance(port, str) for port in ports) or len(set(ports)) != len(ports):
            raise ConfigError(f"{label}: choose 2 to 16 different ports")
        for port in ports:
            if not _IFACE.fullmatch(port) or port in ("lo", *VPN_INTERFACES, PPPOE_INTERFACE, IPSEC_INTERFACE) or port in vlans or port.startswith((SERVICE_PREFIX, OPENVPN_SITE, NAT64_INTERFACE, *GROUP_KINDS.values())):
                raise ConfigError(f"{label}: {port!r} is not a network port")
            if port in interfaces or isinstance(top["interface_addresses"], dict) and port in top["interface_addresses"] or port in parents:
                raise ConfigError(f"{label}: {port} still has a zone, an address or a VLAN of its own. They belong to the group now")
            if any(port in other.ports for other in found):
                raise ConfigError(f"{label}: {port} is in another group already")
        apart = _bool(item["apart"], f"{label}: apart")
        if apart and kind != "switch":
            raise ConfigError(f"{label}: only the ports of a switch can be kept apart")
        entry = PortGroup(name, kind, tuple(sorted(ports)), apart)
        if any(entry.interface == other.interface for other in found):
            raise ConfigError(f"{label}: another group has this name already")
        found.append(entry)
    return tuple(found)


def _placed(items, vlans: tuple[Vlan, ...], interfaces: dict[str, str], switches: tuple[Switch, ...]) -> tuple[Placed, ...]:
    if not isinstance(items, dict):
        raise ConfigError("device_vlans: expected an object of hardware address: settings")
    if len(items) > MOST_PLACED:
        raise ConfigError(f"VLANs of devices: at most {MOST_PLACED} devices")
    known, found = {vlan.interface: vlan for vlan in vlans}, {}
    for key, item in items.items():
        where = f"VLAN of the device {key}"
        item, mac = _fields(item, where, ("vlan",), {"by": "firewall"}), _mac(key, where)
        if mac in found:
            raise ConfigError(f"{where}: this device has a VLAN already")
        if not isinstance(item["vlan"], str) or item["vlan"] not in known:
            raise ConfigError(f"{where}: {item['vlan']!r} is not a VLAN of this firewall")
        vlan, by_switch = known[item["vlan"]], _choice(item["by"], where, ("firewall", "switch")) == "switch"
        if interfaces.get(vlan.interface) in (None, "WAN"):
            raise ConfigError(f"{where}: put {vlan.interface} in LAN, DMZ or MGMT first")
        if not by_switch and vlan.port.startswith(tuple(GROUP_KINDS.values())):
            raise ConfigError(f"{where}: {vlan.port} is a group of ports. There, only a switch or access point that asks the firewall can do this")
        if by_switch and not switches:
            raise ConfigError(f"{where}: add the switch or access point first, or let the firewall move the device")
        if not by_switch and interfaces.get(vlan.port) == "WAN":
            raise ConfigError(f"{where}: {vlan.port} leads to the internet, so the firewall cannot move devices there")
        found[mac] = Placed(mac, vlan, by_switch)
    return tuple(found[mac] for mac in sorted(found))


def _switches(items) -> tuple[Switch, ...]:
    found: list[Switch] = []
    for name, item, label in _named(items, "switches and access points"):
        item = _fields(item, label, ("name", "address"), {"unsigned": False})
        address = ipaddress.IPv4Address(_host(item["address"], label))
        if any(address == other.address for other in found):
            raise ConfigError(f"{label}: {address} is in the list already")
        found.append(Switch(name, address, _bool(item["unsigned"], f"{label}: unsigned")))
    return tuple(found)


def _routes(items, ports: dict[str, InterfaceAddress]) -> tuple[Route, ...]:
    found: list[Route] = []
    fixed = {name: port.address for name, port in ports.items() if port.address}
    for name, item, label in _named(items, "routes"):
        item = _fields(item, label, ("name", "destination", "gateway"), {})
        first, last = _address(item["destination"], label)
        if "-" in item["destination"] or last == 2**32 - 1 or first < 2**24:
            raise ConfigError(f"{label}: enter one network, such as 10.20.0.0/16. The way to the internet is the gateway of the WAN port")
        destination = ipaddress.IPv4Network(item["destination"])
        gateway = ipaddress.IPv4Address(_host(item["gateway"], f"{label}: gateway"))
        port = next((port for port, own in fixed.items() if gateway in own.network), None)
        if port is None:
            raise ConfigError(f"{label}: the router {gateway} must be in the network of a port that has a fixed address on this page")
        _usable(str(gateway), fixed[port], label)
        if gateway == fixed[port].ip:
            raise ConfigError(f"{label}: {gateway} is the firewall itself; enter the address of the other router")
        for other, own in fixed.items():
            if destination.subnet_of(own.network):
                raise ConfigError(f"{label}: {destination} is directly connected to {other}, so it needs no route")
        if any(destination == other.destination for other in found):
            raise ConfigError(f"{label}: there is a route to {destination} already")
        found.append(Route(name, destination, gateway, port))
    return tuple(found)


def _public_key(value, where: str) -> str:
    try:
        if isinstance(value, str) and len(value) == 44 and len(base64.b64decode(value, validate=True)) == 32 and any(base64.b64decode(value)):
            return base64.b64encode(base64.b64decode(value)).decode()  # one spelling, so duplicates are found
    except (binascii.Error, ValueError):
        pass
    raise ConfigError(f"{where}: this is not a WireGuard public key (44 characters that end with '=')")


NOBODY: Range = (0, 0)  # 0.0.0.0, which no device has. Without it, a user without keys would mean "any device".


def _vpn_people(users, groups, devices) -> tuple[dict[str, tuple[Range, ...]], dict[str, bool], dict[str, list[str]]]:
    """(addresses of every VPN user and VPN user group, which users are on, the users in each group)."""
    names = [name for name, _, _ in _named(groups, "VPN user groups")]
    members: dict[str, list[str]] = {name: [] for name in names}
    keys: dict[str, list[Range]] = {}
    on = {}
    for name, item, label in _named(users, "VPN users"):
        item = _fields(item, label, ("name",), {"groups": [], "enabled": True})
        if name in members:
            raise ConfigError(f"{label}: a VPN user group already uses this name")
        for group in _list(item["groups"], f"{label}: groups"):
            if not isinstance(group, str) or group not in members:
                raise ConfigError(f"{label}: the VPN user group {group!r} does not exist")
            if name not in members[group]:
                members[group].append(name)
        on[name], keys[name] = _bool(item["enabled"], f"{label}: enabled"), []
    for _, item, label in _named(devices, "VPN devices"):
        user = item.get("user")
        if user is None:
            continue
        if not isinstance(user, str) or user not in keys:
            raise ConfigError(f"{label}: the VPN user {user!r} does not exist")
        address = int(_host(item.get("address"), label))
        keys[user].append((address, address))
    known = {name: merge(found) or (NOBODY,) for name, found in keys.items()}
    for name, inside in members.items():
        known[name] = merge(entry for user in inside for entry in keys[user]) or (NOBODY,)
    return known, on, members


def _vpn_access(groups, members: dict[str, list[str]], known: dict, services: dict, interfaces: dict[str, str]) -> tuple[VpnAccess, ...]:
    found = []
    for name, item, label in _named(groups, "VPN user groups"):
        item = _fields(item, label, ("name",), {"networks": [], "devices": [], "services": [], "internet": False})
        networks = []
        for network in _list(item["networks"], f"{label}: networks"):
            if not isinstance(network, str) or interfaces.get(network) not in ("LAN", "DMZ", "MGMT"):
                raise ConfigError(f"{label}: {network!r} is not one of your networks")
            if network not in networks:
                networks.append(network)
        destination, macs = _devices(item["devices"], known, f"{label}: devices")
        if macs:
            raise ConfigError(f"{label}: a hardware (MAC) address does not work here; choose the device by its IP address, and give it a fixed one")
        found.append(VpnAccess(name, tuple(members[name]), known[name], tuple(networks), destination,
                               _resolve(item["services"], services, f"{label}: services"), _bool(item["internet"], f"{label}: internet")))
    return tuple(found)


def _networks_there(items, label: str, name: str, taken: list) -> tuple[ipaddress.IPv4Network, ...]:
    """The networks of another site. They must differ from all in taken, and are added to it."""
    networks = []
    for text in _list(items, f"{label}: networks there"):
        first, last = _address(text, label)
        if "-" in text or last - first < 3 or first < 2**24 or last - first >= 2**24:
            raise ConfigError(f"{label}: enter each network of the other side with its size, such as 192.168.70.0/24")
        network = ipaddress.IPv4Network(text)
        for what, other in taken:
            if network.overlaps(other):
                raise ConfigError(f"{label}: {network} overlaps {what}, {other}. Both sides need networks with different addresses")
        taken.append((f"a network of {name!r}", network))
        networks.append(network)
    if not networks:
        raise ConfigError(f"{label}: enter at least one network of the other side, such as 192.168.70.0/24")
    return tuple(networks)


def _networks_here(items, label: str, zones: dict[str, str]) -> tuple[str, ...]:
    ours = []
    for network in _list(items, f"{label}: our networks"):
        if not isinstance(network, str) or zones.get(network) not in ("LAN", "DMZ", "MGMT"):
            raise ConfigError(f"{label}: {network!r} is not one of your networks")
        if network not in ours:
            ours.append(network)
    return tuple(ours)


def _ipsec_sites(items, vpn: Vpn | None, ports: dict[str, InterfaceAddress], routes: tuple[Route, ...], services: dict, zones: dict[str, str]) -> tuple[IpsecSite, ...]:
    found: list[IpsecSite] = []
    taken = [(f"the network of {name}", port.address.network) for name, port in ports.items() if port.address]
    taken += [(f"the static route {route.name!r}", route.destination) for route in routes]
    if vpn:
        taken += [("the network of the VPN", vpn.address.network), *((f"a network of {site.name!r}", network) for site in vpn.sites for network in site.networks)]
    callers = set()
    for name, item, label in _named(items, "IPsec sites"):
        item = _fields(item, label, ("name", "networks", "ours", "secret"), {"endpoint": None, "start": "both", "services": [], "version": 2, "our_id": "", "their_id": "", "enabled": True})
        networks, ours = _networks_there(item["networks"], label, name, taken), _networks_here(item["ours"], label, zones)
        if not ours:
            raise ConfigError(f"{label}: choose at least one of your networks. Both sides must name the same ones")
        for network in ours:
            if network not in ports or not ports[network].address:
                raise ConfigError(f"{label}: {network} needs a fixed address, set on the page Network")
        if len(networks) * len(ours) > 50:
            raise ConfigError(f"{label}: at most 50 pairs of networks")
        endpoint = item["endpoint"]
        if endpoint is not None and (not isinstance(endpoint, str) or not _HOST_NAME.fullmatch(endpoint) or endpoint.replace(".", "").isdigit() and not _is_address(endpoint)):
            raise ConfigError(f"{label}: enter the internet address of the other side, such as 203.0.113.7, or its name")
        for key, what in (("our_id", "our name"), ("their_id", "name of the other side")):
            if not isinstance(item[key], str) or not re.fullmatch("[A-Za-z0-9._@:-]{0,100}", item[key]):
                raise ConfigError(f"{label}: {what} can have letters, digits, dots, dashes and @")
        if endpoint is None:
            if not item["their_id"]:
                raise ConfigError(f"{label}: without an address, enter the name (ID) that the other side uses, so that the firewall knows who calls")
            if item["their_id"] in callers:
                raise ConfigError(f"{label}: another site uses the same name (ID)")
            callers.add(item["their_id"])
        if item["version"] not in (1, 2) or isinstance(item["version"], bool):
            raise ConfigError(f"{label}: choose IKE version 2 or 1")
        secret = _secret(item["secret"], label)
        if not secret:
            raise ConfigError(f"{label}: enter the shared key")
        site = IpsecSite(name, networks, endpoint, ours, _choice(item["start"], f"{label}: who may start connections", ("both", "here", "there")), _resolve(item["services"], services, f"{label}: services"), secret, item["version"], item["our_id"], item["their_id"])
        if _bool(item["enabled"], f"{label}: enabled"):
            found.append(site)
    return tuple(found)


def _openvpn_sites(items, vpn: Vpn | None, openvpn: OpenVpn | None, ike: IkeVpn | None, others: tuple[IpsecSite, ...], ports: dict[str, InterfaceAddress], routes: tuple[Route, ...], services: dict, zones: dict[str, str]) -> tuple[OpenvpnSite, ...]:
    found: list[OpenvpnSite] = []
    taken = [(f"the network of {name}", port.address.network) for name, port in ports.items() if port.address]
    taken += [(f"the static route {route.name!r}", route.destination) for route in routes]
    taken += [("the network of a VPN", other.address.network) for other in (vpn, openvpn, ike) if other]
    taken += [(f"a network of {site.name!r}", network) for site in (*(vpn.sites if vpn else ()), *others) for network in site.networks]
    for name, item, label in _named(items, "OpenVPN sites"):
        item = _fields(item, label, ("name", "networks", "ours", "profile"), {"server": "", "start": "both", "services": [], "enabled": True})
        networks, ours = _networks_there(item["networks"], label, name, taken), _networks_here(item["ours"], label, zones)
        if not ours:
            raise ConfigError(f"{label}: choose at least one of your networks")
        if not _secret(item["profile"], label):
            raise ConfigError(f"{label}: add the file of the other side")
        _line(item["server"], f"{label}: server")
        site = OpenvpnSite(name, networks, ours, _choice(item["start"], f"{label}: who may start connections", ("both", "here", "there")), _resolve(item["services"], services, f"{label}: services"), item["profile"])
        if any(site.interface == other.interface for other in found):
            raise ConfigError(f"{label}: another site uses the same file. Add the file again")
        if _bool(item["enabled"], f"{label}: enabled"):
            found.append(site)
    if len(found) > 20:
        raise ConfigError("at most 20 sites with OpenVPN")
    return tuple(found)


def _routing(item, ports: dict[str, InterfaceAddress], vpn: Vpn | None, zones: dict[str, str]) -> Routing | None:
    if item is None:
        return None
    where = "dynamic routing"
    item = _fields(item, where, (), {"announce": [], "ospf": None, "bgp": None, "rip": None})

    def networks(items, what: str) -> tuple[str, ...]:
        for name in _list(items, f"{where}: {what}"):
            if not isinstance(name, str) or zones.get(name) not in ("LAN", "DMZ", "MGMT", "VPN") or not (name in VPN_INTERFACES and vpn or name in ports and ports[name].address):
                raise ConfigError(f"{where}: {name!r} is not one of your networks with a fixed address")
        return tuple(sorted(set(items)))
    announce, ospf, bgp, rip = networks(item["announce"], "networks to announce"), item["ospf"], item["bgp"], item["rip"]
    if ospf is None and bgp is None and rip is None:
        raise ConfigError(f"{where}: choose OSPF, BGP or RIP")
    around, area, secret, number, neighbors, rip_around, rip_secret = (), 0, None, None, [], (), None
    if ospf is not None:
        ospf = _fields(ospf, f"{where}: OSPF", ("networks",), {"area": 0, "secret": None})
        around, area = networks(ospf["networks"], "OSPF"), ospf["area"]
        if not around or VPN_INTERFACE in around:
            raise ConfigError(f"{where}: OSPF needs a network where the other router is. The VPN cannot be one")
        if isinstance(area, bool) or not isinstance(area, int) or not 0 <= area < 2**32:
            raise ConfigError(f"{where}: the OSPF area is a number, most often 0")
        secret = _secret(ospf["secret"], f"{where}: OSPF key")
    if rip is not None:
        rip = _fields(rip, f"{where}: RIP", ("networks",), {"secret": None})
        rip_around, rip_secret = networks(rip["networks"], "RIP"), _secret(rip["secret"], f"{where}: RIP key")
        if not rip_around or set(rip_around) & set(VPN_INTERFACES):
            raise ConfigError(f"{where}: RIP needs a network where the other router is. The VPN cannot be one")
    if bgp is not None:
        bgp = _fields(bgp, f"{where}: BGP", ("as", "neighbors"), {})

        def system(value, label: str) -> int:
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value < 2**32 - 1 or value == 23456:
                raise ConfigError(f"{label}: enter the AS number, for example 65001")
            return value
        number = system(bgp["as"], f"{where}: our side")
        for name, entry, label in _named(bgp["neighbors"], "BGP neighbors"):
            entry = _fields(entry, label, ("name", "address", "as"), {"secret": None})
            address = ipaddress.IPv4Address(_host(entry["address"], label))
            if any(port.address and port.address.ip == address for port in ports.values()) or address in {n.address for n in neighbors}:
                raise ConfigError(f"{label}: {address} is this firewall itself, or another neighbor")
            neighbors.append(BgpNeighbor(name, address, system(entry["as"], label), _secret(entry["secret"], label)))
        if not neighbors:
            raise ConfigError(f"{where}: add at least one BGP neighbor")
    return Routing(announce, around, area, secret, number, tuple(neighbors), rip_around, rip_secret)


def _intrusion(item, zones: dict[str, str]) -> Intrusion | None:
    if item is None:
        return None
    where = "intrusion protection"
    item = _fields(item, where, ("networks",), {"block": False, "groups": list(INTRUSION_GROUPS), "ignore": []})
    networks = _list(item["networks"], where)
    for name in networks:
        if not isinstance(name, str) or zones.get(name, "WAN") == "WAN":
            raise ConfigError(f"{where}: {name!r} is not one of your networks")
    if not networks:
        raise ConfigError(f"{where}: choose at least one network")
    groups = [_choice(group, where, INTRUSION_GROUPS) for group in _list(item["groups"], where)]
    if not groups:
        raise ConfigError(f"{where}: choose at least one thing to look for")
    ignore = {}
    for entry in _list(item["ignore"], where):
        entry = _fields(entry, f"{where}: ignored rule", ("sid", "name"), {})
        if isinstance(entry["sid"], bool) or not isinstance(entry["sid"], int) or not 0 < entry["sid"] < 2**32:
            raise ConfigError(f"{where}: an ignored rule has no number")
        ignore[entry["sid"]] = _line(entry["name"], f"{where}: ignored rule")
    return Intrusion(tuple(sorted(set(networks))), _bool(item["block"], f"{where}: block"), tuple(group for group in INTRUSION_GROUPS if group in groups), tuple(sorted(ignore.items())))


# What both firewalls would do at the same time, so it cannot be used with a pair yet.
_NOT_WITH_A_PAIR = {"port_groups": "several ports as one", "port_logins": "signing in at a port (802.1X)", "ike": "the VPN that is built into devices", "ipsec_sites": "VPN with IPsec", "openvpn_sites": "VPN to other sites with OpenVPN", "vpn_sites": "VPN to other sites", "vpn_services": "VPN services", "routing": "dynamic routing", "ipv6": "IPv6", "one_to_one": "1:1 NAT", "decoys": "decoy addresses", "websites": "websites", "device_vlans": "choosing the VLAN of a device here"}


def _pair(top: dict, zones: dict[str, str], ports: dict[str, InterfaceAddress]) -> Pair | None:
    if top["pair"] is None:
        return None
    where = "second firewall"
    item = _fields(top["pair"], where, ("port", "peer", "secret"), {"second": False, "addresses": {}})
    second = _bool(item["second"], f"{where}: second")

    def fixed(name, label: str) -> ipaddress.IPv4Interface:
        if not isinstance(name, str) or name not in ports or not ports[name].address:
            raise ConfigError(f"{label}: give {name} a fixed address on the page Network first")
        return ports[name].address

    def there(value, own: ipaddress.IPv4Interface, label: str) -> ipaddress.IPv4Address:
        found = ipaddress.IPv4Address(_host(value, label))
        if found not in own.network or found in (own.ip, own.network.network_address, own.network.broadcast_address):
            raise ConfigError(f"{label}: {found} must be another address in {own.network}")
        return found
    cable = item["port"]
    own = fixed(cable, where)
    if zones.get(cable) == "WAN" or cable == VPN_INTERFACE:
        raise ConfigError(f"{where}: the cable between the two cannot be on an internet port")
    peer = there(item["peer"], own, f"{where}: address of the other firewall")
    if not isinstance(item["addresses"], dict):
        raise ConfigError(f"{where}: addresses must be an object")
    found = []
    for name, entry in sorted(item["addresses"].items()):
        label = f"{where}: {name}"
        entry, here = _fields(entry, label, ("shared", "other"), {}), fixed(name, label)
        if name == cable:
            raise ConfigError(f"{label}: this is the cable between the two, it needs no shared address")
        shared, other = there(entry["shared"], here, f"{label}, shared address"), there(entry["other"], here, f"{label}, address of the other firewall")
        if shared == other:
            raise ConfigError(f"{label}: the shared address and the one of the other firewall must differ")
        found.append(Shared(name, shared, other))
    if not second or found:
        missing = sorted(name for name, port in ports.items() if port.address and name != cable and name not in item["addresses"] and name in zones)
        if missing:
            raise ConfigError(f"{where}: {missing[0]} needs a shared address, and one for the other firewall")
        if not found:
            raise ConfigError(f"{where}: at least one network needs a shared address")
        for section, what in _NOT_WITH_A_PAIR.items():
            if top[section]:
                raise ConfigError(f"{where}: {what} cannot be used with two firewalls yet")
        if any(port.user for port in ports.values()):
            raise ConfigError(f"{where}: an internet port with a user name (PPPoE) cannot be used with two firewalls yet")
    if not item["secret"]:
        raise ConfigError(f"{where}: type the secret that both firewalls know")
    return Pair(second, cable, peer, _secret(item["secret"], f"{where}: secret"), tuple(found))


def _is_address(text: str) -> bool:
    try:
        return bool(ipaddress.IPv4Address(text))
    except ValueError:
        return False


def _vpn_sites(items, vpn: Vpn, ports: dict[str, InterfaceAddress], routes: tuple[Route, ...], services: dict, zones: dict[str, str]) -> tuple[VpnSite, ...]:
    found: list[VpnSite] = []
    taken = [(f"the network of {name}", port.address.network) for name, port in ports.items() if port.address]
    taken += [("the network of the VPN", vpn.address.network), *((f"the static route {route.name!r}", route.destination) for route in routes)]
    used = {device.address for device in vpn.devices} | {vpn.address.ip}
    keys = {device.public_key for device in vpn.devices}
    for name, item, label in _named(items, "VPN sites"):
        item = _fields(item, label, ("name", "networks", "public_key"), {"address": None, "endpoint": None, "ours": [], "start": "both", "services": [], "enabled": True})
        networks = _networks_there(item["networks"], label, name, taken)
        address = _usable(item["address"], vpn.address, label) if item["address"] else None
        key = _public_key(item["public_key"], label)
        if address in used or key in keys:
            raise ConfigError(f"{label}: a VPN user or another site has the same address or key already")
        used |= {address} - {None}
        keys.add(key)
        endpoint = item["endpoint"]
        if endpoint is not None:
            host, _, port = endpoint.rpartition(":") if isinstance(endpoint, str) else ("", "", "")
            if not _HOST_NAME.fullmatch(host) or not port.isdigit():
                raise ConfigError(f"{label}: enter the internet address of the other side with its port, such as 203.0.113.7:51820")
            _port(int(port), label)
        ours = _networks_here(item["ours"], label, zones)
        site = VpnSite(name, key, networks, address, endpoint, ours, _choice(item["start"], f"{label}: who may start connections", ("both", "here", "there")), _resolve(item["services"], services, f"{label}: services"))
        if _bool(item["enabled"], f"{label}: enabled"):
            found.append(site)
    return tuple(found)


def _vpn(item, devices, sites, on: dict[str, bool], ports: dict[str, InterfaceAddress]) -> Vpn | None:
    if item is None:
        if _list(devices, "VPN devices") or _list(sites, "VPN sites"):
            raise ConfigError("VPN devices: set up the VPN first")
        return None
    item = _fields(item, "VPN", ("address", "endpoint"), {"port": 51820, "enabled": True})
    address, port = _own_address(item["address"], "VPN address"), _port(item["port"], "VPN port")
    if not isinstance(item["endpoint"], str) or not _HOST_NAME.fullmatch(item["endpoint"]):
        raise ConfigError("VPN: enter the internet address or name of this firewall, such as vpn.example.com or 203.0.113.7")
    for iface, other in ports.items():
        if other.address and other.address.network.overlaps(address.network):
            raise ConfigError(f"VPN address: {address.network} overlaps the network of {iface}; the VPN needs its own network")
    found: list[VpnDevice] = []
    for name, entry, label in _named(devices, "VPN devices"):
        if isinstance(entry, dict) and (entry.get("openvpn") is not None or entry.get("ike") is not None):
            continue
        entry = _fields(entry, label, ("name", "address", "public_key"), {"user": None, "openvpn": None})
        device = VpnDevice(name, _usable(entry["address"], address, label), _public_key(entry["public_key"], label), entry["user"])
        if device.address == address.ip:
            raise ConfigError(f"{label}: {address.ip} is the address of the firewall itself")
        for other in found:
            if device.address == other.address or device.public_key == other.public_key:
                raise ConfigError(f"{label}: {other.name!r} already has the same address or key")
        found.append(device)
    found = [device for device in found if device.user is None or on[device.user]]  # the keys of a user who is off do not work
    return Vpn(address, port, item["endpoint"], tuple(found)) if _bool(item["enabled"], "VPN enabled") else None


def _openvpn(item, devices, vpn: Vpn | None, on: dict[str, bool], ports: dict[str, InterfaceAddress], taken: dict) -> OpenVpn | None:
    mine = [(name, entry, label) for name, entry, label in _named(devices, "VPN devices") if entry.get("openvpn") is not None]
    if item is None:
        if mine:
            raise ConfigError(f"{mine[0][2]}: this key is for the OpenVPN app; set up OpenVPN first")
        return None
    if vpn is None:
        _fields(item, "OpenVPN", ("address",), {"port": 1194, "protocol": "udp", "enabled": True})
        return None  # the VPN as a whole is off
    item = _fields(item, "OpenVPN", ("address",), {"port": 1194, "protocol": "udp", "enabled": True})
    address, port, protocol = _own_address(item["address"], "OpenVPN address"), _port(item["port"], "OpenVPN port"), _choice(item["protocol"], "OpenVPN: protocol", ("udp", "tcp"))
    others = [(f"the network of {name}", other.address.network) for name, other in ports.items() if other.address] + [("the network of the VPN", vpn.address.network)]
    others += [(f"a network of the site {site.name!r}", network) for site in vpn.sites for network in site.networks]
    for what, network in others:
        if network.overlaps(address.network):
            raise ConfigError(f"OpenVPN address: {address.network} overlaps {what}; OpenVPN needs its own network")
    if (protocol, port) in taken:
        raise ConfigError(f"OpenVPN port: {protocol} port {port} is already forwarded by {taken[protocol, port]!r}")
    if protocol == "udp" and port == vpn.port:
        raise ConfigError(f"OpenVPN port: UDP port {port} belongs to WireGuard. Choose another, such as 1194")
    found: list[VpnDevice] = []
    for name, entry, label in mine:
        entry = _fields(entry, label, ("name", "address", "public_key", "openvpn"), {"user": None})
        if not isinstance(entry["openvpn"], str) or not re.fullmatch(r"k[0-9a-f]{16}", entry["openvpn"]):
            raise ConfigError(f"{label}: this is not a key for OpenVPN that the firewall made")
        device = VpnDevice(name, _usable(entry["address"], address, label), _public_key(entry["public_key"], label), entry["user"], entry["openvpn"])
        if device.address == address.ip:
            raise ConfigError(f"{label}: {address.ip} is the address of the firewall itself")
        for other in found:
            if device.address == other.address or device.public_key == other.public_key or device.openvpn == other.openvpn:
                raise ConfigError(f"{label}: {other.name!r} already has the same address or key")
        found.append(device)
    if not _bool(item["enabled"], "OpenVPN enabled"):
        return None
    return OpenVpn(address, port, protocol, tuple(device for device in found if device.user is None or on[device.user]))


def _whole(text, where: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(text if isinstance(text, str) else "")
    except ValueError:
        raise ConfigError(f"{where}: {text!r} is not a network, such as 192.168.50.0/24") from None


def _ike(item, devices, vpn: Vpn | None, openvpn: OpenVpn | None, on: dict[str, bool], ports: dict[str, InterfaceAddress], taken: dict) -> IkeVpn | None:
    where = "VPN built into devices"
    mine = [(name, entry, label) for name, entry, label in _named(devices, "VPN devices") if entry.get("ike") is not None]
    if item is None:
        if mine:
            raise ConfigError(f"{mine[0][2]}: this key is for the VPN that is built into devices; set that up first")
        return None
    item = _fields(item, where, ("address",), {"enabled": True})
    address = _own_address(item["address"], where)
    if vpn is None:
        return None  # the VPN as a whole is off
    others = [(f"the network of {name}", other.address.network) for name, other in ports.items() if other.address] + [("the network of the VPN", vpn.address.network)]
    others += [("the network of OpenVPN", openvpn.address.network)] if openvpn else []
    others += [(f"a network of the site {site.name!r}", network) for site in vpn.sites for network in site.networks]
    for what, network in others:
        if network.overlaps(address.network):
            raise ConfigError(f"{where}: {address.network} overlaps {what}; it needs its own network")
    for port in (500, 4500):
        if ("udp", port) in taken:
            raise ConfigError(f"{where}: it needs the UDP ports 500 and 4500, but {port} is forwarded by {taken['udp', port]!r}")
    found: list[VpnDevice] = []
    for name, entry, label in mine:
        entry = _fields(entry, label, ("name", "address", "public_key", "ike", "certificate", "networks"), {"user": None})
        if not isinstance(entry["ike"], str) or not re.fullmatch(r"m[0-9a-f]{16}\.vpn", entry["ike"]):
            raise ConfigError(f"{label}: this is not a key that the firewall made")
        try:
            raw = base64.b64decode(entry["certificate"], validate=True)
        except (TypeError, ValueError):
            raw = b""
        if len(raw) > 4000 or base64.b64encode(hashlib.sha256(raw).digest()).decode() != entry["public_key"]:
            raise ConfigError(f"{label}: the certificate does not belong to this key; make a new key")
        networks = _list(entry["networks"], label)
        if not 1 <= len(networks) <= 100:
            raise ConfigError(f"{label}: enter 1 to 100 networks")
        device = VpnDevice(name, _usable(entry["address"], address, label), entry["public_key"], entry["user"], None, entry["ike"], entry["certificate"], tuple(_whole(network, label) for network in networks))
        if device.address == address.ip:
            raise ConfigError(f"{label}: {address.ip} is the address of the firewall itself")
        for other in found:
            if device.address == other.address or device.public_key == other.public_key or device.ike == other.ike:
                raise ConfigError(f"{label}: {other.name!r} already has the same address or key")
        found.append(device)
    if not _bool(item["enabled"], f"{where}: enabled"):
        return None
    return IkeVpn(address, tuple(device for device in found if device.user is None or on[device.user]))


def _both_vpns(value, more: list[str]):
    """Wherever the settings name the VPN among networks, they mean the devices with OpenVPN and with the built-in VPN too."""
    if isinstance(value, dict):
        return {key: _both_vpns(item, more) for key, item in value.items()}
    if isinstance(value, list):
        return [_both_vpns(item, more) for item in value] + (more if VPN_INTERFACE in value else [])
    return value


def _usable(value, port: ipaddress.IPv4Interface, where: str) -> ipaddress.IPv4Address:
    """An address for a device in the network of this port."""
    address = ipaddress.IPv4Address(_host(value, where))
    network = port.network
    if address not in network or address in (network.network_address, network.broadcast_address):
        raise ConfigError(f"{where}: {address} is not an address for a device in {network}")
    return address


def _network_services(items, interfaces: dict[str, str], ports: dict[str, InterfaceAddress]) -> dict[str, NetworkService]:
    if not isinstance(items, dict):
        raise ConfigError("network_services: expected an object of interface: settings")
    found = {}
    for iface, item in items.items():
        where = f"DHCP and DNS on {iface}"
        item = _fields(item, where, (), {"dhcp": None})
        if interfaces.get(iface) in (None, "WAN"):
            raise ConfigError(f"{where}: only a port in LAN, DMZ or MGMT can offer this")
        port = ports[iface].address if iface in ports else None
        if port is None:
            raise ConfigError(f"{where}: give {iface} a fixed address first")
        if item["dhcp"] is None:
            found[iface] = NetworkService(port)
            continue
        dhcp = _fields(item["dhcp"], where, ("from", "to"), {})
        first, last = (_usable(dhcp[key], port, where) for key in ("from", "to"))
        if first > last:
            raise ConfigError(f"{where}: the first address must come before the last one")
        if first <= port.ip <= last:
            raise ConfigError(f"{where}: the range contains {port.ip}, the address of the firewall itself")
        if int(last) - int(first) >= MAX_LEASES:
            raise ConfigError(f"{where}: a range can have at most {MAX_LEASES} addresses")
        found[iface] = NetworkService(port, first, last)
    return found


def _reservations(items, services: dict[str, NetworkService]) -> tuple[Reservation, ...]:
    found: list[Reservation] = []
    for name, item, label in _named(items, "reservations"):
        item = _fields(item, label, ("name", "mac", "address"), {})
        if "_" in name or name.endswith("-"):
            raise ConfigError(f"{label}: a device name can have letters, digits and '-', and ends with a letter or digit")
        mac = _mac(item["mac"], label)
        address = _host(item["address"], label)
        port = next((s.address for s in services.values() if s.first and ipaddress.IPv4Address(address) in s.address.network), None)
        if port is None:
            raise ConfigError(f"{label}: no network with DHCP contains {item['address']}; turn DHCP on there, or delete this device first")
        entry = Reservation(name, mac, _usable(item["address"], port, label))
        if entry.address == port.ip:
            raise ConfigError(f"{label}: {port.ip} is the address of the firewall itself")
        for other in found:
            if entry.name.lower() == other.name.lower() or entry.mac == other.mac or entry.address == other.address:
                raise ConfigError(f"{label}: {other.name!r} already has the same name, hardware address or IP address")
        found.append(entry)
    return tuple(found)


def _dns_servers(items, ports: dict[str, InterfaceAddress]) -> tuple[ipaddress.IPv4Address, ...]:
    own = {a.address.ip for a in ports.values() if a.address}
    found = []
    for item in _list(items, "DNS servers"):
        server = ipaddress.IPv4Address(_host(item, "DNS servers"))
        if server in own or server.is_loopback or server.is_unspecified or server.is_multicast:
            raise ConfigError(f"DNS servers: {server} is this firewall or not a server; enter one on the internet, such as 1.1.1.1")
        if server not in found:
            found.append(server)
    return tuple(found)


def _domains(items, where: str) -> tuple[str, ...]:
    found = []
    for item in _list(items, where):
        name = item.strip().rstrip(".").lower().removeprefix("*.") if isinstance(item, str) else ""
        if not _HOST_NAME.fullmatch(name) or "." not in name or name.replace(".", "").isdigit():
            raise ConfigError(f"{where}: {item!r} is not the name of a site, such as news.google.com")
        if name not in found:
            found.append(name)
    return tuple(found)


def _dns_filter(item, services: dict[str, NetworkService], known: dict) -> DnsFilter | None:
    if item is None:
        return None
    where = "ad blocking"
    item = _fields(item, where, (), {"networks": [], "lists": ["ads"], "allow": [], "block": [], "apps": [], "skip": [], "allow_for": [], "safe": []})
    networks, lists = _list(item["networks"], where), _list(item["lists"], where)
    for name in networks:
        if not isinstance(name, str) or name not in services:
            raise ConfigError(f"{where}: {name!r} does not use DNS from this firewall; turn that on first, on the page DHCP and DNS")
    lists = tuple(_choice(name, f"{where}: lists", LISTS) for name in lists)
    allow, block = _domains(item["allow"], f"{where}: always allowed"), _domains(item["block"], f"{where}: always blocked")
    apps = tuple(dict.fromkeys(_choice(name, f"{where}: apps", APPS) for name in _list(item["apps"], where)))
    safe = tuple(dict.fromkeys(_choice(name, f"{where}: safe search", SAFE) for name in _list(item["safe"], where)))
    skip, skip_macs = _devices(item["skip"], known, f"{where}: devices without it")
    allow_for = []
    for entry in _list(item["allow_for"], f"{where}: allowed sites"):
        entry = _fields(entry, f"{where}: allowed sites", ("site", "devices"), {})
        site, = _domains([entry["site"]], f"{where}: allowed sites")
        found = _devices(entry["devices"], known, f"{where}: {site}")
        if not any(found):
            raise ConfigError(f"{where}: choose the devices that may open {site}")
        allow_for.append((*found, site))
    chosen = DnsFilter(tuple(sorted(set(networks))), tuple(dict.fromkeys(lists)), allow, block, apps, skip, skip_macs, safe, tuple(allow_for))
    if len({port for port, *_ in chosen.exceptions}) > MOST_EXCEPTIONS:
        raise ConfigError(f"{where}: more than {MOST_EXCEPTIONS} different mixes of allowed sites; put devices in a group and allow the same sites for all of them, or allow some sites for every device")
    return chosen if networks else None


def _activity(item, services: dict[str, NetworkService]) -> Activity | None:
    if item is None:
        return None
    where = "activity"
    item = _fields(item, where, (), {"networks": [], "days": 7})
    networks = _list(item["networks"], where)
    for name in networks:
        if not isinstance(name, str) or name not in services:
            raise ConfigError(f"{where}: {name!r} does not use DNS from this firewall; turn that on first, on the page DHCP and DNS")
    if isinstance(item["days"], bool) or item["days"] not in (1, 7, 30):
        raise ConfigError(f"{where}: records can be kept for 1, 7 or 30 days")
    return Activity(tuple(sorted(set(networks))), item["days"]) if networks else None


def _schedule(item, where: str) -> Schedule | None:
    if item is None:
        return None
    item = _fields(item, where, ("days", "from", "to"), {})
    days = [_choice(day, f"{where}: days", DAYS) for day in _list(item["days"], where)]
    if not days:
        raise ConfigError(f"{where}: choose at least one day")
    start, end = (minutes(item[key]) for key in ("from", "to"))
    if start is None or end is None:
        raise ConfigError(f"{where}: give both times as hours and minutes, such as 21:00")
    return Schedule(tuple(day for day in DAYS if day in days), start, end)


def _friction(items, known: dict, services: dict[str, NetworkService]) -> tuple[Friction, ...]:
    found = []
    for name, item, label in _named(items, "friction"):
        item = _fields(item, label, ("name",), {"address": None, "devices": [], "apps": [], "sites": [], "works": 40, "stops": 15, "schedule": None})
        for key in ("works", "stops"):
            if isinstance(item[key], bool) or not isinstance(item[key], int) or not 2 <= item[key] <= 600:
                raise ConfigError(f"{label}: both times must be 2 to 600 seconds")
        # Before version 1.2 it was for one address.
        ranges, macs = _devices([*_list(item["devices"], label), *([item["address"]] if item["address"] is not None else [])], known, label)
        if not ranges and not macs:
            raise ConfigError(f"{label}: choose at least one device, or a group that is not empty")
        apps = [_choice(app, f"{label}: apps", APPS) for app in _list(item["apps"], label)]
        sites = tuple(dict.fromkeys([name for app in apps for name in APPS[app].split() if name not in SHARED] + list(_domains(item["sites"], f"{label}: sites"))))
        if sites:
            inside = [(int(s.address.network[0]), int(s.address.network[-1])) for s in services.values()]
            if not services or not macs and not any(low <= last and first <= high for low, high in ranges for first, last in inside):
                raise ConfigError(f"{label}: these devices do not use DNS from this firewall, so it cannot tell apps and sites apart; turn that on first, on the page DHCP and DNS")
        found.append(Friction(name, ranges, macs, sites, item["works"], item["stops"], _schedule(item["schedule"], f"{label}: schedule")))
    return tuple(found)


def _limits(items, known: dict, interfaces: dict[str, str]) -> tuple[Limit, ...]:
    found = []
    for name, item, label in _named(items, "speed limit"):
        item = _fields(item, label, ("name",), {"devices": [], "networks": [], "down": None, "up": None, "together": False, "schedule": None})
        _speeds(item, label)
        if item["down"] is None and item["up"] is None:
            raise ConfigError(f"{label}: enter a speed for downloads, for uploads, or for both")
        ranges, macs = _devices(_list(item["devices"], label), known, label)
        networks = _inside(item["networks"], interfaces, label)
        if not ranges and not macs and not networks:
            raise ConfigError(f"{label}: choose at least one device, group or network")
        found.append(Limit(name, ranges, macs, item["down"], item["up"], item["together"], _schedule(item["schedule"], f"{label}: schedule"), networks))
    return tuple(found)


INSIDE_KINDS = ("all", "ipv4", "ipv6", "arp", "other")


def _inside_rules(items, known: dict, interfaces: dict[str, str]) -> tuple[InsideRule, ...]:
    found = []
    for name, item, label in _named(items, "rule inside a network"):
        item = _fields(item, label, ("name", "networks", "action"), {"source": [], "destination": [], "kind": "all"})
        networks = _inside(item["networks"], interfaces, label)
        if not networks or any(interfaces[network] == "VPN" for network in networks):
            raise ConfigError(f"{label}: choose at least one of your networks. The VPN has no hardware addresses")
        sides = []
        for key in ("source", "destination"):
            ranges, macs = _devices(_list(item[key], label), known, label)
            if ranges or item[key] and not macs:
                raise ConfigError(f"{label}: choose the devices by their hardware address, because inside a network that is what counts")
            sides.append(macs)
        found.append(InsideRule(name, networks, _choice(item["action"], f"{label}: action", ("allow", "deny")) == "allow", *sides, _choice(item["kind"], f"{label}: traffic", INSIDE_KINDS)))
    return tuple(found)


def _speeds(item: dict, label: str) -> None:
    for key in ("down", "up"):
        speed = item[key]
        if speed is not None and (isinstance(speed, bool) or not isinstance(speed, int | float) or not 0.1 <= speed <= 100_000):
            raise ConfigError(f"{label}: a speed must be 0.1 to 100000 Mbit/s")
    if not isinstance(item["together"], bool):
        raise ConfigError(f"{label}: together must be true or false")


def _in_zone(items, zone, interfaces: dict[str, str], where: str) -> tuple[str, ...]:
    """The ports that a rule is limited to. They must be in its zone, or the rule would do nothing without a word."""
    for name in _list(items, where):
        if not isinstance(name, str) or name not in interfaces:
            raise ConfigError(f"{where}: {name!r} is not one of your networks or ports")
        if not in_zone(zone, interfaces[name]):
            raise ConfigError(f"{where}: {name} is in the zone {interfaces[name]}, but this side of the rule is for {zone}. Untick it, or choose the other zone")
    return tuple(sorted(set(items)))


def _inside(items, interfaces: dict[str, str], label: str) -> tuple[str, ...]:
    """Networks by the name of their port."""
    for name in _list(items, f"{label}: networks"):
        if not isinstance(name, str) or interfaces.get(name) in (None, "WAN"):
            raise ConfigError(f"{label}: {name!r} is not one of your networks; give it a zone on the page Network first")
    return tuple(sorted(set(items)))


def _vpn_services(items) -> tuple[VpnService, ...]:
    found: list[VpnService] = []
    for name, item, label in _named(items, "VPN service"):
        item = _fields(item, label, ("name", "server", "port", "public_key", "address", "key"), {"preshared": False})
        if not isinstance(item["server"], str) or not _HOST_NAME.fullmatch(item["server"]):
            raise ConfigError(f"{label}: {item['server']!r} is not the name or address of a server")
        try:
            address = ipaddress.IPv4Interface(item["address"] if isinstance(item["address"], str) else "")
        except ValueError:
            raise ConfigError(f"{label}: {item['address']!r} is not an IPv4 address, such as 10.2.0.2/32") from None
        found.append(VpnService(name, item["server"], _port(item["port"], f"{label}: port"), _public_key(item["public_key"], label), address, _public_key(item["key"], label), _bool(item["preshared"], label)))
        if any(address.ip == other.address.ip for other in found[:-1]):
            raise ConfigError(f"{label}: another VPN service gave this firewall the same address, {address.ip}. Use one of them, or ask the service for a file with another address")
    if len(found) > MOST_VPN_SERVICES:
        raise ConfigError(f"VPN services: at most {MOST_VPN_SERVICES}")
    return tuple(found)


def _templates(items, known: dict, single: set, interfaces: dict[str, str], services: dict[str, NetworkService], vpns: tuple[VpnService, ...]) -> tuple[Template, ...]:
    found: list[Template] = []
    taken: dict[str, str] = {}
    for name, item, label in _named(items, "network template"):
        item = _fields(item, label, ("name",), {"networks": [], "devices": [], "access": "open", "apps": [], "allow": [], "block": [], "lists": [], "safe": [], "vpn": "allow", "vpn_servers": [], "service": None,
                                               "down": None, "up": None, "together": False})
        only = _choice(item["access"], f"{label}: access", ("open", "only")) == "only"
        apps = tuple(dict.fromkeys(_choice(app, f"{label}: apps", APPS) for app in _list(item["apps"], label)))
        allow, block = _domains(item["allow"], f"{label}: allowed sites"), _domains(item["block"], f"{label}: blocked sites")
        if only and not apps and not allow:
            raise ConfigError(f"{label}: choose at least one app or site that works, or allow everything else")
        lists = tuple(dict.fromkeys(_choice(each, f"{label}: lists", LISTS) for each in _list(item["lists"], label)))
        safe = tuple(dict.fromkeys(_choice(each, f"{label}: safe search", SAFE) for each in _list(item["safe"], label)))
        vpn = _choice(item["vpn"], f"{label}: VPN", ("allow", "block", "only"))
        servers = merge(_address(each, f"{label}: VPN servers") for each in _list(item["vpn_servers"], label))
        if vpn == "only" and not servers:
            raise ConfigError(f"{label}: enter the address of at least one VPN server, or block all of them")
        service = next((each for each in vpns if each.name == item["service"]), None)
        if item["service"] is not None and not service:
            raise ConfigError(f"{label}: the VPN service {item['service']!r} does not exist")
        _speeds(item, label)
        networks, devices = _inside(item["networks"], interfaces, label), _list(item["devices"], label)
        for each in (*networks, *(str(device).strip().lower() if device not in known else device for device in devices)):
            if each in taken:
                raise ConfigError(f"{label}: {each} has the template {taken[each]!r} already; take it out there first")
            taken[each] = name
        # A single device goes before the group or range that it is in.
        one = [device for device in devices if device in single or device not in known and not set("-/") & set(str(device)) or _DASHED_MAC.fullmatch(str(device))]
        singles, groups = _devices(one, known, label), _devices([device for device in devices if device not in one], known, label)
        template = Template(name, networks, singles, groups, only, apps, allow, block, lists, safe, vpn, servers, service, item["down"], item["up"], item["together"])
        if template.filters:
            for network in networks:
                if network not in services:
                    raise ConfigError(f"{label}: {network} does not use DNS from this firewall, so it cannot tell apps and sites apart; turn that on first, on the page DHCP and DNS")
            if any(singles + groups) and not services:
                raise ConfigError(f"{label}: no network uses DNS from this firewall, so it cannot tell apps and sites apart; turn that on first, on the page DHCP and DNS")
        found.append(template)
    found = [template for template in found if template.used]
    if sum(template.filters for template in found) > MOST_TEMPLATES:
        raise ConfigError(f"network templates: at most {MOST_TEMPLATES} in use can have rules about apps, sites or VPNs")
    return tuple(found)


def _device_info(items, where="device") -> None:
    """Names and pictures that the admin gave to devices. Only the web page uses them."""
    names, devices = set(), set()
    for item in _list(items, where):
        item = _fields(item, where, ("name", "device"), {"kind": None})
        name = item["name"]
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 40 or not name.isprintable():
            raise ConfigError(f"{where}: a name has 1 to 40 characters")
        device = _device(item["device"], f"{where} {name!r}")
        if name.lower() in names:
            raise ConfigError(f"{where}: another device is called {name!r} already")
        if device in devices:
            raise ConfigError(f"{where}: {item['device']} has two names")
        names.add(name.lower())
        devices.add(device)
        if item["kind"] is not None:
            _choice(item["kind"], f"{where} {name!r}: kind", DEVICE_KINDS)


def _block_page(item) -> BlockPage | None:
    if item is None:
        return None
    item = _fields(item, "block page", (), {"contact": "", "https": False})
    contact = item["contact"]
    if not isinstance(item["https"], bool):
        raise ConfigError("block page: https must be true or false")
    if not isinstance(contact, str) or len(contact) > 200 or not contact.isprintable():
        raise ConfigError("block page: whom to contact can have 200 characters on one line")
    return BlockPage(contact.strip(), item["https"])


def _blocked(item) -> Blocked | None:
    if item is None:
        return None
    days = _fields(item, "records of what was blocked", (), {"days": 7})["days"]
    if isinstance(days, bool) or days not in (1, 7, 30):
        raise ConfigError("records of what was blocked can be kept for 1, 7 or 30 days")
    return Blocked(days)


def _countries(item) -> Countries | None:
    if item is None:
        return None
    where = "countries"
    item = _fields(item, where, (), {"codes": [], "incoming": True, "outgoing": True, "show": False})
    codes = _list(item["codes"], where)
    for code in codes:
        if not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code):
            raise ConfigError(f"{where}: {code!r} is not a country code, such as NL")
    incoming, outgoing = (_bool(item[key], f"{where}: {key}") for key in ("incoming", "outgoing"))
    if codes and not incoming and not outgoing:
        raise ConfigError(f"{where}: choose at least one direction")
    show = _bool(item["show"], f"{where}: show")
    return Countries(tuple(sorted(set(codes))), incoming, outgoing, show) if codes or show else None


def _decoys(items, zones: dict[str, str], ports: dict[str, InterfaceAddress], services: dict[str, NetworkService], reservations) -> tuple[Decoy, ...]:
    found: list[Decoy] = []
    for name, item, label in _named(items, "decoys"):
        item = _fields(item, label, ("name", "address"), {})
        address = ipaddress.IPv4Address(_host(item["address"], label))
        port = next((port for port, own in ports.items() if own.address and address in own.address.network and zones.get(port) != "WAN"), None)
        if port is None:
            raise ConfigError(f"{label}: {address} must be in one of your networks, on a port that has a fixed address on this page")
        own = ports[port].address
        _usable(str(address), own, label)
        if address == own.ip:
            raise ConfigError(f"{label}: {address} is the firewall itself")
        service = services.get(port)
        if service and service.first and service.first <= address <= service.last:
            raise ConfigError(f"{label}: {address} is one of the addresses that DHCP gives out; choose one outside {service.first} to {service.last}")
        if any(address == device.address for device in reservations):
            raise ConfigError(f"{label}: {address} belongs to a device with a fixed address")
        if any(address == other.address for other in found):
            raise ConfigError(f"{label}: {address} is a decoy already")
        found.append(Decoy(name, address, port))
    return tuple(found)


# --- parsing ----------------------------------------------------------------


def _named(items, where: str):
    """Yield (name, item, label) for a list of objects with unique names."""
    seen = set()
    for index, item in enumerate(_list(items, where)):
        if not isinstance(item, dict) or "name" not in item:
            raise ConfigError(f"{where}[{index}]: expected an object with a name")
        name = _name(item["name"], f"{where}[{index}].name")
        if name in seen:
            raise ConfigError(f"{where}: the name {name!r} is used twice")
        seen.add(name)
        yield name, item, f"{where} {name!r}"


def _resolve(names, known: dict, where: str) -> tuple:
    found = []
    for name in _list(names, where):
        if not isinstance(name, str) or name not in known:
            raise ConfigError(f"{where}: {name!r} does not exist")
        found.extend(known[name])
    return tuple(found)


def _mac(value, where: str) -> str:
    mac = value.strip().lower().replace("-", ":") if isinstance(value, str) else ""
    if not _MAC.fullmatch(mac) or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
        raise ConfigError(f"{where}: {value!r} is not a hardware (MAC) address such as 00:15:5d:01:02:03")
    return mac


def _device(value, where: str) -> Range | str:
    """An address, a network, a range, or a hardware address."""
    if isinstance(value, str) and re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", value.strip()):
        return _mac(value, where)
    return _address(value, where)


def _members(values, known: dict, where: str) -> tuple[Range | str, ...]:
    """Devices by the name of an address or a group, or typed in."""
    found = []
    for value in _list(values, where):
        if isinstance(value, str) and value in known:
            found.extend(known[value])
        elif isinstance(value, str) and _NAME.fullmatch(value) and not _DASHED_MAC.fullmatch(value):
            raise ConfigError(f"{where}: {value!r} does not exist")
        else:
            found.append(_device(value, where))
    return tuple(found)


def _devices(values, known: dict, where: str) -> tuple[tuple[Range, ...], tuple[str, ...]]:
    """The same as (addresses, hardware addresses)."""
    found = _members(values, known, where)
    return merge(entry for entry in found if not isinstance(entry, str)), tuple(sorted({entry for entry in found if isinstance(entry, str)}))


# Everything a configuration can hold besides its version and the zones of the interfaces, with what a missing one means.
SECTIONS = {
    "management": {},
    "addresses": [],
    "address_groups": [],
    "services": [],
    "rules": [],
    "outbound_nat": [],
    "port_forwards": [],
    "isolated": [],
    "isolated_devices": [],
    "friction": [],
    "countries": None,
    "block_page": None,
    "blocked": None,
    "decoys": [],
    "failover": None,
    "wan_choices": [],
    "limits": [],
    "network_templates": [],
    "vpn_services": [],
    "device_info": [],
    "guest_networks": [],
    "interface_addresses": {},
    "vlans": [],
    "device_vlans": {},
    "port_groups": [],
    "port_logins": {},
    "inside_rules": [],
    "vlan_switches": [],
    "vlan_others": "main",
    "vpn": None,
    "vpn_groups": [],
    "vpn_users": [],
    "vpn_devices": [],
    "openvpn": None,
    "ike": None,
    "vpn_sites": [],
    "network_services": {},
    "reservations": [],
    "dns_servers": [],
    "secure_dns": None,
    "dns_filter": None,
    "activity": None,
    "routes": [],
    "address_lists": [],
    "one_to_one": [],
    "nat_reflection": False,
    "wan_guard": None,
    "ipv6": None,
    "line_speeds": {},
    "priorities": [],
    "dns_names": [],
    "dnssec": False,
    "time_server": None,
    "mdns": None,
    "dynamic_dns": [],
    "notices": [],
    "syslog": None,
    "auto_backup": None,
    "guest_portal": None,
    "ipsec_sites": [],
    "openvpn_sites": [],
    "routing": None,
    "intrusion": None,
    "pair": None,
    "websites": [],
    "flow_export": None,
    "sign_in_server": None,
    "other_firewalls": [],
    "watched_by": None,
    "settings_given": [],
    "settings_from": None,
}


def parse(data) -> Config:
    """Validate a decoded configuration and return it with names resolved."""
    top = _fields(
        data,
        "config",
        ("version", "interfaces"),
        SECTIONS,
    )
    if isinstance(top["version"], bool) or top["version"] != 1:
        raise ConfigError(f"config: version {top['version']!r} is not supported")

    if not isinstance(top["interfaces"], dict):
        raise ConfigError("interfaces: expected an object of interface: zone")
    interfaces = {}
    for iface, zone in top["interfaces"].items():
        if not _IFACE.fullmatch(iface) or iface in ("lo", *VPN_INTERFACES, PPPOE_INTERFACE, IPSEC_INTERFACE) or iface.startswith((SERVICE_PREFIX, OPENVPN_SITE, NAT64_INTERFACE)):
            raise ConfigError(f"interfaces: {iface!r} cannot be assigned to a zone")
        interfaces[iface] = _choice(zone, f"interfaces {iface!r}", PORT_ZONES)
    port_groups = _port_groups(top["port_groups"], interfaces, top)

    management = _fields(
        top["management"], "management", (), {"zones": ["MGMT"], "tcp_ports": [443]}
    )
    management_zones = []
    for zone in _list(management["zones"], "management.zones"):
        # The UI must never be exposed to WAN or DMZ, so this is not a preference.
        _choice(zone, "management.zones", MANAGEMENT_ZONES)
        if zone not in management_zones:
            management_zones.append(zone)
    management_ports = merge(
        _port_range(p, "management.tcp_ports")
        for p in _list(management["tcp_ports"], "management.tcp_ports")
    )

    addresses: dict[str, tuple[Range | str, ...]] = {}
    for name, item, label in _named(top["addresses"], "addresses"):
        item = _fields(item, label, ("name", "value"), {})
        addresses[name] = (_device(item["value"], label),)
    single = {name for name, (value,) in addresses.items() if isinstance(value, str) or value[0] == value[1]}
    # A rule or a template can name a VPN user or a VPN user group like any other address.
    people, users_on, members = _vpn_people(top["vpn_users"], top["vpn_groups"], top["vpn_devices"])
    for name in people:
        if name in addresses:
            raise ConfigError(f"VPN: the name {name!r} is already used by an address")
    addresses.update(people)
    groups = {}
    for name, item, label in _named(top["address_groups"], "address_groups"):
        item = _fields(item, label, ("name", "members"), {})
        if name in people:
            raise ConfigError(f"The name {name!r} is used twice: by a VPN user or VPN user group, and by a group of devices. Choose another name")
        if name in addresses:
            raise ConfigError(f"{label}: an address already uses this name")
        groups[name] = _members(item["members"], addresses, f"{label}: members")
        if not groups[name]:
            # An empty group must not silently turn into "any".
            raise ConfigError(f"{label}: a group needs at least one member")
    addresses.update(groups)

    address_lists = _address_lists(top["address_lists"], addresses)
    on_lists = {entry.name for entry in address_lists}

    def with_lists(values, label):
        """(the names of address lists, everything else)"""
        values = _list(values, label)
        return tuple(dict.fromkeys(v for v in values if isinstance(v, str) and v in on_lists)), [v for v in values if not (isinstance(v, str) and v in on_lists)]

    services: dict[str, tuple[Service]] = {}
    for name, item, label in _named(top["services"], "services"):
        item = _fields(item, label, ("name", "protocol"), {"ports": []})
        protocol = _choice(item["protocol"], f"{label}.protocol", ("tcp", "udp", "icmp"))
        ports = merge(_port_range(p, f"{label}.ports") for p in _list(item["ports"], f"{label}.ports"))
        if protocol == "icmp" and ports:
            raise ConfigError(f"{label}: icmp has no ports")
        if protocol != "icmp" and not ports:
            raise ConfigError(f"{label}: {protocol} needs at least one port")
        services[name] = (Service(protocol, ports),)

    rules = []
    for name, item, label in _named(top["rules"], "rules"):
        item = _fields(
            item,
            label,
            ("name", "src_zone", "dst_zone", "action"),
            {"source": [], "destination": [], "services": [], "log": False, "enabled": True, "schedule": None, "from_networks": [], "to_networks": []},
        )
        source_lists, plain = with_lists(item["source"], f"{label}: source")
        source, source_macs = _devices(plain, addresses, f"{label}: source")
        destination_lists, plain = with_lists(item["destination"], f"{label}: destination")
        destination, macs = _devices(plain, addresses, f"{label}: destination")
        if macs:
            raise ConfigError(f"{label}: a hardware (MAC) address only works for source devices; use the IP address {macs[0]} has, or an address or group without hardware addresses, as the destination")
        rules.append(
            Rule(
                name=name,
                src_zone=_choice(item["src_zone"], f"{label}.src_zone", (*ZONES, INSIDE, ANYWHERE)),
                dst_zone=_choice(item["dst_zone"], f"{label}.dst_zone", (*ZONES, INSIDE, ANYWHERE)),
                source=source,
                source_macs=source_macs,
                destination=destination,
                source_lists=source_lists,
                destination_lists=destination_lists,
                from_networks=_in_zone(item["from_networks"], item["src_zone"], interfaces, f"{label}: only from"),
                to_networks=_in_zone(item["to_networks"], item["dst_zone"], interfaces, f"{label}: only to"),
                services=_resolve(item["services"], services, f"{label}.services"),
                action=_choice(item["action"], f"{label}.action", ACTIONS),
                log=_bool(item["log"], f"{label}.log"),
                enabled=_bool(item["enabled"], f"{label}.enabled"),
                schedule=_schedule(item["schedule"], f"{label}: schedule"),
            )
        )

    outbound = []
    for name, item, label in _named(top["outbound_nat"], "outbound_nat"):
        item = _fields(item, label, ("name", "src_zone"), {"snat_to": None})
        zone = _choice(item["src_zone"], f"{label}.src_zone", ("LAN", "DMZ", "MGMT", "VPN"))
        snat_to = item["snat_to"]
        outbound.append(
            OutboundNat(name, zone, None if snat_to is None else _host(snat_to, f"{label}.snat_to"))
        )

    forwards = []
    taken: dict[tuple[str, int], str] = {}
    for name, item, label in _named(top["port_forwards"], "port_forwards"):
        item = _fields(
            item,
            label,
            ("name", "protocol", "port", "to_zone", "to_address"),
            {"to_port": None, "log": False},
        )
        protocol = _choice(item["protocol"], f"{label}.protocol", ("tcp", "udp"))
        port = _port(item["port"], f"{label}.port")
        if (protocol, port) in taken:
            raise ConfigError(f"{label}: {protocol} port {port} is already forwarded by {taken[protocol, port]!r}")
        taken[protocol, port] = name
        to_port = item["to_port"]
        forwards.append(
            PortForward(
                name=name,
                protocol=protocol,
                port=port,
                to_zone=_choice(item["to_zone"], f"{label}.to_zone", ("LAN", "DMZ")),
                to_address=_host(item["to_address"], f"{label}.to_address"),
                to_port=port if to_port is None else _port(to_port, f"{label}.to_port"),
                log=_bool(item["log"], f"{label}.log"),
            )
        )

    # Templates are their own entries, so removing one removes exactly what it added.
    isolated = list(top["isolated"]) if isinstance(top["isolated"], list) else top["isolated"]
    for name, item, label in _named(top["isolated_devices"], "isolated_devices"):
        item = _fields(item, label, ("name", "address"), {})
        _members([item["address"]], addresses, label)
        isolated.append(item["address"])
    isolated, isolated_macs = _devices(isolated, addresses, "isolated")
    guests = []
    for name, item, label in _named(top["guest_networks"], "guest_networks"):
        item = _fields(item, label, ("name", "zone", "address"), {})
        zone = _choice(item["zone"], f"{label}.zone", ("LAN", "DMZ", "MGMT"))
        guests.append(Guest(name, zone, _address(item["address"], label)))

    failover = _failover(top["failover"], interfaces)
    ports = _interface_addresses(top["interface_addresses"], interfaces, 2 if failover else 1)
    signs_in = next((name for name, port in ports.items() if port.user), None)
    if signs_in:
        for used, what in ((failover, "a second internet port"), (top["one_to_one"], "1:1 NAT"), (top["ipv6"], "IPv6")):
            if used:
                raise ConfigError(f"address of {signs_in}: {what} does not work together with PPPoE yet")
    for name in failover or ():
        if name not in ports or ports[name].address and not ports[name].gateway:
            raise ConfigError(f"backup connection: set the address of {name} on this page, automatic or with a gateway")
    network_services = _network_services(top["network_services"], interfaces, ports)
    reservations = _reservations(top["reservations"], network_services)
    vpn = _vpn(top["vpn"], top["vpn_devices"], top["vpn_sites"], users_on, ports)
    if vpn:
        vpn = replace(vpn, sites=_vpn_sites(top["vpn_sites"], vpn, ports, _routes(top["routes"], ports), services, interfaces))
    vpn_access = _vpn_access(top["vpn_groups"], members, addresses, services, interfaces)
    if vpn:
        if ("udp", vpn.port) in taken:
            raise ConfigError(f"VPN port: udp port {vpn.port} is already forwarded by {taken['udp', vpn.port]!r}")
        interfaces[VPN_INTERFACE] = "VPN"
        network_services[VPN_INTERFACE] = NetworkService(vpn.address)  # its devices use our DNS

    openvpn = _openvpn(top["openvpn"], top["vpn_devices"], vpn, users_on, ports, taken)
    if openvpn:
        interfaces[OPENVPN_INTERFACE] = "VPN"
        network_services[OPENVPN_INTERFACE] = NetworkService(openvpn.address)
    ike = _ike(top["ike"], top["vpn_devices"], vpn, openvpn, users_on, ports, taken)
    if ike:
        interfaces[IKE_INTERFACE] = "VPN"
        network_services[IKE_INTERFACE] = NetworkService(ike.address)
    if openvpn or ike:
        also = [*([OPENVPN_INTERFACE] if openvpn else []), *([IKE_INTERFACE] if ike else [])]
        top = {name: _both_vpns(value, also) for name, value in top.items()}

    ipsec_sites = _ipsec_sites(top["ipsec_sites"], vpn, ports, _routes(top["routes"], ports), services, interfaces)
    if ipsec_sites:
        interfaces[IPSEC_INTERFACE] = "VPN"
    openvpn_sites = _openvpn_sites(top["openvpn_sites"], vpn, openvpn, ike, ipsec_sites, ports, _routes(top["routes"], ports), services, interfaces)
    for site in openvpn_sites:
        interfaces[site.interface] = "VPN"
    vpn_services = _vpn_services(top["vpn_services"])
    templates = _templates(top["network_templates"], addresses, single, interfaces, network_services, vpn_services)
    vlans, switches = _vlans(top["vlans"], ports), _switches(top["vlan_switches"])
    limits = _limits(top["limits"], addresses, interfaces)
    dnssec = _bool(top["dnssec"], "DNSSEC")
    if dnssec and top["secure_dns"] is None and not top["dns_servers"]:
        raise ConfigError("DNSSEC: choose a DNS server on the page DHCP and DNS first, best with encryption. The one of an internet provider often cannot do this, and then no site would open")
    _device_info(top["device_info"])
    notices = _notices(top["notices"], top["dynamic_dns"])
    if signs_in:
        interfaces[PPPOE_INTERFACE] = "WAN"
    interfaces |= {service.interface: "WAN" for service in vpn_services}  # the same rules count for the internet behind it

    return Config(
        interfaces=interfaces,
        management_zones=tuple(management_zones),
        management_ports=management_ports,
        rules=tuple(rules),
        outbound_nat=tuple(outbound),
        port_forwards=tuple(forwards),
        isolated=isolated,
        isolated_macs=isolated_macs,
        friction=_friction(top["friction"], addresses, network_services),
        countries=_countries(top["countries"]),
        block_page=_block_page(top["block_page"]),
        blocked=_blocked(top["blocked"]),
        decoys=_decoys(top["decoys"], interfaces, ports, network_services, reservations),
        failover=failover,
        wan_choices=_wan_choices(top["wan_choices"], failover, addresses, services),
        limits=limits,
        templates=templates,
        vpn_services=vpn_services,
        guests=tuple(guests),
        interface_addresses=ports,
        vlans=vlans,
        placed=_placed(top["device_vlans"], vlans, interfaces, switches),
        switches=switches,
        refuse_others=_choice(top["vlan_others"], "devices without a VLAN", ("main", "refuse")) == "refuse",
        routes=_routes(top["routes"], ports),
        vpn=vpn,
        vpn_access=vpn_access,
        network_services=network_services,
        reservations=reservations,
        secure_dns=None if top["secure_dns"] is None else _choice(top["secure_dns"], "encrypted DNS", SECURE_DNS),
        dns_servers=_dns_servers(top["dns_servers"], ports),
        dns_filter=_dns_filter(top["dns_filter"], network_services, addresses),
        activity=_activity(top["activity"], network_services),
        address_lists=address_lists,
        one_to_one=_one_to_one(top["one_to_one"], interfaces, ports),
        nat_reflection=_bool(top["nat_reflection"], "port forwards from inside"),
        wan_guard=_wan_guard(top["wan_guard"]),
        ipv6=_ipv6(top["ipv6"], interfaces, ports, network_services),
        share=top["failover"].get("share", 0) if failover else 0,
        line_speeds=tuple((PPPOE_INTERFACE if port == signs_in else port, down, up) for port, down, up in _line_speeds(top["line_speeds"], interfaces)),
        priorities=_priorities(top["priorities"], addresses, services),
        dns_names=_dns_names(top["dns_names"]),
        dnssec=dnssec,
        time_networks=_some_networks(top["time_server"], "time server", network_services),
        dynamic_dns=_dynamic_dns(top["dynamic_dns"]),
        notices=notices,
        syslog=_syslog(top["syslog"]),
        auto_backup=_auto_backup(top["auto_backup"], notices),
        ipsec_sites=ipsec_sites,
        openvpn_sites=openvpn_sites,
        port_groups=port_groups,
        port_logins=_port_logins(top["port_logins"], port_groups),
        inside_rules=_inside_rules(top["inside_rules"], addresses, interfaces),
        pair=_pair(top, interfaces, ports),
        intrusion=_intrusion(top["intrusion"], interfaces),
        openvpn=openvpn,
        ike=ike,
        websites=_websites(top["websites"], {**taken, **({(openvpn.protocol, openvpn.port): "OpenVPN"} if openvpn else {})}),
        flow_export=_flow_export(top["flow_export"], interfaces, ports),
        sign_in_server=_sign_in_server(top["sign_in_server"]),
        other_firewalls=_other_firewalls(top["other_firewalls"]),
        watched_by=_watched_by(top["watched_by"]),
        settings_given=_shared_parts(top["settings_given"], "settings for other firewalls"),
        settings_from=_settings_from(top["settings_from"], _other_firewalls(top["other_firewalls"])),
        routing=_routing(top["routing"], ports, vpn, interfaces),
        guest_portal=_guest_portal(top["guest_portal"], addresses, network_services),
        mdns_networks=_some_networks(top["mdns"], "finding devices", network_services),
    )


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"config: {key!r} appears twice in the same object")
        result[key] = value
    return result


def loads(text: str) -> Config:
    """Parse JSON text. Duplicate keys are an error instead of last-one-wins."""
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except json.JSONDecodeError as error:
        raise ConfigError(f"config: not valid JSON ({error})") from None
    except RecursionError:
        raise ConfigError("config: nested too deeply") from None
    return parse(data)
