"""Addresses of the network ports, as files for systemd-networkd.

Netplan writes files for systemd-networkd too, but it adds up the addresses
from all of its files, so a Netplan file cannot replace an address set in
another one. Our files sort before Netplan's, and networkd uses only the first
file that matches a port. Removing ours brings back the settings from Ubuntu.

A VLAN is an extra interface on a port. It has a file that creates it, and the
file of its port must name it. The VPN is an extra interface too.
"""
import base64

from . import ike, ipsec, ipv6, nat64, ovpnsites
from .compiler import SERVICE_MARK as SERVICE_FIRST_MARK
from .compiler import service_marks
from .model import IKE_INTERFACE, IPSEC_INTERFACE, VPN_INTERFACE, Config

PREFIX, SUFFIX, DEVICE = "05-fwcore-", ".network", ".netdev"
VPN_KEY = "/etc/fwcore/vpn.key"  # the private key stays out of versions and backups
SERVICE_FIRST, SERVICE_TABLE = 870, 1000  # the priority of the routing rules, and the tables with the way to each service
_NOTE = "# Written by the firewall. Change it on the web page; edits here are lost."
VPN_FILE = f"{PREFIX}{VPN_INTERFACE}{DEVICE}"


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} for the ports whose address is set here."""
    files = {}
    for name, item in sorted(config.interface_addresses.items()):
        wan = config.interfaces.get(name) == "WAN"
        metric = 200 if config.failover and name == config.failover[1] else 100  # the lowest is used
        lines = [_NOTE, "[Match]", f"Name={name}", ""]
        if not wan:
            lines += ["[Link]", "RequiredForOnline=no", ""]
        if item.user:  # the port only carries the connection; its address belongs to another interface
            lines += ["[Link]", "RequiredForOnline=carrier", "", "[Network]", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "DHCP=no", *(f"VLAN={vlan.interface}" for vlan in config.vlans if vlan.port == name)]
            files[f"{PREFIX}{name}{SUFFIX}"] = "\n".join(lines) + "\n"
            continue
        six = config.ipv6 if config.ipv6 and name in (config.ipv6.port, *ipv6.networks(config)) else None
        asks = bool(six and name == six.port and not six.address)
        lines += ["[Network]", f"LinkLocalAddressing={'ipv6' if six else 'no'}", f"IPv6AcceptRA={'yes' if asks else 'no'}"]
        lines += [f"VLAN={vlan.interface}" for vlan in config.vlans if vlan.port == name]
        if item.address is None:
            # Only the internet side may set the default route and the DNS servers.
            lines += [*_ipv6(six, name), f"DHCP={'yes' if asks else 'ipv4'}", *_ipv6_parts(six, name), "", "[DHCPv4]", f"RouteMetric={metric}", "UseMTU=yes"]
            lines += [] if wan else ["UseGateway=no", "UseRoutes=no", "UseDNS=no"]
            for entry in config.one_to_one:
                lines += ["", "[Address]", f"Address={entry.public}/32"] if entry.port == name else []
        else:
            # Without a cable the port keeps its address, so nothing that uses it fails.
            lines += [*_ipv6(six, name), f"DHCP={'ipv6' if asks else 'no'}", "ConfigureWithoutCarrier=yes", f"Address={item.address}"]
            lines += [f"Address={decoy.address}/32" for decoy in config.decoys if decoy.interface == name]
            lines += [f"Address={entry.public}/32" for entry in config.one_to_one if entry.port == name]
            lines += [f"Gateway={item.gateway}"] if item.gateway and not config.failover else []
            lines += [f"DNS={server}" for server in item.dns]
            lines += ["", "[Route]", f"Gateway={item.gateway}", f"Metric={metric}"] if item.gateway and config.failover else []
            lines += _ipv6_parts(six, name, next((way for way in nat64.ways(config) if way.network == name), None))
            for route in config.routes:
                if route.interface == name:
                    lines += ["", "[Route]", f"Destination={route.destination}", f"Gateway={route.gateway}"]
        files[f"{PREFIX}{name}{SUFFIX}"] = "\n".join(lines) + "\n"
    for group in config.port_groups:
        name, bond = group.interface, group.kind != "switch"
        if bond:
            how = "Mode=802.3ad\nLACPTransmitRate=fast\nTransmitHashPolicy=layer3+4\n" if group.kind == "lacp" else "Mode=active-backup\n"
            files[f"{PREFIX}{name}{DEVICE}"] = f"{_NOTE}\n[NetDev]\nName={name}\nKind=bond\n\n[Bond]\n{how}MIIMonitorSec=100ms\n"
        else:  # with STP, a cable that makes a circle does not stop the network
            files[f"{PREFIX}{name}{DEVICE}"] = f"{_NOTE}\n[NetDev]\nName={name}\nKind=bridge\n\n[Bridge]\nSTP=yes\nForwardDelaySec=4\nMaxAgeSec=6\nHelloTimeSec=2\n"
        if name not in config.interface_addresses:
            files[f"{PREFIX}{name}{SUFFIX}"] = f"{_NOTE}\n[Match]\nName={name}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\n"
        for port in group.ports:
            files[f"{PREFIX}{port}{SUFFIX}"] = (f"{_NOTE}\n[Match]\nName={port}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\n{'Bond' if bond else 'Bridge'}={name}\n"
                                                + ("\n[Bridge]\nIsolated=yes\n" if group.apart else "\n[Bridge]\nIsolated=no\n" if not bond else ""))
    for vlan in config.vlans:
        name = vlan.interface
        files[f"{PREFIX}{name}{DEVICE}"] = f"{_NOTE}\n[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={vlan.number}\n"
        if name not in config.interface_addresses:
            files[f"{PREFIX}{name}{SUFFIX}"] = f"{_NOTE}\n[Match]\nName={name}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\n"
    if config.vpn:
        lines = [_NOTE, "[NetDev]", f"Name={VPN_INTERFACE}", "Kind=wireguard", "", "[WireGuard]", f"PrivateKeyFile={VPN_KEY}", f"ListenPort={config.vpn.port}"]
        for device in config.vpn.devices:
            # A device can only use its own address inside the VPN.
            lines += ["", "[WireGuardPeer]", f"PublicKey={device.public_key}", f"AllowedIPs={device.address}/32"]
        for site in config.vpn.sites:
            lines += ["", "[WireGuardPeer]", f"PublicKey={site.public_key}", f"AllowedIPs={','.join([*map(str, site.networks), *([f'{site.address}/32'] if site.address else [])])}"]
            lines += [f"Endpoint={site.endpoint}", "PersistentKeepalive=25"] if site.endpoint else []
        files[VPN_FILE] = "\n".join(lines) + "\n"
        files[f"{PREFIX}{VPN_INTERFACE}{SUFFIX}"] = (
            f"{_NOTE}\n[Match]\nName={VPN_INTERFACE}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nAddress={config.vpn.address}\n"
            + "".join(f"\n[Route]\nDestination={network}\nScope=link\n" for site in config.vpn.sites for network in site.networks))
    if config.ipsec_sites:
        files[f"{PREFIX}{IPSEC_INTERFACE}{DEVICE}"] = f"{_NOTE}\n{ipsec.netdev()}"
        files[f"{PREFIX}{IPSEC_INTERFACE}{SUFFIX}"] = (f"{_NOTE}\n[Match]\nName={IPSEC_INTERFACE}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nIPv4ReversePathFilter=loose\n"
                                                      + "".join(f"\n[Route]\nDestination={network}\nScope=link\n" for site in config.ipsec_sites for network in site.networks))
    for site in config.openvpn_sites:
        files[f"{PREFIX}{site.interface}{DEVICE}"] = f"{_NOTE}\n{ovpnsites.netdev(site)}"
        files[f"{PREFIX}{site.interface}{SUFFIX}"] = f"{_NOTE}\n{ovpnsites.network(site)}"
    for name, (netdev, network) in nat64.files(config).items():
        files[f"{PREFIX}{name}{DEVICE}"], files[f"{PREFIX}{name}{SUFFIX}"] = f"{_NOTE}\n{netdev}", f"{_NOTE}\n{network}"
    if config.ike:
        files[f"{PREFIX}{IKE_INTERFACE}{DEVICE}"] = f"{_NOTE}\n{ike.netdev()}"
        files[f"{PREFIX}{IKE_INTERFACE}{SUFFIX}"] = f"{_NOTE}\n[Match]\nName={IKE_INTERFACE}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\nAddress={config.ike.address}\n"
    marks = service_marks(config)
    for service in config.vpn_services:
        name, mark = service.interface, marks[service.interface]
        key = key_file(service.key)
        lines = [_NOTE, "[NetDev]", f"Name={name}", "Kind=wireguard", "", "[WireGuard]", f"PrivateKeyFile={key}", "", "[WireGuardPeer]", f"PublicKey={service.public_key}",
                 *([f"PresharedKeyFile={key}.psk"] if service.preshared else []), "AllowedIPs=0.0.0.0/0", f"Endpoint={service.server}:{service.port}", "PersistentKeepalive=25"]
        files[f"{PREFIX}{name}{DEVICE}"] = "\n".join(lines) + "\n"
        # Answers from the whole internet come in here, though the main way there is another port. Our own networks go first.
        files[f"{PREFIX}{name}{SUFFIX}"] = "\n".join([
            _NOTE, "[Match]", f"Name={name}", "", "[Link]", "RequiredForOnline=no", "", "[Network]", "LinkLocalAddressing=no", "DHCP=no", "IPv4ReversePathFilter=loose", f"Address={service.address.ip}/32", "",
            "[Route]", "Destination=0.0.0.0/0", "Scope=link", f"Table={SERVICE_TABLE + mark}", "",
            "[RoutingPolicyRule]", f"Priority={SERVICE_FIRST + 2 * (mark - SERVICE_FIRST_MARK)}", f"FirewallMark={mark}/0xff", "Table=main", "SuppressPrefixLength=0", "",
            "[RoutingPolicyRule]", f"Priority={SERVICE_FIRST + 2 * (mark - SERVICE_FIRST_MARK) + 1}", f"FirewallMark={mark}/0xff", f"Table={SERVICE_TABLE + mark}"]) + "\n"
    return files


def _ipv6(six, name: str) -> list[str]:
    """Lines for the part [Network] of a port with IPv6."""
    if six is None:
        return []
    if name == six.port:
        return [f"Address={six.address}", f"Gateway={six.gateway}"] if six.address else []
    return ["IPv6SendRA=yes", f"Address={six.network(name)[1]}/64" if six.prefix else "DHCPPrefixDelegation=yes"]


def _ipv6_parts(six, name: str, way=None) -> list[str]:
    """The parts after it. Devices ask our IPv4 address for names, so nobody is told another DNS server, unless some have no IPv4."""
    if six is None or name == six.port and six.address:
        return []
    if name == six.port:
        # Some providers do not say in their announcement that they have a network for us, so always ask.
        return ["", "[IPv6AcceptRA]", "UseDNS=no", "UseDomains=no", "DHCPv6Client=always", "", "[DHCPv6]", "PrefixDelegationHint=::/56", "WithoutRA=solicit", "UseDNS=no", "UseNTP=no", "UseHostname=no"]
    lines = ["", "[IPv6SendRA]", *(["EmitDNS=yes", "DNS=_link_local"] if way else ["EmitDNS=no"]), "EmitDomains=no"]
    lines += ["", "[IPv6PREF64Prefix]", f"Prefix={way.prefix}"] if way else []
    return lines + (["", "[IPv6Prefix]", f"Prefix={six.network(name)}"] if six.prefix else ["", "[DHCPPrefixDelegation]", f"UplinkInterface={six.port}", "Announce=yes"])


def key_file(public_key: str) -> str:
    """Where the private key for this public one is. It stays out of versions and backups too."""
    return f"/etc/fwcore/vpn-{base64.b64decode(public_key).hex()}.key"


def created(files) -> set[str]:
    """The names of the VLANs and the VPN that these files create."""
    return {name[len(PREFIX):-len(DEVICE)] for name in files if name.endswith(DEVICE)}


def fixed(config: Config) -> dict[str, str]:
    """Return {port: address with network size} for the fixed addresses."""
    found = {name: str(item.address) for name, item in config.interface_addresses.items() if item.address}
    return {**found, VPN_INTERFACE: str(config.vpn.address)} if config.vpn else found
