"""Addresses of the network ports, as files for systemd-networkd.

Netplan writes files for systemd-networkd too, but it adds up the addresses
from all of its files, so a Netplan file cannot replace an address set in
another one. Our files sort before Netplan's, and networkd uses only the first
file that matches a port. Removing ours brings back the settings from Ubuntu.

A VLAN is an extra interface on a port. It has a file that creates it, and the
file of its port must name it.
"""
from .model import Config

PREFIX, SUFFIX, DEVICE = "05-fwcore-", ".network", ".netdev"
_NOTE = "# Written by the firewall. Change it on the web page; edits here are lost."


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} for the ports whose address is set here."""
    files = {}
    for name, item in sorted(config.interface_addresses.items()):
        wan = config.interfaces.get(name) == "WAN"
        lines = [_NOTE, "[Match]", f"Name={name}", ""]
        if not wan:
            lines += ["[Link]", "RequiredForOnline=no", ""]
        lines += ["[Network]", "LinkLocalAddressing=no", "IPv6AcceptRA=no"]
        lines += [f"VLAN={vlan.interface}" for vlan in config.vlans if vlan.port == name]
        if item.address is None:
            # Only the internet side may set the default route and the DNS servers.
            lines += ["DHCP=ipv4", "", "[DHCPv4]", "RouteMetric=100", "UseMTU=yes"]
            lines += [] if wan else ["UseGateway=no", "UseRoutes=no", "UseDNS=no"]
        else:
            # Without a cable the port keeps its address, so nothing that uses it fails.
            lines += ["DHCP=no", "ConfigureWithoutCarrier=yes", f"Address={item.address}"]
            lines += [f"Gateway={item.gateway}"] if item.gateway else []
            lines += [f"DNS={server}" for server in item.dns]
        files[f"{PREFIX}{name}{SUFFIX}"] = "\n".join(lines) + "\n"
    for vlan in config.vlans:
        name = vlan.interface
        files[f"{PREFIX}{name}{DEVICE}"] = f"{_NOTE}\n[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={vlan.number}\n"
        if name not in config.interface_addresses:
            files[f"{PREFIX}{name}{SUFFIX}"] = f"{_NOTE}\n[Match]\nName={name}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\n"
    return files


def vlans(files) -> set[str]:
    """The names of the VLANs that these files create."""
    return {name[len(PREFIX):-len(DEVICE)] for name in files if name.endswith(DEVICE)}


def fixed(config: Config) -> dict[str, str]:
    """Return {port: address with network size} for the fixed addresses."""
    return {name: str(item.address) for name, item in config.interface_addresses.items() if item.address}
