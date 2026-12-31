"""DHCP and DNS for the inside networks, as a configuration file for dnsmasq."""
from .model import SECURE_DNS_PORT, Config

DNS_FILE = "dnsmasq.conf"
LEASES = "/var/lib/fwcore-dns/leases"
LEASE_TIME = "1h"  # a device that moves to another network notices after half of it at the latest
SCRIPT = "/usr/share/fwcore/lease-seen"
VENDORS = "/var/lib/fwcore-dns/vendors"


def render(config: Config) -> dict[str, str]:
    """Return {file name: content}, or nothing when no port offers DHCP or DNS."""
    if not config.network_services:
        return {}
    lines = [
        "# Written by the firewall. Change it on the web page; edits here are lost.",
        # Listen on these ports only. They may appear, or get their address, later.
        "bind-dynamic",
        # The DNS filter passes on what it does not block. Nobody else needs an answer on the machine itself.
        *([] if config.dns_filter or config.activity else ["except-interface=lo"]),
        *(f"interface={name}" for name in sorted(config.network_services)),
        "no-hosts",
        # Names without a dot, private addresses and our own domain are never asked on the internet.
        "domain-needed",
        "bogus-priv",
        "domain=lan",
        "local=/lan/",
        "cache-size=2000",
    ]
    if not any(server.is_private for server in config.dns_servers):
        # A site on the internet must not lead a browser to a device in our networks ("DNS rebinding"). A DNS server that
        # the admin chose inside may name such devices. Plex uses these answers on purpose.
        lines += ["stop-dns-rebind", "rebind-domain-ok=/plex.direct/"]
    if config.secure_dns:
        lines += ["no-resolv", f"server=127.0.0.1#{SECURE_DNS_PORT}"]
    elif config.dns_servers:
        lines += ["no-resolv", *(f"server={server}" for server in config.dns_servers)]
    else:
        lines.append("resolv-file=/run/systemd/resolve/resolv.conf")  # what the internet side gave to Ubuntu
    ranges = [s for _, s in sorted(config.network_services.items()) if s.first]
    if ranges:
        lines += [
            "dhcp-authoritative",
            f"dhcp-leasefile={LEASES}",
            # Notes what kind of system a device says it has, such as MSFT 5.0.
            f"dhcp-script={SCRIPT}",
            "script-on-renewal",
            # Browsers ask for "wpad" to find a proxy, so no device may take that name.
            "dhcp-name-match=set:no-name,wpad",
            "dhcp-ignore-names=tag:no-name",
            *(f"dhcp-range={s.first},{s.last},{s.address.netmask},{LEASE_TIME}" for s in ranges),
            *(f"dhcp-host={r.mac},{r.address},{r.name}" for r in config.reservations),
        ]
    return {DNS_FILE: "\n".join(lines) + "\n"}
