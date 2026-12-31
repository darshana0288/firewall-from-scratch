"""DHCP and DNS for the inside networks, as a configuration file for dnsmasq."""
from .model import SECURE_DNS_PORT, Config

DNS_FILE = "dnsmasq.conf"
LEASES = "/var/lib/fwcore-dns/leases"
LEASE_TIME = "1h"  # a device that moves to another network notices after half of it at the latest
ROOT_KEYS = ("20326,8,2,E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D", "38696,8,2,683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")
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
    for entry in config.dns_names:
        names = [entry.name] if "." in entry.name else [entry.name, f"{entry.name}.lan"]
        lines += [f"local=/{name}/" for name in names if "." in name and not name.endswith(".lan")]  # or the internet would answer for IPv6
        lines += [f"address=/{name}/{entry.address}" for name in names] if entry.everything else [f"host-record={','.join(names)},{entry.address}"]
    if config.dnssec:
        # The keys of the root zone (KSK-2017 and KSK-2024), from https://data.iana.org/root-anchors/
        lines += ["dnssec", *(f"trust-anchor=.,{key}" for key in ROOT_KEYS)]
    if config.secure_dns:
        lines += ["no-resolv", f"server=127.0.0.1#{SECURE_DNS_PORT}"]
    elif config.dns_servers:
        lines += ["no-resolv", *(f"server={server}" for server in config.dns_servers)]
    else:
        lines.append("resolv-file=/run/systemd/resolve/resolv.conf")  # what the internet side gave to Ubuntu
    shares = {entry.port: entry.shared for entry in config.pair.addresses if entry.port in config.network_services} if config.pair else {}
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
            *(line for name, shared in shares.items() for line in (f"dhcp-option=tag:{name},option:router,{shared}", f"dhcp-option=tag:{name},option:dns-server,{shared}")),
            *(f"dhcp-option=tag:{name},option:ntp-server,{shares.get(name, '0.0.0.0')}" for name in config.time_networks),  # this means the firewall itself
            *(f"dhcp-host={r.mac},{r.address},{r.name}" for r in config.reservations),
        ]
    return {DNS_FILE: "\n".join(lines) + "\n"}
