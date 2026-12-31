"""Compile a Config into one nftables script that replaces our table atomically."""
import ipaddress
import itertools
from dataclasses import dataclass, field

from . import ipv6, nat64
from .model import FILTER_PORT, NAT64_INTERFACE, NAT64_PORT, INSPECT_QUEUE, CONNECTIONS_PORT, MAX_IP, PAGE_ADDRESS, PAGE_PORT, PAGE_TLS_PORT, PAIR_PORT, PORTAL_PORT, SITES_PORT, SITES_TLS_PORT, PPPOE_INTERFACE, IPSEC_INTERFACE, IKE_INTERFACE, OPENVPN_INTERFACE, VPN_INTERFACES, OPENVPN_PORT, VLAN_PORT, VPN_INTERFACE, WATCH_PORT, Config, Guest, PortForward, Range, Rule, Service, Template, merge
from .schedule import is_on

TABLE = "fwcore"
_LOG_LIMIT = "limit rate 10/second burst 20 packets"
# Public DNS servers that also answer over HTTPS. A device could use them to go around the DNS filter.
_PUBLIC_DNS = ("1.0.0.1-1.0.0.3", "1.1.1.1-1.1.1.3", "8.8.4.4", "8.8.8.8", "9.9.9.9-9.9.9.12", "94.140.14.14-94.140.14.15",
               "94.140.15.15-94.140.15.16", "149.112.112.9-149.112.112.12", "149.112.112.112", "208.67.220.220", "208.67.222.222")
_PUBLIC_DNS6 = ("2001:4860:4860::64", "2001:4860:4860::6464", "2001:4860:4860::8844", "2001:4860:4860::8888", "2606:4700:4700::64", "2606:4700:4700::6400",
                "2606:4700:4700::1001-2606:4700:4700::1003", "2606:4700:4700::1111-2606:4700:4700::1113", "2620:119:35::35", "2620:119:53::53",
                "2620:fe::9-2620:fe::12", "2620:fe::fe", "2620:fe::fe:9-2620:fe::fe:12", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff")
_VERDICTS = {
    "allow": "accept",
    "deny": "drop",
    "reject": "reject with icmpx type admin-prohibited",
}
INSPECT_BYTES = 2_000_000  # of each connection, in both directions together


def _ip(value: int) -> str:
    return str(ipaddress.IPv4Address(value))


def _elements(ranges: tuple[Range, ...], show=str) -> str:
    return ", ".join(show(a) if a == b else f"{show(a)}-{show(b)}" for a, b in ranges)


def _match_ip(field: str, ranges: tuple[Range, ...]) -> list[str]:
    if not ranges or ranges == ((0, MAX_IP),):
        return []
    return [f"ip {field} {{ {_elements(ranges, _ip)} }}"]


def _match_source(ranges: tuple[Range, ...], macs: tuple[str, ...]) -> list[list[str]]:
    """One match for each kind of address. Any one of them is enough, so each needs a rule of its own."""
    if not macs:
        return [_match_ip("saddr", ranges)]
    return [[f"ether saddr {{ {', '.join(macs)} }}"], *([_match_ip("saddr", ranges)] if ranges else [])]


def _sides(config: Config, rule: Rule) -> tuple[list[list[str]], list[list[str]]]:
    """The matches for the source and for the destination of a rule. Any one of each is enough."""
    numbers = {entry.name: number for number, entry in enumerate(config.address_lists)}
    source = [[f"ip saddr @list_{numbers[name]}"] for name in rule.source_lists]
    destination = [[f"ip daddr @list_{numbers[name]}"] for name in rule.destination_lists]
    if rule.source or rule.source_macs or not source:
        source = _match_source(rule.source, rule.source_macs) + source
    if rule.destination or not destination:
        destination = [_match_ip("daddr", rule.destination), *destination]
    return source, destination


def _match_service(service: Service | None) -> list[str]:
    if service is None:
        return []
    if service.protocol == "icmp":
        return ["ip protocol icmp"]
    return [f"{service.protocol} dport {{ {_elements(service.ports)} }}"]


def _names(interfaces: list[str]) -> str:
    return "{ " + ", ".join(f'"{name}"' for name in interfaces) + " }"


def _emit(match: list[str], verdict: str, comment: str, log: str | None) -> list[str]:
    base = " ".join(match)
    lines = []
    if log:
        # Logging is its own rule so the rate limit never changes the verdict.
        lines.append(f'{base} {_LOG_LIMIT} log prefix "{TABLE} {log}: "'.strip())
    lines.append(f'{base} counter {verdict} comment "{comment}"'.strip())
    return lines


def _filter_rule(config: Config, rule: Rule) -> list[str]:
    inside, outside = config.rule_ports(rule)
    if not rule.enabled or not inside or not outside:
        return []
    lines = []
    for service, source, destination in itertools.product(rule.services or (None,), *_sides(config, rule)):
        match = [
            f"iifname {_names(inside)} oifname {_names(outside)}",
            *source,
            *destination,
            *_match_service(service),
        ]
        log = f"{rule.action} {rule.name}" if rule.log or config.blocked and rule.action != "allow" else None
        lines += _emit(match, _VERDICTS[rule.action], f"rule {rule.name}", log)
    return lines


def _forward_accept(config: Config, forward: PortForward) -> list[str]:
    wan = config.zone_interfaces("WAN")
    inside = config.zone_interfaces(forward.to_zone)
    if not wan or not inside:
        return []
    # "ct status dnat" keeps the inside address unreachable when it is
    # contacted directly instead of through the forwarded port.
    match = [
        f"iifname {_names(wan)} oifname {_names(inside)} ct status dnat",
        f"ip daddr {_ip(forward.to_address)} {forward.protocol} dport {forward.to_port}",
    ]
    log = f"allow {forward.name}" if forward.log else None
    return _emit(match, "accept", f"forward {forward.name}", log)


def _vpn_names(config: Config) -> str:
    """Where the devices of the VPN come in: WireGuard, OpenVPN and IKEv2 when they are on. All tie each key to its address."""
    names = [VPN_INTERFACE, *([OPENVPN_INTERFACE] if config.openvpn else []), *([IKE_INTERFACE] if config.ike else [])]
    return f'{{ {", ".join(f"{chr(34)}{name}{chr(34)}" for name in names)} }}' if names[1:] else f'"{VPN_INTERFACE}"'


def _vpn_access(config: Config, access) -> list[str]:
    """What the users of a VPN user group reach. WireGuard ties each key to its address, so the address says who it is."""
    if not config.zone_interfaces("VPN"):
        return []
    who, lines = f'iifname {_vpn_names(config)} ip saddr {{ {_elements(access.source, _ip)} }}', []
    inside = [name for zone in ("LAN", "DMZ", "MGMT") for name in config.zone_interfaces(zone)]
    for service in access.services or (None,):
        if access.networks:
            lines += _emit([f"{who} oifname {_names(list(access.networks))}", *_match_service(service)], "accept", f"vpn group {access.name}", None)
        if access.destination and inside:
            lines += _emit([f"{who} oifname {_names(inside)}", *_match_ip("daddr", access.destination), *_match_service(service)], "accept", f"vpn group {access.name}", None)
    if access.internet and config.zone_interfaces("WAN"):
        lines += _emit([f'{who} oifname {_names(config.zone_interfaces("WAN"))}'], "accept", f"vpn group {access.name}", None)
    return lines


def _vpn_site(site, device: str = VPN_INTERFACE) -> list[str]:
    """The way between our networks and the ones behind another router. WireGuard lets it use only the addresses of its networks."""
    if not site.ours:
        return []
    there, ours, comment, lines = f"{{ {', '.join(str(network) for network in site.networks)} }}", _names(list(site.ours)), f"vpn site {site.name}", []
    if site.start != "there":
        lines += _emit([f'iifname {ours} oifname "{device}" ip daddr {there}'], "accept", comment, None)
    for service in (site.services or (None,)) if site.start != "here" else ():
        lines += _emit([f'iifname "{device}" ip saddr {there} oifname {ours}', *_match_service(service)], "accept", comment, None)
    return lines


def _guest(config: Config, guest: Guest) -> tuple[list[str], list[str]]:
    """Rules for a guest network: to the firewall itself, and through it."""
    inside = config.zone_interfaces(guest.zone)
    if not inside:
        return [], []
    source = f"iifname {_names(inside)} ip saddr {{ {_elements((guest.addresses,), _ip)} }}"
    comment = f"guest {guest.name}"
    through = []
    wan = config.zone_interfaces("WAN")
    if wan:
        through += _emit([f"{source} oifname {_names(wan)}"], "accept", comment, None)
    through += _emit([source], "drop", comment, "deny *guest" if config.blocked else None)
    return _emit([source], "drop", comment, None), through


def _filtered(config: Config) -> list[str]:
    """What matches the devices whose DNS lookups go through the filter. Any one of these is enough."""
    chosen = config.dns_filter
    skip = f" ip saddr != {{ {_elements(chosen.skip, _ip)} }}" if chosen.skip else ""
    if not chosen.skip_macs:
        return [f"iifname {_names(list(chosen.networks))}{skip}"]
    # The VPN has no hardware addresses, and nothing there would match a rule that asks for one.
    cable = [name for name in chosen.networks if name not in VPN_INTERFACES and not name.startswith(NAT64_INTERFACE)]
    found = [f"iifname {_names(cable)}{skip} ether saddr != {{ {', '.join(chosen.skip_macs)} }}"] if cable else []
    return found + ([f'iifname {_names([name for name in chosen.networks if name not in cable])}{skip}'] if len(cable) < len(chosen.networks) else [])


def _interrupted(config: Config) -> list[str]:
    """What matches the devices whose DNS lookups Friction Mode needs, because it is for some sites only. Any one of these is enough."""
    ranges = merge(entry for item in config.interrupted for entry in item.addresses)
    macs = tuple(sorted({mac for item in config.interrupted for mac in item.macs}))
    if not ranges and not macs:
        return []
    inside = f"iifname {_names(sorted(config.network_services))}"
    return [" ".join([inside, *match]) for match in _match_source(ranges, macs)]


def _to_page(config: Config, now, port: int, page_port: int) -> list[str]:
    """What a visit to port 80 or 443 goes through, to find those that the chain "forward" would block. The same order as there."""
    wan = config.zone_interfaces("WAN")

    def out(names):
        return f"fib daddr oifname {_names(names)}"

    def page(match, log):
        # PAGE=1 tells the reader of the log that this was on its way to somewhere else.
        return [line.replace(': "', ': PAGE=1 "') for line in _emit([*match, f"tcp dport {port}"], f"redirect to :{page_port}", "block page", log)]

    macs = [f"ether saddr {{ {', '.join(config.isolated_macs)} }} return"] if config.isolated_macs else []
    lines = ["fib daddr type local return", "ip saddr @isolated return", *macs, "ip daddr @isolated return"]
    if config.countries and config.countries.codes and config.countries.outgoing and wan:
        lines += page([f"{out(wan)} ip daddr @countries"], "deny *country")
    for guest in config.guests:
        zone = config.zone_interfaces(guest.zone)
        if zone:
            source = f"iifname {_names(zone)} ip saddr {{ {_elements((guest.addresses,), _ip)} }}"
            lines += [f"{source} {out(wan)} return"] if wan else []
            lines += page([source], "deny *guest" if config.blocked else None)
    for rule in config.rules:
        zone, to = config.rule_ports(rule)
        if not rule.enabled or not zone or not to or rule.src_zone == "WAN" or now is not None and rule.schedule and not is_on(rule.schedule, now):
            continue
        if rule.services and not any(service.protocol == "tcp" and any(low <= port <= high for low, high in service.ports) for service in rule.services):
            continue
        for source, destination in itertools.product(*_sides(config, rule)):
            match = [f"iifname {_names(zone)} {out(to)}", *source, *destination]
            if rule.action == "allow":
                lines.append(" ".join([*match, "return"]))
            else:
                lines += page(match, f"{rule.action} {rule.name}" if rule.log or config.blocked else None)
    return lines + page([], "deny *default")


def wan_marks(config: Config) -> dict[str, int]:
    """The mark for the traffic of each internet port that something was sent to by choice, or came from."""
    return {port: number for number, port in enumerate(sorted(config.failover or ()), 1) if config.share or config.port_forwards or config.one_to_one or any(choice.port == port for choice in config.wan_choices)}


SERVICE_MARK = 16  # and the ones after it, for traffic that goes through a VPN service; the lower ones are for internet ports


def service_marks(config: Config) -> dict[str, int]:
    """The mark for the traffic of each VPN service, by its interface. It is also the number of a table with the way there."""
    return {service.interface: SERVICE_MARK + number for number, service in enumerate(config.vpn_services)}


def _assigned(config: Config) -> list[tuple[int, Template, list[str]]]:
    """(number, template, match for what a device sends), from the most exact choice to the widest. The first match counts."""
    numbered = list(enumerate(config.templates))
    found = [(number, template, match) for devices in ("singles", "groups") for number, template in numbered if any(getattr(template, devices)) for match in _match_source(*getattr(template, devices))]
    return found + [(number, template, [f"iifname {_names(list(template.networks))}"]) for number, template in numbered if template.networks]


# What the usual VPNs use. WireGuard can use any port, but its first packet always looks the same.
_VPN_TRAFFIC = ("udp dport { 500, 1194, 1701, 4500, 51820 }", "tcp dport { 1194, 1701, 1723 }", "ip protocol { gre, esp, ah }", "udp length 156 @th,64,32 0x01000000")


def _rate(speed: float) -> str:
    # The kernel adds the amount of one second to the burst. The rest is for a slow limit, because a packet here can be 64 KB: the kernel joins small ones.
    return f"limit rate over {round(speed * 125_000)} bytes/second burst 100000 bytes"


def _memory(name: str, keep: str) -> list[str]:
    return [f"\tset {name} {{", "\t\ttype ipv4_addr", "\t\tsize 4096", "\t\tflags dynamic,timeout", f"\t\ttimeout {keep}", "\t}"]


def _speed(name: str, speed: float | None, device: str, together: bool, comment: str) -> tuple[list[str], list[str]]:
    """(sets, rules) that drop what comes too fast. device is the field with its address."""
    if not speed:
        return [], []
    rate = _rate(speed) if together else f"update @{name}_speed {{ {device} {_rate(speed)} }}"
    return [] if together else _memory(f"{name}_speed", "5m"), [f'{rate} counter drop comment "{comment}"']


def _templates(config: Config) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """(sets and chains, rules for traffic, for lookups, for the choice of a VPN service, for its answers) of the network templates."""
    wan, inside = config.zone_interfaces("WAN"), [name for zone in ("LAN", "DMZ", "MGMT", "VPN") for name in config.zone_interfaces(zone)]
    if not config.templates or not wan or not inside:
        return [], [], [], [], []
    parts, who, names, through = [], [], [], []
    out, back, ports = f"oifname {_names(wan)}", f"iifname {_names(wan)}", {template.name: port for port, template in config.filtering}
    marks = service_marks(config)
    for number, template in enumerate(config.templates):
        name, comment, up = f"template_{number}", f"template {template.name}", []
        if template.service:
            # If the VPN is not there, its traffic must not go out in the open.
            up.append(f'oifname != "{template.service.interface}" counter {_VERDICTS["reject"]} comment "only through the vpn, {comment}"')
        if template.filters:
            refuse = f'counter {_VERDICTS["reject"]} comment "encrypted dns, {comment}"'
            note = f'{_LOG_LIMIT} log prefix "{TABLE} reject *dns: "' if config.blocked else None
            for match in ("meta l4proto { tcp, udp } th dport 853", f"ip daddr {{ {', '.join(_PUBLIC_DNS)} }} meta l4proto {{ tcp, udp }} th dport 443"):
                up += [f"{match} {end}" for end in (note, refuse) if end]
        if template.vpn != "allow":
            other = f"ip daddr != {{ {_elements(template.vpn_servers, _ip)} }} " if template.vpn == "only" else ""
            for match in _VPN_TRAFFIC:
                up += [f"{other}{match} {end}" for end in (f'{_LOG_LIMIT} log prefix "{TABLE} reject *vpn: "' if config.blocked else None, f'counter drop comment "vpn, {comment}"') if end]
        sets, rate = _speed(f"{name}_up", template.up, "ip saddr", template.together, comment)
        down_sets, down = _speed(f"{name}_down", template.down, "ip daddr", template.together, comment)
        if template.down and (template.singles[1] or template.groups[1]):
            down_sets += _memory(f"{name}_devices", "1h")
        parts += [*sets, *down_sets, *_chain(name, "", [*(f"{out} {line}" for line in [*up, *rate]), *(f"{back} {line}" for line in down)])]
    for number, template, match in _assigned(config):
        first, kind = match[0] if match else "", " ".join(match)
        port = ports.get(template.name)
        names.append(f'{kind} meta l4proto {{ tcp, udp }} counter redirect to :{port} comment "dns filter, template {template.name}"' if port else f"{kind} return")
        through.append(f'{kind} ct mark set {marks[template.service.interface]}' if template.service else f"{kind} return")
        if first.startswith("ether") and template.down:
            # What comes back does not show the hardware address, so remember which IP address it uses.
            who += [f"{out} {kind} update @template_{number}_devices {{ ip saddr }}", f"{back} ip daddr @template_{number}_devices goto template_{number}"]
        elif not first.startswith("ether"):
            who.append(f"{back} {kind.replace('iifname', 'oifname', 1) if first.startswith('iifname') else kind.replace('saddr', 'daddr', 1)} goto template_{number}")
        who.append(f"{out} {kind} goto template_{number}")
    parts += _chain("templates", "", who)
    lookups = []
    if ports:
        parts += _chain("template_names", "", names)
        lookups = [f"iifname {_names(sorted(config.network_services))} meta l4proto {{ tcp, udp }} th dport 53 jump template_names"]
    steer = []
    if any(template.service for template in config.templates):
        parts += _chain("template_vpn", "", through)
        steer = [f"iifname {_names(inside)} ct state new ct mark 0 jump template_vpn"]
    clamp = [f"{way} {_names(sorted(marks))} tcp flags syn tcp option maxseg size set rt mtu" for way in ("oifname", "iifname")] if steer else []
    return parts, ["jump templates"], lookups, steer, clamp


def _choose_wan(config: Config, first: list[str]) -> list[str]:
    """Mark connections to the internet. The mark leads to a table with another default route, which fwcore-helper looks after."""
    marks = wan_marks(config)
    inside = [name for zone in ("LAN", "DMZ", "MGMT", "VPN") for name in config.zone_interfaces(zone)]
    if not inside or not marks and not first:
        return []
    lines = [*first]
    for choice in config.wan_choices if marks else ():
        for service, source in itertools.product(choice.services or (None,), _match_source(choice.source, choice.source_macs)):
            match = [f"iifname {_names(inside)} ct state new ct mark 0", *source, *_match_ip("daddr", choice.destination), *_match_service(service)]
            lines.append(" ".join([*match, f'counter ct mark set {marks[choice.port]} comment "internet choice {choice.name}"']))
    if config.share:
        # The same device and server always get the same way, or a bank would see two addresses.
        backup = marks[config.failover[1]]
        lines.append(f'iifname {_names(inside)} ct state new ct mark 0 ct mark set jhash ip saddr . ip daddr mod 100 map {{ 0-{config.share - 1} : {backup}, {config.share}-99 : {marks[config.failover[0]]} }}')
    # Later packets of a connection follow the first one. What comes back finds its way by itself.
    lines.append(f"iifname {_names(inside)} ct direction original meta mark set ct mark")
    if config.port_forwards or config.one_to_one:
        # Who comes in on one internet port gets the answer from the same one.
        for port, mark in marks.items():
            lines += [f'iifname "{port}" ct state new ct mark 0 ct mark set {mark}', f"iifname {_names(inside)} ct direction reply ct mark {mark} meta mark set ct mark"]
    return lines


def _chain(name: str, hook: str, lines: list[str]) -> list[str]:
    return [f"\tchain {name} {{", *([f"\t\t{hook}"] if hook else []), *(f"\t\t{line}" for line in lines), "\t}"]


def rules_on(config: Config, now) -> tuple[str, ...]:
    """The names of the rules and speed limits with a schedule that are on at this local time."""
    return (*(rule.name for rule in config.rules if rule.enabled and rule.schedule and is_on(rule.schedule, now)),
            *(f"speed limit {limit.name}" for limit in config.limits if limit.schedule and is_on(limit.schedule, now)))


def _limit(config: Config, now) -> tuple[list[str], list[str]]:
    """(sets and chains, rules) for the speed limits. What comes too fast is dropped, and the sender slows down."""
    parts, lines, wan = [], [], config.zone_interfaces("WAN")
    for number, limit in enumerate(config.limits if wan else ()):
        if now is not None and limit.schedule and not is_on(limit.schedule, now):
            continue
        name, out, back, who = f"limit_{number}", f"oifname {_names(wan)}", f"iifname {_names(wan)}", []
        up = [" ".join([out, *match]) for match in _match_source(limit.addresses, limit.macs)] if limit.addresses or limit.macs else []
        down = [" ".join([back, *_match_ip("daddr", limit.addresses)])] if limit.addresses else []
        if limit.macs and limit.down:
            # What comes back does not show the hardware address, so remember which IP address it uses.
            parts += _memory(f"{name}_devices", "1h")
            who.append(f"{out} ether saddr {{ {', '.join(limit.macs)} }} update @{name}_devices {{ ip saddr }}")
            down.append(f"{back} ip daddr @{name}_devices")
        if limit.networks:
            up.append(f"iifname {_names(list(limit.networks))} {out}")
            down.append(f"{back} oifname {_names(list(limit.networks))}")
        for way, speed, matches, device in (("up", limit.up, up, "ip saddr"), ("down", limit.down, down, "ip daddr")):
            if speed:
                sets, rules = _speed(f"{name}_{way}", speed, device, limit.together, f"speed limit {limit.name}")
                parts += [*sets, *_chain(f"{name}_{way}", "", rules)]
                who += [f"{match} goto {name}_{way}" for match in matches]  # the first one that matches, so nothing counts twice
        parts += _chain(name, "", who)
        lines.append(f"jump {name}")
    return parts, lines


# Nobody on the internet has these (RFC 6890).
_NOT_PUBLIC = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0-255.255.255.255")


def _guard(config: Config) -> list[str]:
    """Rules against senders that cannot be on the internet."""
    wan = [name for name in config.zone_interfaces("WAN") if name not in service_marks(config)]
    if not config.wan_guard or not wan:
        return []
    lines = []
    if config.wan_guard.private:
        lines += _emit([f"iifname {_names(wan)} ip saddr {{ {', '.join(_NOT_PUBLIC)} }}"], "drop", "not an internet address", "deny *private")
    own = sorted({str(item.address.network) for name, item in config.interface_addresses.items() if item.address and config.interfaces.get(name) != "WAN"} | ({str(config.vpn.address.network), *(str(network) for site in config.vpn.sites for network in site.networks)} if config.vpn else set()) | ({str(config.openvpn.address.network)} if config.openvpn else set()) | ({str(config.ike.address.network)} if config.ike else set()) | {str(network) for site in config.ipsec_sites for network in site.networks})
    if config.wan_guard.spoofed and own:
        lines += _emit([f"iifname {_names(wan)} ip saddr {{ {', '.join(own)} }}"], "drop", "address of an inside network", "deny *spoofed")
    return lines


def _reflection(config: Config) -> tuple[list[str], list[str], list[str]]:
    """(dnat, forward, snat) for port forwards that are used from inside, with the internet address."""
    inside = [name for zone in ("LAN", "DMZ", "MGMT", "VPN") for name in config.zone_interfaces(zone)]
    if not config.nat_reflection or not config.zone_interfaces("WAN") or not inside:
        return [], [], []
    own = sorted(str(item.address.ip) for name, item in config.interface_addresses.items() if item.address and config.interfaces.get(name) != "WAN")
    others = f" ip daddr != {{ {', '.join(own)} }}" if own else ""
    dnat, forward, snat = [], [], []
    for item in config.port_forwards:
        to = config.zone_interfaces(item.to_zone)
        if not to:
            continue
        comment = f'comment "forward {item.name}, from inside"'
        dnat.append(f"iifname {_names(inside)} fib daddr type local fib daddr . iif type != local{others} {item.protocol} dport {item.port} dnat ip to {_ip(item.to_address)}:{item.to_port} {comment}")
        target = f"ct status dnat ip daddr {_ip(item.to_address)} {item.protocol} dport {item.to_port}"
        forward.append(f"iifname {_names(inside)} oifname {_names(to)} {target} counter accept {comment}")
        # In the same network the server would answer the device directly, and the device would not know it.
        snat += [f'iifname "{name}" oifname "{name}" {target} masquerade {comment}' for name in to]
    return dnat, forward, snat


def _websites(config: Config) -> tuple[list[str], list[str]]:
    """(input, dnat) for websites on servers inside. From inside, their names lead to our internet address, so that way counts too."""
    wan, inside = config.zone_interfaces("WAN"), [name for zone in ("LAN", "DMZ", "MGMT", "VPN") for name in config.zone_interfaces(zone)]
    if not config.websites or not wan:
        return [], []
    own = sorted(str(item.address.ip) for name, item in config.interface_addresses.items() if item.address and config.interfaces.get(name) != "WAN")
    others = f" ip daddr != {{ {', '.join(own)} }}" if own else ""
    dnat = []
    for port, to in ((80, SITES_PORT), (443, SITES_TLS_PORT)):
        dnat.append(f'iifname {_names(wan)} fib daddr type local meta nfproto ipv4 tcp dport {port} redirect to :{to} comment "websites"')
        if inside:
            dnat.append(f'iifname {_names(inside)} fib daddr type local fib daddr . iif type != local{others} meta nfproto ipv4 tcp dport {port} redirect to :{to} comment "websites, from inside"')
    return [f'iifname {_names([*wan, *inside])} ct status dnat tcp dport {{ {SITES_PORT}, {SITES_TLS_PORT} }} counter accept comment "websites"'], dnat


@dataclass(frozen=True)
class Six:
    """What the rules for IPv6 need and the configuration does not hold."""

    devices: frozenset[tuple[str, str]] = frozenset()  # (port, hardware address) of those that may use it
    countries: tuple[Range, ...] = ()
    lists: dict[str, tuple[Range, ...]] = field(default_factory=dict)


def _ip6(value: int) -> str:
    return str(ipaddress.IPv6Address(value))


def _set(name: str, kind: str, elements: str) -> list[str]:
    return [f"\tset {name} {{", f"\t\ttype {kind}", *(["\t\tflags interval"] if kind == "ipv6_addr" else []), *([f"\t\telements = {{ {elements} }}"] if elements else []), "\t}"]


def _ipv6(config: Config, now, six: Six) -> tuple[list[str], list[str], list[str]]:
    """(sets and chains, lines for the chain input, lines for the chain forward). From our networks to the internet, and back only what is open."""
    networks = ipv6.networks(config)
    if not networks:
        return [], [], []
    wan, inside = f'oifname "{config.ipv6.port}"', f"iifname {_names(networks)}"
    refuse = _VERDICTS["reject"]  # an answer, so that the device takes IPv4 at once
    ways = nat64.ways(config)
    known = [name for name in networks if name not in {way.network for way in ways}]
    lines, translate = ["ct state invalid counter drop"], []
    if known:
        lines.append(f'iifname {_names(known)} iifname . ether saddr != @ipv6_devices counter {refuse} comment "not known yet, or with settings of its own: IPv4 only"')
    for way in ways:
        # Here nobody needs an IPv4 address, so only hardware addresses can say who may not.
        held, more = ipv6.without(config, way.network)
        lines += [f'iifname "{way.network}" ether saddr {{ {", ".join(held)} }} counter {refuse} comment "with settings of its own: IPv4 only"'] if held else []
        into = f'iifname "{way.network}" oifname "{way.interface}"'
        translate += [f'{into} ether saddr {{ {", ".join(more)} }} counter {refuse} comment "with settings of its own: IPv4 only"'] if more else []
        translate.append(f'{into} ip6 daddr {way.prefix} counter accept comment "to IPv4"')  # and there the rules for IPv4 decide
    lines += ["ct state established,related accept",
              f'{inside} fib saddr . iif oif missing counter drop comment "address of somebody else"', *translate]
    if ways:
        lines.append(f'ip6 daddr {nat64.PREFIX} counter {refuse} comment "to IPv4, but not from here"')
    sets = _set("ipv6_devices", "ifname . ether_addr", ", ".join(f'"{name}" . {mac}' for name, mac in sorted(six.devices) if name in networks))
    places = config.countries if config.countries and config.countries.codes else None
    if places:
        sets += _set("countries6", "ipv6_addr", _elements(six.countries, _ip6))
        if places.outgoing:
            lines.append(f'{wan} ip6 daddr @countries6 counter {refuse} comment "country"')
        if places.incoming:
            lines.append(f'iifname "{config.ipv6.port}" ip6 saddr @countries6 counter drop comment "country"')
    filtered = [name for name in networks if config.dns_filter and name in config.dns_filter.networks]
    asked = networks if _interrupted(config) else [name for name in networks if name in filtered or name in config.watched]
    if asked:
        lines.append(f'iifname {_names(asked)} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter {refuse} comment "dns goes through the firewall"')
    if filtered:
        lines.append(f'iifname {_names(filtered)} ip6 daddr {{ {", ".join(_PUBLIC_DNS6)} }} meta l4proto {{ tcp, udp }} th dport 443 counter {refuse} comment "encrypted dns"')
    for guest in config.guests:
        whole = [name for name in networks if config.interfaces[name] == guest.zone and ipv6.covers(config, name, (guest.addresses,))]
        if whole:
            lines += [f'iifname {_names(whole)} {wan} counter accept comment "guest {guest.name}"', f"iifname {_names(whole)} counter {refuse}"]
    used = set()
    for rule in config.rules:
        if not rule.enabled or now is not None and rule.schedule and not is_on(rule.schedule, now):
            continue
        inside_ports, wan_ports = config.rule_ports(rule)
        if config.ipv6.port not in wan_ports:
            continue
        # What names single devices counts for IPv4. A device that must not do something has no IPv6 at all (see ipv6.py).
        anyone = not rule.source and not rule.source_macs and not rule.source_lists or rule.source_lists and rule.action != "allow"
        who = [name for name in networks if name in inside_ports and (anyone or ipv6.covers(config, name, rule.source))]
        to = [[]] if not rule.destination and not rule.destination_lists or rule.destination == ((0, MAX_IP),) else []
        for number, entry in enumerate(config.address_lists):
            if who and entry.name in rule.destination_lists:
                used.add(number)
                to.append([f"ip6 daddr @list6_{number}"])
        for service, destination in itertools.product(rule.services or (None,), to if who else ()):
            ports = ["icmpv6 type echo-request"] if service and service.protocol == "icmp" else _match_service(service)
            match = " ".join([f"iifname {_names(who)} {wan}", *destination, *ports])
            if rule.log:
                lines.append(f'{match} {_LOG_LIMIT} log prefix "{TABLE} {rule.action} {rule.name}: "')
            lines.append(f'{match} counter {_VERDICTS[rule.action]} comment "rule {rule.name}"')
    lines += [f'iifname "{config.ipv6.port}" oifname "{item.network}" ip6 daddr & ::ffff:ffff:ffff:ffff == {_ip6(item.device)} {item.protocol} dport {item.port} counter accept comment "opening {item.name}"'
              for item in config.ipv6.openings if item.network in networks]
    lines.append(f'{inside} counter {refuse} comment "default deny"')
    for number in sorted(used):
        sets += _set(f"list6_{number}", "ipv6_addr", _elements(six.lists.get(config.address_lists[number].name, ()), _ip6))
    # Without these messages, IPv6 does not work at all. The kernel only takes them from the same cable.
    inbound = [f"{inside} icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report }} accept",
               f'iifname "{config.ipv6.port}" icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query }} accept',
               f'iifname "{config.ipv6.port}" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "dhcp for ipv6"',
               "ct state established,related accept"]
    if ways:
        inbound.append(f'iifname {_names([way.network for way in ways])} ct status dnat meta l4proto {{ tcp, udp }} th dport {NAT64_PORT} counter accept comment "dns for ipv6"')
    parts = [*sets, *_chain("ipv6_input", "", inbound), *_chain("ipv6_forward", "", lines)]
    return parts, ["meta nfproto ipv6 jump ipv6_input"], ["meta nfproto ipv6 jump ipv6_forward"]


def _portal(config: Config) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """(sets, chains, input, forward, dstnat) that keep guests out until they sign in."""
    portal = config.guest_portal
    if not portal:
        return [], [], [], [], []
    where = f"iifname {_names(list(portal.networks))}"
    # fwcore-helper puts a device in and out of this set.
    free = ['iifname . ether saddr @signed_in return']
    if portal.exempt_macs:
        free.append(f"ether saddr {{ {', '.join(portal.exempt_macs)} }} return")
    if portal.exempt:
        free.append(f"ip saddr {{ {_elements(portal.exempt, _ip)} }} return")
    stop = ['meta l4proto tcp counter reject with tcp reset comment "guest sign-in"', 'counter reject comment "guest sign-in"']
    sets = ["\tset signed_in {", "\t\ttype ifname . ether_addr", "\t}"]
    chains = [*_chain("not_signed_in", "", [*free, *stop]), *_chain("sign_in_page", "", [*free, f'tcp dport 80 counter redirect to :{PORTAL_PORT} comment "guest sign-in"'])]
    # What a guest starts ends at once when the time is over; an answer to somebody else still goes back.
    return (sets, chains, [f'{where} meta nfproto ipv4 tcp dport {PORTAL_PORT} counter accept comment "guest sign-in"'],
            [f"{where} ct direction original jump not_signed_in"], [f"{where} meta nfproto ipv4 tcp dport 80 jump sign_in_page"])


def _priorities(config: Config) -> list[str]:
    """Marks in the packets that the queue of the internet port reads (DSCP: EF first, CS1 last)."""
    wan, lines = [port for port, _, _ in config.line_speeds], []
    for item in config.priorities if wan else ():
        for service, source in itertools.product(item.services or (None,), _match_source(item.source, item.source_macs)):
            ports = [_match_service(service)]
            if service and service.protocol != "icmp":
                ports.append([ports[0][0].replace("dport", "sport", 1)])  # also when the device is the server
            for port in ports:
                lines.append(" ".join([f"oifname {_names(wan)}", *source, *port, f'ip dscp set {"ef" if item.first else "cs1"} counter return comment "priority {item.name}"']))
    return lines


_ETHER = {"ipv4": "ip", "ipv6": "ip6", "arp": "arp", "other": "!= { ip, ip6, arp, 8021q }"}


def _inside(config: Config) -> tuple[list[str], list[str]]:
    """Rules inside a network: (a chain for our table, tables of their own). They see hardware addresses only.

    Between the ports of a switch that is made here, only a table of the family "bridge" sees anything. From other
    networks, only what is for the firewall or passes it comes by; what is not IP is in the family "arp".
    """
    switches = {group.interface: group.ports for group in config.port_groups if group.kind == "switch"}
    ours, arp, between, to_us = [], [], [], []
    for rule in config.inside_rules:
        what = f'counter {"accept" if rule.allow else "drop"} comment "inside {rule.name}"'
        source, destination = ([f"ether {side} {{ {', '.join(macs)} }}"] if macs else [] for side, macs in (("saddr", rule.source), ("daddr", rule.destination)))
        for name in rule.networks:
            port, _, vlan = name.partition(".")
            if port in switches:
                # A frame of a VLAN says so first, and what is in it after that.
                kind = [] if rule.kind == "all" else [f"{'vlan' if vlan else 'ether'} type {_ETHER[rule.kind]}"]
                line = " ".join([f"iifname {_names(list(switches[port]))}", f"vlan id {vlan}" if vlan else "ether type != 8021q", *kind, *source, *destination, what])
                between.append(line)
                if not destination:
                    to_us.append(line)
            elif not destination:
                if rule.kind in ("all", "ipv4", "ipv6"):
                    ours.append(" ".join([f'iifname "{name}"', *([f"meta nfproto {rule.kind}"] if rule.kind != "all" else []), *source, what]))
                if rule.kind in ("all", "arp"):
                    arp.append(" ".join([f'iifname "{name}"', *source, what]))
    tables = []
    for family, chains in (("arp", {"input": arp}), ("bridge", {"input": to_us, "forward": between})):
        if any(chains.values()):
            tables += [f"table {family} {TABLE} {{", *(line for hook, lines in chains.items() if lines for line in _chain(hook, f"type filter hook {hook} priority filter; policy accept;", lines)), "}"]
    return _chain("inside", "type filter hook prerouting priority raw; policy accept;", ours) if ours else [], tables


def compile_config(config: Config, now=None, countries: tuple[Range, ...] = (), lists: dict[str, tuple[Range, ...]] | None = None, six: Six | None = None) -> str:
    """Return a script for ``nft -f``. Only our own tables are ever touched.

    Rules whose schedule is off at the local time now are left out. Without a time, all are in it.
    countries holds the addresses of the blocked countries, and lists those of each address list; they are not part of the configuration.
    """
    default_drop = [
        f'{_LOG_LIMIT} log prefix "{TABLE} deny *default: "',
        'counter drop comment "default deny"',
    ]
    block_ipv6 = 'meta nfproto ipv6 counter drop comment "ipv6 blocked"'
    # "*" cannot start a rule name, so these log lines are never mistaken for a rule's.
    from_isolated = _emit(["ip saddr @isolated"], "drop", "isolated source", "deny *isolated")
    if config.isolated_macs:
        # What others send to it still arrives, but no answer comes back.
        from_isolated += _emit([f"ether saddr {{ {', '.join(config.isolated_macs)} }}"], "drop", "isolated source", "deny *isolated")
    to_isolated = _emit(["ip daddr @isolated"], "drop", "isolated destination", "deny *isolated")
    stateful = ["ct state invalid counter drop", "ct state established,related accept"]

    # The kernel hands us the traffic of these devices as if it came from their VLAN. If it ever does not, it stops here.
    for port in sorted({p.vlan.port for p in config.placed if not p.by_switch}):
        macs = ", ".join(p.mac for p in config.placed if not p.by_switch and p.vlan.port == port)
        from_isolated.append(f'iifname "{port}" ether saddr {{ {macs} }} counter drop comment "belongs in a vlan"')
    for name in sorted({p.vlan.interface for p in config.placed if not p.by_switch}):
        address = config.interface_addresses[name].address if name in config.interface_addresses else None
        if address:
            # An old address would get its answers past the VLAN. It may only ask for a new one.
            fits = ", ".join(map(str, ("0.0.0.0", address.network, *(route.destination for route in config.routes if route.interface == name))))
            macs = ", ".join(p.mac for p in config.placed if not p.by_switch and p.vlan.interface == name)
            from_isolated += [f'iifname "{name}" ether saddr {{ {macs} }} ip saddr != {{ {fits} }} {what} counter drop comment "address of another network"' for what in ("meta l4proto != udp", "udp dport != 67")]

    # Isolation is checked before established traffic, so it cuts open
    # connections at once.
    six_parts, six_in, six_through = _ipv6(config, now, six or Six())
    plain, tunnels = config, {way.network: way.interface for way in nat64.ways(config)}
    config = nat64.behind(config)  # from here on it is about IPv4
    inbound = ['iifname "lo" accept', *six_in, block_ipv6, *from_isolated]
    if config.decoys:
        to_decoy = f"ip daddr {{ {', '.join(str(decoy.address) for decoy in config.decoys)} }}"
        # It answers a ping, so that it looks like a device, and nothing else.
        inbound += [f'{to_decoy} {_LOG_LIMIT} log prefix "{TABLE} deny *decoy: "', f'{to_decoy} icmp type echo-request counter accept comment "decoy ping"',
                    f'{to_decoy} counter drop comment "decoy"']
    portal_sets, portal_chains, portal_in, portal_through, portal_visit = _portal(config)
    pair_sets = []
    if config.pair:
        pair_sets = ["\tset pair_active {", "\t\ttype inet_service", "\t}"]  # fwcore-pair fills it while this firewall works
        if config.pair.addresses:
            inbound.append(f'iifname {_names([entry.port for entry in config.pair.addresses])} meta l4proto udp udp dport {{ 67, 5353 }} udp dport != @pair_active counter drop comment "the other firewall answers"')
    inbound += stateful + _guard(config) + portal_in
    if config.pair:
        cable = f'iifname "{config.pair.port}" ip saddr {config.pair.peer}'
        inbound += [f'{cable} ip protocol vrrp counter accept comment "pair"', f'{cable} udp dport {CONNECTIONS_PORT} counter accept comment "pair"', f'{cable} tcp dport {PAIR_PORT} counter accept comment "pair"',
                    *(f'iifname "{entry.port}" ip saddr {entry.other} ip protocol vrrp counter accept comment "pair"' for entry in config.pair.addresses)]
    inside = [name for zone in ("LAN", "DMZ", "MGMT", "VPN") for name in config.zone_interfaces(zone)] if config.block_page else []
    pages = {port: (to, _to_page(config, now, port, to)) for port, to in ((80, PAGE_PORT), (443, PAGE_TLS_PORT)) if inside and (port == 80 or config.block_page.https)}
    if inside:
        inbound.append(f'iifname {_names(inside)} ct status dnat tcp dport {{ {PAGE_PORT}, {PAGE_TLS_PORT} }} counter accept comment "block page"')

    wan = config.zone_interfaces("WAN")
    places = config.countries if config.countries and config.countries.codes else None
    incoming = places and places.incoming and wan
    if incoming:
        inbound += _emit([f"iifname {_names(wan)} ip saddr @countries"], "drop", "country", "deny *country")

    # Before the guest rules, because guests may use these two as well.
    for name, service in sorted(config.network_services.items()):
        if service.first:
            inbound.append(f'iifname "{name}" udp sport 68 udp dport 67 counter accept comment "dhcp {name}"')
        source = f'iifname "{name}" ip saddr {service.address.network} ip daddr {service.address.ip}'
        inbound.append(f'{source} meta l4proto {{ tcp, udp }} th dport 53 counter accept comment "dns {name}"')

    if config.time_networks:
        inbound.append(f'iifname {_names(list(config.time_networks))} udp dport 123 counter accept comment "time"')
    if config.mdns_networks:
        inbound.append(f'iifname {_names(list(config.mdns_networks))} ip daddr 224.0.0.251 udp dport 5353 counter accept comment "finding devices"')
    if config.filtering:
        found = [port for port, _ in config.filtering]
        inbound.append(f'iifname {_names(sorted(config.network_services))} ct status dnat meta l4proto {{ tcp, udp }} th dport {{ {", ".join(map(str, found))} }} counter accept comment "dns filter, templates"')
    if config.dns_filter:
        # Only what the rules below sent there.
        found = sorted({FILTER_PORT, *(port for port, *_ in config.dns_filter.exceptions)})
        ports = f"{{ {', '.join(map(str, found))} }}" if len(found) > 1 else FILTER_PORT
        inbound += [f'{devices} ct status dnat meta l4proto {{ tcp, udp }} th dport {ports} counter accept comment "dns filter"' for devices in _filtered(plain)]

    slowed = _interrupted(config)
    listens = sorted(config.network_services) if slowed else config.watched
    if listens:
        inbound.append(f'iifname {_names(list(listens))} ct status dnat meta l4proto {{ tcp, udp }} th dport {WATCH_PORT} counter accept comment "dns names"')

    if config.vpn and config.zone_interfaces("WAN"):
        # WireGuard itself answers nobody who has no key it knows.
        inbound.append(f'iifname {_names(config.zone_interfaces("WAN"))} udp dport {config.vpn.port} counter accept comment "vpn"')

    if config.openvpn and config.zone_interfaces("WAN"):
        # It stays silent for whoever does not have the key that is in every profile.
        inbound.append(f'iifname {_names(config.zone_interfaces("WAN"))} ct status dnat {config.openvpn.protocol} dport {OPENVPN_PORT} counter accept comment "openvpn"')

    if (config.ipsec_sites or config.ike) and config.zone_interfaces("WAN"):
        # strongSwan answers only who has the key. What comes out of the tunnel arrives on an interface of its own.
        where = f'iifname {_names(config.zone_interfaces("WAN"))}'
        inbound += [f'{where} udp dport {{ 500, 4500 }} counter accept comment "ipsec"', f'{where} ip protocol esp counter accept comment "ipsec"']

    site_in, site_to = _websites(config)
    inbound += site_in
    if config.routing:
        if config.routing.ospf_networks:
            inbound.append(f'iifname {_names(list(config.routing.ospf_networks))} ip protocol ospf counter accept comment "ospf"')
        if config.routing.rip_networks:
            inbound.append(f'iifname {_names(list(config.routing.rip_networks))} udp sport 520 udp dport 520 counter accept comment "rip"')
        inbound += [f'ip saddr {neighbor.address} tcp dport 179 counter accept comment "bgp {neighbor.name}"' for neighbor in config.routing.neighbors]

    # Also before established traffic. fwcore-helper puts a device, or a device with the address of a site, in and out of the sets.
    held = ("ip saddr @friction", "ip daddr @friction", "ether saddr @friction_macs", "ip saddr . ip daddr @friction_sites", "ip daddr . ip saddr @friction_sites")
    friction = [f'{match} counter drop comment "friction"' for match in held] if config.friction else []
    limit_parts, limited = _limit(config, now)
    template_parts, template_rules, template_lookups, template_vpn, clamp = _templates(config)
    for name in sorted({PPPOE_INTERFACE, IPSEC_INTERFACE, IKE_INTERFACE} & set(config.interfaces) | {site.interface for site in config.openvpn_sites}):
        clamp = [*clamp, *[f'{way} "{name}" tcp flags syn tcp option maxseg size set rt mtu' for way in ("oifname", "iifname")]]  # its packets are a little smaller
    forward = [*six_through, block_ipv6, *from_isolated, *to_isolated, *friction, *portal_through, *template_rules, *limited, *stateful, *_guard(config)]
    if inside:
        # A blocked name leads here. What the page does not answer ends at once, so that a browser tries port 80.
        forward.append(f'iifname {_names(inside)} ip daddr {PAGE_ADDRESS} meta l4proto tcp counter reject with tcp reset comment "block page"')
        forward.append(f'iifname {_names(inside)} ip daddr {PAGE_ADDRESS} counter reject comment "block page"')
    if incoming:
        forward += _emit([f"iifname {_names(wan)} ip saddr @countries"], "drop", "country", "deny *country")
    if places and places.outgoing and wan:
        forward += _emit([f"oifname {_names(wan)} ip daddr @countries"], "drop", "country", "deny *country")
    if config.dns_filter or slowed:
        # Encrypted DNS goes around the filter. An answer makes devices fall back to normal DNS at once.
        note = f'{_LOG_LIMIT} log prefix "{TABLE} reject *dns: "' if config.blocked else None
        refuse = f'counter {_VERDICTS["reject"]} comment "encrypted dns"'
        for match in ("meta l4proto { tcp, udp } th dport 853", f"ip daddr {{ {', '.join(_PUBLIC_DNS)} }} meta l4proto {{ tcp, udp }} th dport 443"):
            forward += [f"{devices} {match} {end}" for devices in [*(_filtered(config) if config.dns_filter else []), *slowed] for end in (note, refuse) if end]
    asked = [interface for name, interface in tunnels.items() if slowed or name in config.watched or config.dns_filter and name in config.dns_filter.networks]
    if asked:
        forward.append(f'iifname {_names(asked)} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter {_VERDICTS["reject"]} comment "dns goes through the firewall"')
    # Before the admin's rules, so no other rule can widen what a guest reaches.
    for guest in config.guests:
        to_firewall, through = _guest(config, guest)
        inbound += to_firewall
        forward += through
    asking = [name for zone in ("LAN", "DMZ", "MGMT") for name in config.zone_interfaces(zone)]
    if config.switches and asking:
        inbound.append(f'iifname {_names(asking)} ip saddr {{ {", ".join(str(s.address) for s in config.switches)} }} udp dport {VLAN_PORT} counter accept comment "vlan questions"')
    management = [i for zone in config.management_zones for i in config.zone_interfaces(zone)]
    if management:
        where = f"iifname {_names(sorted(management))}"
        inbound.append(f'{where} icmp type echo-request accept comment "management ping"')
        if config.management_ports:
            ports = _elements(config.management_ports)
            inbound.append(f'{where} tcp dport {{ {ports} }} counter accept comment "management"')
    # Every network is full of announcements to everyone. Logging them would hide the rest.
    inbound.append('meta pkttype { broadcast, multicast } counter drop comment "announcements"')
    inbound += default_drop

    for rule in config.rules:
        if now is not None and rule.schedule and not is_on(rule.schedule, now):
            continue
        forward += _filter_rule(config, rule)
    # After the admin's rules, so a deny rule can restrict a port forward.
    for item in config.port_forwards:
        forward += _forward_accept(config, item)
    reflect_to, reflected, reflect_from = _reflection(config)
    forward += reflected
    for access in config.vpn_access:
        forward += _vpn_access(config, access)
    for site in config.vpn.sites if config.vpn else ():
        forward += _vpn_site(site)
    for site in config.ipsec_sites:
        forward += _vpn_site(site, IPSEC_INTERFACE)
    for site in config.openvpn_sites:
        forward += _vpn_site(site, site.interface)
    for group in config.port_groups:
        # From one port of a switch to another. The kernel asks here only if another program (Docker) wants that. Otherwise it never comes by.
        where = config.interface_addresses.get(group.interface)
        if group.kind == "switch" and not group.apart and where and where.address:
            forward.append(f'iifname "{group.interface}" oifname "{group.interface}" ip saddr {where.address.network} ip daddr {{ {where.address.network}, 224.0.0.0/4, 255.255.255.255 }} counter accept comment "ports of {group.name}"')
    forward += default_drop

    dnat, snat = [], []
    if config.decoys:
        dnat.append(f'{to_decoy} accept comment "decoy"')  # also when it is asked for a name
    dnat += template_lookups
    if config.dns_filter:
        # Whichever DNS server a device asks, this one answers.
        for devices in _filtered(plain):
            for port, ranges, macs, _ in config.dns_filter.exceptions:
                who = " ".join([*_match_ip("saddr", ranges), *([f"ether saddr {{ {', '.join(macs)} }}"] if macs else [])])
                dnat.append(" ".join(f'{devices} {who} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{port} comment "dns filter, own exceptions"'.split()))
            dnat.append(f'{devices} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{FILTER_PORT} comment "dns filter"')
    for devices in slowed:
        dnat.append(f'{devices} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{WATCH_PORT} comment "dns names, friction"')
    if config.watched:
        # The devices that the rule above left out.
        dnat.append(f'iifname {_names(list(config.watched))} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{WATCH_PORT} comment "dns names"')
    if inside:
        for port, (to, _) in pages.items():
            dnat.append(f'iifname {_names(inside)} ip daddr {PAGE_ADDRESS} tcp dport {port} counter redirect to :{to} comment "block page"')
            dnat.append(f"iifname {_names(inside)} meta nfproto ipv4 tcp dport {port} jump blocked_{port}")
    if tunnels:
        # Also here: whichever DNS server a device asks, this one answers.
        dnat.append(f'meta nfproto ipv6 iifname {_names(list(tunnels))} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{NAT64_PORT} comment "dns for ipv6"')
    # The page for blocked sites takes what goes to a web server; a forwarded port is no blocked site.
    dnat = portal_visit + site_to + reflect_to + dnat
    snat += reflect_from
    if wan:
        if config.openvpn:
            dnat.append(f'iifname {_names(wan)} fib daddr type local meta nfproto ipv4 {config.openvpn.protocol} dport {config.openvpn.port} redirect to :{OPENVPN_PORT} comment "openvpn"')
        for item in config.one_to_one:
            snat.append(f'oifname "{item.port}" ip saddr {item.address} snat ip to {item.public} comment "1:1 {item.name}"')
        for item in config.port_forwards:
            if config.zone_interfaces(item.to_zone):
                dnat.append(
                    f"iifname {_names(wan)} fib daddr type local {item.protocol} dport {item.port} "
                    f'dnat ip to {_ip(item.to_address)}:{item.to_port} comment "forward {item.name}"'
                )
        dnat += [f'iifname "{item.port}" ip daddr {item.public} dnat ip to {item.address} comment "1:1 {item.name}"' for item in config.one_to_one]
        if config.vpn_services:
            snat.append(f'oifname {_names(sorted(service_marks(config)))} masquerade comment "vpn services"')  # they know only the address they gave us
        # Behind a pair, connections go out with the shared address, so that they go on with the other firewall.
        both = {entry.port: f"snat ip to {entry.shared}" for entry in config.pair.addresses if entry.port in wan} if config.pair else {}
        alone = [name for name in wan if name not in both]
        hidden = [*([(alone, "masquerade")] if alone else []), *(([name], target) for name, target in both.items())]
        for item in config.outbound_nat:
            inside = config.zone_interfaces(item.src_zone)
            if inside:
                for names, target in hidden if item.snat_to is None else [(wan, f"snat ip to {_ip(item.snat_to)}")]:
                    snat.append(f'meta nfproto ipv4 iifname {_names(inside)} oifname {_names(names)} {target} comment "nat {item.name}"')
        for access in config.vpn_access:
            if access.internet and config.vpn:
                snat += [f'iifname {_vpn_names(config)} ip saddr {{ {_elements(access.source, _ip)} }} oifname {_names(names)} {target} comment "vpn group {access.name}"' for names, target in hidden]
        for guest in config.guests:
            inside = config.zone_interfaces(guest.zone)
            if inside:
                snat += [f'iifname {_names(inside)} ip saddr {{ {_elements((guest.addresses,), _ip)} }} oifname {_names(names)} {target} comment "guest {guest.name}"' for names, target in hidden]
        if tunnels:  # nobody outside knows the addresses that the translator gives
            snat += [f'iifname {_names(list(tunnels.values()))} oifname {_names(names)} {target} comment "from IPv6"' for names, target in hidden]

    isolated = ["\tset isolated {", "\t\ttype ipv4_addr", "\t\tflags interval"]
    if config.isolated:
        isolated.append(f"\t\telements = {{ {_elements(config.isolated, _ip)} }}")
    isolated.append("\t}")
    if places:
        isolated += ["\tset countries {", "\t\ttype ipv4_addr", "\t\tflags interval", *([f"\t\telements = {{ {_elements(countries, _ip)} }}"] if countries else []), "\t}"]
    for number, entry in enumerate(config.address_lists):
        addresses = (lists or {}).get(entry.name, ())
        isolated += [f"\tset list_{number} {{", "\t\ttype ipv4_addr", "\t\tflags interval", *([f"\t\telements = {{ {_elements(addresses, _ip)} }}"] if addresses else []), "\t}"]
    if config.friction:
        isolated += ["\tset friction {", "\t\ttype ipv4_addr", "\t\tflags interval", "\t}", "\tset friction_macs {", "\t\ttype ether_addr", "\t}",
                     "\tset friction_sites {", "\t\ttype ipv4_addr . ipv4_addr", "\t}"]

    isolated += limit_parts + template_parts + six_parts + portal_sets + pair_sets
    inspect = []
    if config.intrusion:
        # The beginning of a connection says what it is; big downloads after that keep their speed. Without Suricata, "bypass" lets it pass.
        inspect = [f'{way} {_names(list(config.intrusion.networks))} ct bytes < {INSPECT_BYTES} counter queue flags bypass to {INSPECT_QUEUE} comment "intrusion protection"' for way in ("iifname", "oifname")]
        # Malware asks for names first, and those questions end here. They may have been sent on to the port of the DNS filter.
        asked = [f'iifname {_names(list(config.intrusion.networks))} meta l4proto {{ tcp, udp }} ct original proto-dst 53 counter queue flags bypass to {INSPECT_QUEUE} comment "intrusion protection"']
    inside, tables = _inside(config)
    steer, first = _choose_wan(config, template_vpn), _priorities(config)
    lines = [
        # Declare then delete, so the script works whether or not the table exists.
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        *isolated,
        *inside,
        *portal_chains,
        *_chain("input", "type filter hook input priority filter; policy drop;", inbound),
        *_chain("forward", "type filter hook forward priority filter; policy drop;", forward),
        *(_chain("inspection", "type filter hook forward priority filter + 10; policy accept;", inspect) if inspect else []),
        *(_chain("inspection_names", "type filter hook input priority filter + 10; policy accept;", asked) if inspect else []),
        *(line for port, (_, lines) in pages.items() for line in _chain(f"blocked_{port}", "", lines)),
        *(_chain("internet_choice", "type filter hook prerouting priority mangle; policy accept;", steer) if steer else []),
        *(_chain("priorities", "type filter hook forward priority mangle; policy accept;", first) if first else []),
        *(_chain("segment_size", "type filter hook forward priority mangle; policy accept;", clamp) if clamp else []),
        *_chain("prerouting", "type nat hook prerouting priority dstnat; policy accept;", dnat),
        *_chain("postrouting", "type nat hook postrouting priority srcnat; policy accept;", snat),
        "}",
        *(f"destroy table {family} {TABLE}" for family in ("arp", "bridge")),  # says nothing if there is none
        *tables,
    ]
    return "\n".join(lines) + "\n"
