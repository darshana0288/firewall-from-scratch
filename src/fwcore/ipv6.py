"""Which networks and devices use IPv6 on the way to the internet.

IPv6 has addresses of its own, so a rule for 192.168.50.20 says nothing about the IPv6 traffic of the same device. To
leave no way around a rule, a device gets IPv6 only while the firewall knows its IPv4 address and nothing here is set for
just that device. Any other device uses IPv4, where every rule counts. Between the networks inside there is no IPv6.
"""
import ipaddress

from .model import MAX_IP, OPENVPN_INTERFACE, VPN_INTERFACE, Config, Range


def _inside(ranges: tuple[Range, ...], number: int) -> bool:
    return any(low <= number <= high for low, high in ranges)


def covers(config: Config, name: str, ranges: tuple[Range, ...]) -> bool:
    """Whether these addresses are the whole network behind a port, so that they are not about single devices."""
    network = config.interface_addresses[name].address.network
    return any(low <= int(network[1]) and high >= int(network[-2]) for low, high in ranges)


def waiting(config: Config) -> dict[str, str]:
    """{network where IPv6 was turned on, but has to stay off: why}"""
    if not config.ipv6:
        return {}
    why = {}
    for name in config.ipv6.networks:
        if any(name in template.networks for template in config.templates):
            why[name] = "it has a network template"
        elif any(name in limit.networks for limit in config.limits):
            why[name] = "it has a speed limit"
    return why


def networks(config: Config) -> list[str]:
    return [name for name in config.ipv6.networks if name not in waiting(config)] if config.ipv6 else []


def _held(config: Config, name: str) -> tuple[list[Range], set[str]]:
    """(addresses, hardware addresses) in this network with settings of their own."""
    denied = [rule for rule in config.rules if rule.enabled and rule.action != "allow" and rule.dst_zone == "WAN" and rule.src_zone == config.interfaces[name]]
    parts = [(rule.source, rule.source_macs) for rule in denied]
    parts += [(choice.source, choice.source_macs) for choice in config.wan_choices]
    parts = [(() if covers(config, name, ranges) else ranges, macs) for ranges, macs in parts]
    parts += [((guest.addresses,), ()) for guest in config.guests if guest.zone == config.interfaces[name] and not covers(config, name, (guest.addresses,))]
    parts += [(config.isolated, config.isolated_macs), *((item.addresses, item.macs) for item in config.friction), *((limit.addresses, limit.macs) for limit in config.limits)]
    parts += [chosen for template in config.templates for chosen in (template.singles, template.groups)]
    parts.append(((), tuple(item.mac for item in config.placed if not item.by_switch)))
    return [entry for ranges, _ in parts for entry in ranges], {mac for _, macs in parts for mac in macs}


def allowed(config: Config, known) -> frozenset[tuple[str, str]]:
    """The devices that may use IPv6, as (port, hardware address), from known: (port, hardware address, IPv4 address)."""
    chosen = {name: _held(config, name) for name in networks(config)}
    found, refused = set(), set()
    for name, mac, address in known:
        if name in chosen and name not in (VPN_INTERFACE, OPENVPN_INTERFACE):
            ranges, macs = chosen[name]
            number = int(ipaddress.IPv4Address(address))
            (refused if mac in macs or _inside(tuple(ranges), number) or not 0 < number < MAX_IP else found).add((name, mac))
    return frozenset(found - refused)
