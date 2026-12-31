"""Settings files for WireGuard: for a device or another site that connects to us, and the one that a VPN service gave us."""
import ipaddress

from .model import Config, ConfigError, VpnDevice, VpnSite, in_zone


def read_service(text: str) -> dict:
    """What a file of a VPN service says: private, preshared, public_key, server, port and address."""
    found, part = {}, ""
    for line in text.splitlines() if isinstance(text, str) else ():
        line = line.partition("#")[0].strip()
        if line.startswith("["):
            if line.lower() == "[peer]" and "peer.publickey" in found:
                raise ConfigError("This file has more than one server. Ask the service for a file with one")
            part = line.strip("[]").lower()
        elif "=" in line:
            key, _, value = line.partition("=")
            found.setdefault(f"{part}.{key.strip().lower()}", []).append(value.strip())
    try:
        private, public, endpoint = (found[key][0] for key in ("interface.privatekey", "peer.publickey", "peer.endpoint"))
        addresses = [each.strip() for value in found["interface.address"] for each in value.split(",")]
    except KeyError as error:
        raise ConfigError(f"This is not a WireGuard file: {error.args[0].partition('.')[2]} is missing") from None
    address = next((each for each in addresses if ":" not in each), None)
    server, _, port = endpoint.rpartition(":")
    if not address or not port.isdigit() or ":" in server:
        raise ConfigError("This service uses only IPv6, which the firewall blocks. Ask it for a file with IPv4")
    return {"private": private, "preshared": found.get("peer.presharedkey", [""])[0], "public_key": public, "server": server, "port": int(port), "address": address if "/" in address else f"{address}/32"}


def device_networks(config: Config, device: VpnDevice, interfaces: list[dict]) -> list[str]:
    """What this device reaches. Interfaces are the machine's own, for the networks of ports whose address is set in Ubuntu."""
    vpn = config.vpn
    # The admin network only if a rule lets devices in. At home, the VPN would cut them off from it.
    groups = [access for access in config.vpn_access if device.user in access.users]
    chosen = {name for access in groups for name in access.networks}
    zones = {"LAN", "DMZ"} | {"MGMT" for rule in config.rules if rule.enabled and rule.action == "allow" and in_zone(rule.src_zone, "VPN") and in_zone(rule.dst_zone, "MGMT")}
    inside = {vpn.address.network, *([config.openvpn.address.network] if config.openvpn else []), *([config.ike.address.network] if config.ike else [])} | {item.address.network for name, item in config.interface_addresses.items() if item.address and (config.interfaces[name] in zones or name in chosen)}
    inside |= {route.destination for route in config.routes if config.interfaces[route.interface] in zones}
    for port in interfaces:
        if (config.interfaces.get(port["name"]) in zones or port["name"] in chosen) and port["name"] not in config.interface_addresses:
            inside |= {ipaddress.IPv4Interface(address).network for address in port["addresses"]}
    single = {network for access in groups for first, last in access.destination for network in ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last))}
    inside |= {network for network in single if not any(network.subnet_of(other) for other in inside)}
    return [str(network) for network in sorted(inside)]


def device_file(config: Config, device: VpnDevice, private_key: str, server_key: str, interfaces: list[dict], everything: bool) -> str:
    """The settings for the WireGuard app."""
    vpn = config.vpn
    networks = ["0.0.0.0/0", "::/0"] if everything else device_networks(config, device, interfaces)  # without IPv6, that would bypass the VPN; the firewall blocks it
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {private_key or '(the private key of this device)'}",
        f"Address = {device.address}/32",
        f"DNS = {vpn.address.ip}, lan",
        "",
        "[Peer]",
        f"PublicKey = {server_key}",
        f"Endpoint = {vpn.endpoint}:{vpn.port}",
        f"AllowedIPs = {', '.join(networks)}",
        "PersistentKeepalive = 25",  # home routers forget quiet connections
    ]) + "\n"


def site_file(config: Config, site: VpnSite, private_key: str, server_key: str, interfaces: list[dict]) -> str:
    """What the router of the other side needs. Interfaces are the machine's own, for ports whose address is set in Ubuntu."""
    ours = {config.vpn.address.network} if site.address else set()
    for name in site.ours:
        known = config.interface_addresses.get(name)
        found = [str(known.address)] if known and known.address else next((port["addresses"] for port in interfaces if port["name"] == name), [])
        ours |= {ipaddress.IPv4Interface(address).network for address in found}
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {private_key or '(the private key of the other side)'}",
        *([f"Address = {site.address}/32"] if site.address else []),
        *([f"ListenPort = {site.endpoint.rpartition(':')[2]}"] if site.endpoint else []),
        "",
        "[Peer]",
        f"PublicKey = {server_key}",
        f"Endpoint = {config.vpn.endpoint}:{config.vpn.port}",
        f"AllowedIPs = {', '.join(str(network) for network in sorted(ours))}",
        "PersistentKeepalive = 25",
    ]) + "\n"
