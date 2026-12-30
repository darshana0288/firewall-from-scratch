"""The settings file for one VPN device, for the WireGuard app."""
import ipaddress

from .model import Config, VpnDevice


def device_file(config: Config, device: VpnDevice, private_key: str, server_key: str, interfaces: list[dict], everything: bool) -> str:
    """Interfaces are the machine's own, for the networks of ports whose address is set in Ubuntu."""
    vpn = config.vpn
    if everything:
        # IPv6 goes in too, or it would bypass the VPN. The firewall then blocks it.
        networks = ["0.0.0.0/0", "::/0"]
    else:
        # The admin network only if a rule lets devices in. At home, the VPN would cut them off from it.
        zones = {"LAN", "DMZ"} | {rule.dst_zone for rule in config.rules if (rule.src_zone, rule.dst_zone, rule.action, rule.enabled) == ("VPN", "MGMT", "allow", True)}
        inside = {vpn.address.network} | {item.address.network for name, item in config.interface_addresses.items() if item.address and config.interfaces[name] in zones}
        inside |= {route.destination for route in config.routes if config.interfaces[route.interface] in zones}
        for port in interfaces:
            if config.interfaces.get(port["name"]) in zones and port["name"] not in config.interface_addresses:
                inside |= {ipaddress.IPv4Interface(address).network for address in port["addresses"]}
        networks = [str(network) for network in sorted(inside)]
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
