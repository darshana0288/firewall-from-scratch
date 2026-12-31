import base64
import copy
import ipaddress
import json
import unittest
from pathlib import Path

from fwcore.addresses import render
from fwcore.services import DNS_FILE
from fwcore.services import render as render_services
from fwcore.model import ConfigError, Service, loads, merge, parse
from fwcore.vpn import device_file

LAB = json.loads((Path(__file__).parent.parent / "examples" / "lab.json").read_text())


def lab(**changes):
    data = copy.deepcopy(LAB)
    data.update(changes)
    return data


def rule(**changes):
    return {"name": "r", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow", **changes}


class ModelTest(unittest.TestCase):
    def rejects(self, data, message):
        with self.assertRaisesRegex(ConfigError, message):
            parse(data)

    def test_example_is_valid(self):
        config = parse(LAB)
        self.assertEqual(config.zone_interfaces("LAN"), ["lan0"])
        self.assertEqual(config.rules[0].services, (Service("tcp", ((80, 80), (443, 443))),))

    def test_rules_inside_a_network(self):
        mac = "00:15:5D:00:00:0A"
        rule = {"name": "x", "networks": ["lan0"], "action": "deny", "source": ["cams"]}
        config = parse(lab(address_groups=[{"name": "cams", "members": [mac]}], inside_rules=[rule]))
        self.assertEqual(config.inside_rules[0].source, (mac.lower(),))
        for change, message in (({"source": ["10.1.0.5"]}, "hardware address"), ({"networks": []}, "at least one"), ({"networks": ["wan0"]}, "not one of your networks"),
                                ({"action": "reject"}, "action"), ({"kind": "tcp"}, "traffic"), ({"source": [mac, "cams"], "destination": ["10.1.0.0/24"]}, "hardware address")):
            with self.subTest(change):
                self.rejects(lab(address_groups=[{"name": "cams", "members": [mac]}], inside_rules=[{**rule, **change}]), message)
        # An empty group must not turn into "every device".
        self.rejects(lab(address_groups=[{"name": "cams", "members": []}], inside_rules=[rule]), "hardware address|group")

    def test_merge_joins_overlapping_and_adjacent_ranges(self):
        self.assertEqual(merge([(5, 9), (1, 3), (4, 4), (20, 30), (22, 25)]), ((1, 9), (20, 30)))

    def test_names_cannot_inject_nft_syntax(self):
        for name in ['x" accept', "a\nb", "a;b", "", "9a", "a" * 33, None, 5, "a\n"]:
            with self.subTest(name=name):
                self.rejects(lab(rules=[rule(name=name)]), "valid name")

    def test_interface_addresses(self):
        def ports(**more):
            return lab(interface_addresses=more)

        def fixed(address, **more):
            return {"mode": "static", "address": address, **more}

        config = parse(ports(lan0=fixed("192.168.50.1/24"), wan0=fixed("203.0.113.2/29", gateway="203.0.113.1", dns=["1.1.1.1"]), dmz0={"mode": "dhcp"}))
        self.assertEqual(str(config.interface_addresses["lan0"].address), "192.168.50.1/24")
        files = render(config)
        self.assertIn("Gateway=203.0.113.1\nDNS=1.1.1.1\n", files["05-fwcore-wan0.network"])
        self.assertIn("UseGateway=no", files["05-fwcore-dmz0.network"])
        self.assertEqual(render(parse(LAB)), {})
        for address in ("192.168.50.1", "192.168.50.0/24", "192.168.50.255/24", "1.2.3.4/33", "1.2.3.4/31", "300.1.1.1/24", "fd00::1/64",
                        "127.0.0.1/8", "224.0.0.1/24", "0.1.2.3/8", "10.0.0.1/24\nDHCP=yes", "10.0.0.1/255.255.255.0", "", None, 5):
            with self.subTest(address=address):
                self.rejects(ports(lan0=fixed(address)), "address of lan0")
        self.rejects(ports(lan0=fixed("10.9.0.1/16"), dmz0=fixed("10.9.5.1/24")), "overlaps the network of lan0")
        self.rejects(ports(lan0=fixed("10.9.0.1/16", gateway="10.9.0.2")), "only a WAN port")
        self.rejects(ports(wan0=fixed("10.9.0.1/16", gateway="10.8.0.2")), "gateway must be")
        self.rejects(ports(wan0=fixed("10.9.0.1/16", dns=["x\nDHCP=yes"])), "not an IPv4 address")
        self.rejects(ports(wan0={"mode": "dhcp", "gateway": "10.0.0.1"}), "no other settings")
        self.rejects(ports(eth9={"mode": "dhcp"}), "choose a zone for eth9")
        self.rejects(ports(**{"*": {"mode": "dhcp"}}), "cannot get an address")
        self.rejects(lab(interface_addresses=[]), "expected an object")

    def test_network_services(self):
        def with_(dhcp=("10.1.0.100", "10.1.0.199"), **more):
            return lab(**{"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}},
                          "network_services": {"lan0": {"dhcp": {"from": dhcp[0], "to": dhcp[1]}}}, **more})

        def device(name="tv", mac="00-15-5D-01-02-03", address="10.1.0.20"):
            return {"name": name, "mac": mac, "address": address}

        self.assertEqual(render_services(parse(LAB)), {})
        text = render_services(parse(with_(reservations=[device()], dns_servers=["1.1.1.1"])))[DNS_FILE]
        for line in ("interface=lan0", "dhcp-range=10.1.0.100,10.1.0.199,255.255.255.0,1h", "dhcp-host=00:15:5d:01:02:03,10.1.0.20,tv", "server=1.1.1.1", "no-resolv"):
            self.assertIn(line, text.splitlines())
        text = render_services(parse(with_(network_services={"lan0": {}})))[DNS_FILE]
        self.assertIn("resolv-file", text)
        self.assertNotIn("dhcp", text)
        self.rejects(with_(interface_addresses={}), "fixed address first")
        self.rejects(with_(network_services={"wan0": {}}), "only a port in LAN, DMZ or MGMT")
        self.rejects(with_(network_services={"eth9\nx": {}}), "only a port in")
        self.rejects(with_(("10.1.0.1", "10.1.0.9")), "the firewall itself")
        self.rejects(with_(("10.1.0.9", "10.1.0.5")), "must come before")
        self.rejects(with_(("10.1.0.9", "10.1.0.255")), "not an address for a device")
        self.rejects(with_(("10.2.0.9", "10.2.0.12")), "not an address for a device")
        self.rejects(with_(("10.1.0.9\nuser=root", "10.1.0.12")), "not an IPv4 address")
        self.rejects(with_(("10.1.1.0", "10.1.9.0"), interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/16"}}), "at most 1000")
        for bad in (device("a_b"), device("a-"), device("a\nb"), device(mac="01:00:5e:00:00:01"), device(mac="00:15:5d:01:02"), device(mac=5),
                    device(address="10.2.0.5"), device(address="10.1.0.1"), device(address="10.1.0.255")):
            with self.subTest(bad=bad):
                self.rejects(with_(reservations=[bad]), "reservations")
        self.rejects(with_(reservations=[device(), device("TV", "00:15:5d:01:02:04", "10.1.0.21")]), "already has the same")
        self.rejects(with_(network_services={"lan0": {}}, reservations=[device()]), "no network with DHCP")
        self.rejects(with_(dns_servers=["10.1.0.1"]), "this firewall")
        self.rejects(with_(dns_servers=["::1"]), "IPv6")

    def test_dns_filter(self):
        def with_(services=("lan0",), **more):
            return lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={name: {} for name in services},
                       dns_filter={"networks": ["lan0"], **more})

        config = parse(with_(allow=["*.Shop.example.com.", "shop.example.com"], skip=["10.1.0.5", "10.1.0.6"]))
        self.assertEqual((config.dns_filter.lists, config.dns_filter.allow, config.dns_filter.skip), (("ads",), ("shop.example.com",), ((167837701, 167837702),)))
        self.assertNotIn("except-interface=lo", render_services(config)[DNS_FILE])  # the filter asks there
        self.assertIsNone(parse(with_(networks=[])).dns_filter)
        self.rejects(with_(services=()), "turn that on first")
        self.rejects(with_(networks=["wan0"]), "turn that on first")
        self.rejects(with_(networks=[["lan0"]]), "turn that on first")
        self.rejects(with_(lists=["everything"]), "is not one of")
        self.rejects(with_(skip=["tv"]), "'tv' does not exist")
        for bad in ("com", "a b.com", "x.com/", "x.com\nserver=/y.com/", "1.2.3.4", "", None, "-x.com"):
            with self.subTest(bad=bad):
                self.rejects(with_(allow=[bad]), "not the name of a site")
        self.assertEqual(parse(with_(allow=["a.com"], block=["A.com"])).dns_filter.block, ("a.com",))  # the exception wins
        allow = lambda *entries: with_(allow_for=[{"site": site, "devices": list(devices)} for site, *devices in entries])
        host = lambda n: (0x0A010000 + n, 0x0A010000 + n)
        found = parse(allow(("www.TikTok.com", "10.1.0.8/31"), ("x.com", "10.1.0.9"))).dns_filter.exceptions
        self.assertEqual(found, [(5310, (host(8),), (), ("www.tiktok.com",)), (5311, (host(9),), (), ("www.tiktok.com", "x.com"))])
        # A device can match by its address and by its hardware address, and then may open the sites of both.
        found = parse(allow(("a.com", "10.1.0.9"), ("b.com", "00-15-5D-01-02-03"))).dns_filter.exceptions
        mac = ("00:15:5d:01:02:03",)
        self.assertEqual(found, [(5311, (host(9),), mac, ("a.com", "b.com")), (5312, (), mac, ("b.com",)), (5310, (host(9),), (), ("a.com",))])
        self.rejects(allow(("tiktok", "10.1.0.8")), "not the name of a site")
        self.rejects(allow(("x.com", "tv")), "'tv' does not exist")
        self.rejects(allow(("x.com",)), "choose the devices")
        self.rejects(allow(*((f"x{n}.com", f"10.1.0.{n}") for n in range(1, 12))), "more than 10 different")

    def test_a_group_can_hold_devices_of_every_kind(self):
        kids = {"address_groups": [{"name": "kids", "members": ["tv", "10.1.0.10-10.1.0.12", "00:15:5D:01:02:03"]}], "addresses": [{"name": "tv", "value": "10.1.0.5"}]}
        rule = {"name": "r", "src_zone": "LAN", "dst_zone": "WAN", "action": "deny"}
        config = parse(lab(**kids, rules=[{**rule, "source": ["kids"], "destination": ["9.9.9.9"]}], isolated=["kids"]))
        self.assertEqual((config.rules[0].source, config.rules[0].source_macs), (config.isolated, config.isolated_macs))
        self.assertEqual((len(config.isolated), config.isolated_macs), (2, ("00:15:5d:01:02:03",)))
        self.rejects(lab(**kids, rules=[{**rule, "destination": ["kids"]}]), "only works for source devices")
        self.rejects(lab(**kids, rules=[{**rule, "source": ["nobody"]}]), "'nobody' does not exist")
        self.assertEqual(parse(lab(isolated_devices=[{"name": "pc", "address": "00:15:5d:01:02:03"}])).isolated_macs, ("00:15:5d:01:02:03",))

    def test_activity(self):
        def with_(**more):
            return lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={"lan0": {}}, activity=more)

        self.assertIsNone(parse(with_()).activity)
        self.assertEqual(parse(with_(networks=["lan0"])).activity.days, 7)
        self.rejects(with_(networks=["dmz0"]), "turn that on first")
        for days in (0, 8, True, "7", None):
            self.rejects(with_(networks=["lan0"], days=days), "1, 7 or 30")

    def test_vlans(self):
        def with_(*vlans, **more):
            return lab(**{"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "vlans": list(vlans), **more})

        def vlan(name="guests", port="lan0", number=20):
            return {"name": name, "port": port, "id": number}

        files = render(parse(with_(vlan(), vlan("cams", number=30))))
        self.assertIn("VLAN=lan0.20\nVLAN=lan0.30\n", files["05-fwcore-lan0.network"])
        self.assertIn("Name=lan0.20\nKind=vlan\n\n[VLAN]\nId=20\n", files["05-fwcore-lan0.20.netdev"])
        self.assertIn("DHCP=no", files["05-fwcore-lan0.20.network"])
        for number in (0, 4095, "20", True, None):
            self.rejects(with_(vlan(number=number)), "not a VLAN number")
        self.rejects(with_(vlan(port="wan0")), "address is set on this page")
        self.rejects(with_(vlan(port=["lan0"])), "address is set on this page")
        self.rejects(with_(vlan(), vlan("other")), "exists already")
        nested = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "lan0.20": {"mode": "static", "address": "10.5.0.1/24"}}
        self.rejects(with_(vlan(), vlan("other", "lan0.20", 5), interfaces={**LAB["interfaces"], "lan0.20": "LAN"}, interface_addresses=nested), "a VLAN itself")
        long = "enp10s0f1np1"
        self.rejects(with_(vlan(port=long, number=4000), interfaces={**LAB["interfaces"], long: "LAN"}, interface_addresses={long: {"mode": "dhcp"}}), "too long")
        self.rejects(with_({**vlan(), "priority": 8}), "0 to 7")

    def test_vpn(self):
        keys = [base64.b64encode(bytes([n] * 32)).decode() for n in (1, 2)]
        server = {"address": "10.8.0.1/24", "endpoint": "vpn.example.com"}

        def phone(name="phone", address="10.8.0.2", public_key=keys[0]):
            return {"name": name, "address": address, "public_key": public_key}

        def with_(*devices, **more):
            return lab(vpn={**server, **more}, vpn_devices=list(devices))

        config = parse(with_(phone(), phone("laptop", "10.8.0.3", keys[1])))
        self.assertEqual(config.zone_interfaces("VPN"), ["vpn0"])
        files = {**render(config), **render_services(config)}
        self.assertIn(f"ListenPort=51820\n\n[WireGuardPeer]\nPublicKey={keys[0]}\nAllowedIPs=10.8.0.2/32\n", files["05-fwcore-vpn0.netdev"])
        self.assertIn("Address=10.8.0.1/24", files["05-fwcore-vpn0.network"])
        self.assertIn("interface=vpn0", files[DNS_FILE])
        off = parse(with_(phone(), enabled=False))
        self.assertEqual((off.vpn, render(off), off.zone_interfaces("VPN")), (None, {}, []))
        for endpoint in ("", "a b", "x\nPostUp = evil", "vpn.example.com:51820", "-x", "vpn.example.com\n", None):
            self.rejects(with_(endpoint=endpoint), "internet address or name")
        for key in ("", "x" * 44, keys[0][:-1], keys[0] + "\n", base64.b64encode(bytes(32)).decode(), None):
            self.rejects(with_(phone(public_key=key)), "not a WireGuard public key")
        self.rejects(with_(phone(address="10.9.0.2")), "not an address for a device")
        self.rejects(with_(phone(address="10.8.0.1")), "the firewall itself")
        self.rejects(with_(phone(), phone("other", "10.8.0.3")), "same address or key")
        self.rejects(with_(phone(), phone("other", public_key=keys[1])), "same address or key")
        self.rejects(lab(vpn_devices=[phone()]), "set up the VPN first")
        self.rejects(lab(interfaces={**LAB["interfaces"], "vpn0": "LAN"}), "cannot be assigned")
        self.rejects(lab(interfaces={**LAB["interfaces"], "eth9": "VPN"}), "is not one of")
        self.rejects(lab(management={"zones": ["VPN"]}), "is not one of LAN, MGMT")
        self.rejects({**with_(), "interface_addresses": {"lan0": {"mode": "static", "address": "10.8.0.1/16"}}}, "overlaps the network of lan0")
        self.rejects({**with_(port=5000), "port_forwards": [{"name": "game", "protocol": "udp", "port": 5000, "to_zone": "LAN", "to_address": "10.1.0.5"}]}, "already forwarded by 'game'")

    def test_static_routes(self):
        ports = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "wan0": {"mode": "dhcp"}}

        def with_(*routes, **more):
            return lab(**{"interface_addresses": ports, "routes": [{"name": f"r{n}", "destination": d, "gateway": g} for n, (d, g) in enumerate(routes)], **more})

        config = parse(with_(("10.20.0.0/16", "10.1.0.2"), ("10.0.0.0/8", "10.1.0.3")))
        file = render(config)["05-fwcore-lan0.network"]
        self.assertIn("\n\n[Route]\nDestination=10.20.0.0/16\nGateway=10.1.0.2\n\n[Route]\nDestination=10.0.0.0/8\nGateway=10.1.0.3\n", file)
        self.assertNotIn("[Route]", render(config)["05-fwcore-wan0.network"])
        for route, message in ((("0.0.0.0/0", "10.1.0.2"), "gateway of the WAN port"), (("10.20.0.0-10.20.0.9", "10.1.0.2"), "enter one network"), (("10.20.0.1/16", "10.1.0.2"), "host bits"),
                               (("10.20.0.0/16", "10.9.0.2"), "must be in the network of a port"), (("10.20.0.0/16", "10.1.0.1"), "the firewall itself"), (("10.20.0.0/16", "10.1.0.255"), "not an address for a device"),
                               (("10.1.0.0/24", "10.1.0.2"), "directly connected to lan0"), (("10.1.0.7", "10.1.0.2"), "directly connected to lan0"), (("224.0.0.0/3", "10.1.0.2"), "enter one network"), ((5, "10.1.0.2"), "expected an address")):
            self.rejects(with_(route), message)
        self.rejects(with_(("10.20.0.0/16", "10.1.0.2"), ("10.20.0.0/16", "10.1.0.3")), "already")
        self.rejects(with_(("10.20.0.0/16", "10.1.0.2"), interface_addresses={}), "must be in the network of a port")

    def test_vpn_device_file(self):
        def file(everything=False, **more):
            config = parse(lab(vpn={"address": "10.8.0.1/24", "endpoint": "203.0.113.7", "port": 5000}, vpn_devices=[{"name": "p", "address": "10.8.0.2", "public_key": base64.b64encode(bytes([1] * 32)).decode()}],
                               interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, **more))
            return device_file(config, config.vpn.devices[0], "KEY", "SERVER", ports, everything)

        ports = [{"name": n, "addresses": [a]} for n, a in (("lan0", "10.99.0.1/24"), ("dmz0", "10.2.0.1/24"), ("mgmt0", "10.3.0.1/24"), ("wan0", "203.0.113.7/24"), ("eth9", "10.98.0.1/24"), ("vpn0", "10.8.0.1/24"))]
        text = file()
        self.assertIn("PrivateKey = KEY\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1, lan\n", text)
        self.assertIn("Endpoint = 203.0.113.7:5000\nAllowedIPs = 10.1.0.0/24, 10.2.0.0/24, 10.8.0.0/24\n", text)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\n", file(everything=True))
        self.assertIn("10.2.0.0/24, 10.3.0.0/24, 10.8.0.0/24", file(rules=[rule(src_zone="VPN", dst_zone="MGMT")]))
        self.assertIn("10.8.0.0/24, 10.20.0.0/16\n", file(routes=[{"name": "r", "destination": "10.20.0.0/16", "gateway": "10.1.0.2"}]))
        self.assertNotIn("10.3.0.0", file(rules=[rule(src_zone="VPN", dst_zone="MGMT", enabled=False)]))

    def test_vpn_users(self):
        keys = [base64.b64encode(bytes([n] * 32)).decode() for n in (1, 2, 3)]

        def with_(users=({"name": "ana", "groups": ["family"]}, {"name": "ben"}), groups=({"name": "family", "networks": ["lan0"], "internet": True},), **more):
            devices = [{"name": f"{user or 'old'}-{n}", "address": f"10.8.0.{n + 2}", "public_key": keys[n], **({"user": user} if user else {})} for n, user in enumerate(("ana", "ana", None))]
            return lab(**{"vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.7"}, "vpn_devices": devices, "vpn_users": list(users), "vpn_groups": list(groups), **more})

        config = parse(with_())
        first = int(ipaddress.IPv4Address("10.8.0.2"))
        (access,) = config.vpn_access
        self.assertEqual((access.users, access.source, access.networks, access.internet), (("ana",), ((first, first + 1),), ("lan0",), True))
        self.assertEqual([d.user for d in config.vpn.devices], ["ana", "ana", None])
        # A user who is off has no working key. The others stay.
        off = parse(with_(users=[{"name": "ana", "groups": ["family"], "enabled": False}]))
        self.assertEqual([d.name for d in off.vpn.devices], ["old-2"])
        # Rules name users and user groups. One without a key is nobody, never everybody.
        named = parse(with_(rules=[rule(name=n, src_zone="VPN", dst_zone="LAN", source=[n]) for n in ("ana", "family", "ben")]))
        self.assertEqual([r.source for r in named.rules], [((first, first + 1),), ((first, first + 1),), ((0, 0),)])
        self.assertEqual(parse(with_(groups=[{"name": "family"}, {"name": "empty", "networks": ["lan0"]}])).vpn_access[1].source, ((0, 0),))
        self.rejects(with_(users=[]), "the VPN user 'ana' does not exist")
        self.rejects(with_(users=[{"name": "ana", "groups": ["x"]}]), "the VPN user group 'x' does not exist")
        self.rejects(with_(users=[{"name": "ana"}, {"name": "family"}]), "already uses this name")
        self.rejects(with_(addresses=[{"name": "ana", "value": "10.1.0.5"}]), "already used by an address")
        self.rejects(with_(address_groups=[{"name": "family", "members": ["10.1.0.5"]}]), "used twice")
        for change, message in (({"networks": ["wan0"]}, "not one of your networks"), ({"networks": ["vpn0"]}, "not one of your networks"), ({"devices": ["02:00:00:00:00:01"]}, "hardware .MAC. address does not work"),
                                ({"services": ["x"]}, "does not exist"), ({"internet": "yes"}, "internet"), ({"more": 1}, "more")):
            self.rejects(with_(groups=[{"name": "family", **change}]), message)

        ports = [{"name": n, "addresses": [a]} for n, a in (("lan0", "10.99.0.1/24"), ("mgmt0", "10.3.0.1/24"))]
        text = [device_file(c, c.vpn.devices[n], "KEY", "SERVER", ports, False) for c in [parse(with_(groups=[{"name": "family", "networks": ["mgmt0"], "devices": ["10.2.0.9", "10.99.0.5"]}]))] for n in (0, 2)]
        self.assertIn("AllowedIPs = 10.2.0.9/32, 10.3.0.0/24, 10.8.0.0/24, 10.99.0.0/24\n", text[0])
        self.assertIn("AllowedIPs = 10.8.0.0/24, 10.99.0.0/24\n", text[1])

    def test_any_is_reserved(self):
        self.rejects(lab(rules=[rule(name="any")]), "reserved")

    def test_interface_names_are_strict(self):
        for iface in ["lo", "lan*", 'a"b', "a b", "", "a" * 16, "a\n"]:
            with self.subTest(iface=iface):
                self.rejects(lab(interfaces={iface: "LAN"}), "cannot be assigned")

    def test_bad_addresses(self):
        for value in ["10.0.0.256", "10.0.0.1/24", "10.0.0.9-10.0.0.1", "host.example", "", None, 7, ["10.0.0.1"]]:
            with self.subTest(value=value):
                with self.assertRaises(ConfigError):
                    parse(lab(addresses=[{"name": "a", "value": value}], rules=[], port_forwards=[]))

    def test_ipv6_addresses_are_refused_with_a_reason(self):
        for value in ["2001:db8::1", "2001:db8::/32"]:
            with self.subTest(value=value):
                self.rejects(lab(addresses=[{"name": "a", "value": value}], rules=[]), "enter an IPv4 address here")

    def test_bad_ports(self):
        for port in [0, 65536, -1, True, "80", "9-1", "1-70000", 1.5, None]:
            with self.subTest(port=port):
                with self.assertRaises(ConfigError):
                    parse(lab(services=[{"name": "s", "protocol": "tcp", "ports": [port]}], rules=[]))

    def test_templates_are_checked(self):
        self.rejects(lab(isolated_devices=[{"name": "tv", "address": "fd00::1"}]), "enter an IPv4 address here")
        self.rejects(lab(isolated_devices=[{"name": "tv", "address": "nobody"}]), "'nobody' does not exist")
        self.rejects(lab(guest_networks=[{"name": "g", "zone": "WAN", "address": "10.0.0.1"}]), "is not one of LAN, DMZ, MGMT")

    def test_unknown_reference_is_refused(self):
        self.rejects(lab(rules=[rule(source=["nobody"])]), "'nobody' does not exist")
        self.rejects(lab(rules=[rule(services=["nothing"])]), "'nothing' does not exist")
        self.rejects(lab(isolated=["nobody"]), "'nobody' does not exist")

    def test_empty_group_does_not_become_any(self):
        self.rejects(lab(address_groups=[{"name": "g", "members": []}]), "at least one member")

    def test_group_and_address_cannot_share_a_name(self):
        self.rejects(lab(address_groups=[{"name": "lan-net", "members": ["web-server"]}]), "already uses")

    def test_misspelled_field_is_refused(self):
        self.rejects(lab(rules=[rule(sorce=["lan-net"])]), "unknown field 'sorce'")

    def test_management_is_never_open_to_wan_or_dmz(self):
        for zone in ["WAN", "DMZ"]:
            self.rejects(lab(management={"zones": [zone]}), "is not one of LAN, MGMT")

    def test_duplicates(self):
        self.rejects(lab(rules=[rule(), rule()]), "used twice")
        forward = LAB["port_forwards"][0]
        self.rejects(lab(port_forwards=[forward, {**forward, "name": "other"}]), "already forwarded by 'public-web'")
        with self.assertRaisesRegex(ConfigError, "'eth0' appears twice"):
            loads('{"version": 1, "interfaces": {"eth0": "WAN", "eth0": "LAN"}}')

    def test_wrong_shapes_raise_config_error(self):
        for data in [None, [], 5, {}, {"version": 2, "interfaces": {}}, {"version": True, "interfaces": {}},
                     {"version": 1, "interfaces": []}, lab(rules={}), lab(rules=["x"]), lab(rules=[rule(source="lan-net")]),
                     lab(rules=[rule(log="yes")]), lab(rules=[rule(action=["allow"])]), lab(isolated=[["x"]])]:
            with self.subTest(data=str(data)[:60]):
                with self.assertRaises(ConfigError):
                    parse(data)
        with self.assertRaises(ConfigError):
            loads("{not json")


if __name__ == "__main__":
    unittest.main()
