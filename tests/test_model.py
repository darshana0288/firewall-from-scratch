import copy
import json
import unittest
from pathlib import Path

from fwcore.addresses import render
from fwcore.model import ConfigError, Service, loads, merge, parse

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
                self.rejects(lab(addresses=[{"name": "a", "value": value}], rules=[]), "IPv6 is not supported yet")

    def test_bad_ports(self):
        for port in [0, 65536, -1, True, "80", "9-1", "1-70000", 1.5, None]:
            with self.subTest(port=port):
                with self.assertRaises(ConfigError):
                    parse(lab(services=[{"name": "s", "protocol": "tcp", "ports": [port]}], rules=[]))

    def test_templates_are_checked(self):
        self.rejects(lab(isolated_devices=[{"name": "tv", "address": "fd00::1"}]), "IPv6 is not supported yet")
        self.rejects(lab(isolated_devices=[{"name": "tv", "address": "blocked-pc"}]), "not an IPv4 address|IPv4")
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
