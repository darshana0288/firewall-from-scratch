import json
import re
import unittest
from pathlib import Path

from fwcore import addresses, filter
from fwcore.apps import APPS
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

PORTS = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "wan0": {"mode": "static", "address": "198.51.100.1/24"}},
         "network_services": {"lan0": {"dhcp": {"from": "10.1.0.100", "to": "10.1.0.150"}}},
         "reservations": [{"name": "pc", "mac": "00:15:5d:01:02:03", "address": "10.1.0.20"}]}


def decoy(address):
    return lab(**PORTS, decoys=[{"name": "nas", "address": address}])


class DecoyTest(unittest.TestCase):
    def test_the_port_gets_the_address_and_the_rules_come_first(self):
        config = parse(decoy("10.1.0.200"))
        files = addresses.render(config)
        self.assertIn("Address=10.1.0.1/24\nAddress=10.1.0.200/32\n", files["05-fwcore-lan0.network"])
        self.assertNotIn("/32", files["05-fwcore-wan0.network"])
        script = compile_config(config)
        self.assertLess(script.index("deny *decoy"), script.index("established"))
        self.assertIn("ip daddr { 10.1.0.200 } counter drop", script)

    def test_only_a_free_address_in_an_own_network(self):
        for address, message in (("10.1.0.1", "firewall itself"), ("10.1.0.120", "DHCP gives out"), ("10.1.0.20", "fixed address"), ("10.9.0.1", "one of your networks"),
                                 ("198.51.100.7", "one of your networks"), ("10.1.0.255", ""), ("x", "IPv4")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(decoy(address))


class AppsTest(unittest.TestCase):
    def test_an_app_is_blocked_by_the_names_of_its_servers(self):
        chosen = {"networks": ["lan0"], "apps": ["YouTube"], "allow": ["youtu.be"], "block": ["tiktok.com"]}
        wanted = json.loads(filter.render(parse(lab(**PORTS, dns_filter=chosen)))[filter.FILTER_FILE])
        self.assertEqual(set(wanted["block"]), set(APPS["YouTube"].split()) - {"youtu.be"} | {"tiktok.com"})
        with self.assertRaisesRegex(ConfigError, "apps"):
            parse(lab(**PORTS, dns_filter={**chosen, "apps": ["Nothing"]}))
        page = (Path(filter.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
        self.assertLessEqual(set(json.loads(re.search(r"BLOCKABLE = (\[.*?\])", page)[1])), set(APPS))


if __name__ == "__main__":
    unittest.main()
