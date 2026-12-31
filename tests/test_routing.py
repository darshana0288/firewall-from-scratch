"""Dynamic routing: the settings of FRRouting, the rules, and what it says."""
import json
import unittest

from fwcore import routing
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

KEY = "s" + "a" * 24
PORTS = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}, "wan0": {"mode": "dhcp"}}
OSPF = {"networks": ["lan0"], "secret": KEY}
BGP = {"as": 65001, "neighbors": [{"name": "core", "address": "10.1.0.9", "as": 65002, "secret": KEY}]}


def using(**item):
    return parse(lab(interface_addresses=PORTS, routing={"announce": ["dmz0"], **item}))


class RoutingTest(unittest.TestCase):
    def test_what_is_refused(self):
        for item, message in (({}, "OSPF, BGP or RIP"), ({"ospf": {"networks": []}}, "needs a network"), ({"ospf": {"networks": ["wan0"]}}, "fixed address"), ({"ospf": {**OSPF, "area": -1}}, "area"), ({"announce": ["mgmt0"], "ospf": OSPF}, "fixed address"),
                              ({"bgp": {"as": 0, "neighbors": []}}, "AS number"), ({"bgp": {"as": 65001, "neighbors": []}}, "at least one"), ({"bgp": {"as": 65001, "neighbors": [{"name": "a", "address": "10.1.0.1", "as": 1}]}}, "itself"),
                              ({"bgp": {"as": 65001, "neighbors": [{"name": "a", "address": "10.1.0.9", "as": True}]}}, "AS number"), ({"ospf": {**OSPF, "secret": "text"}}, "type the password")):
            with self.subTest(item), self.assertRaisesRegex(ConfigError, message):
                using(**item)

    def test_the_rules(self):
        script = compile_config(using(ospf=OSPF, bgp=BGP))
        self.assertIn('iifname { "lan0" } ip protocol ospf counter accept', script)
        self.assertIn("ip saddr 10.1.0.9 tcp dport 179 counter accept", script)
        self.assertLess(script.index("ip protocol ospf"), script.index("announcements"))
        self.assertNotIn("ospf", compile_config(parse(lab())))

    def test_the_settings(self):
        chosen = json.loads(routing.render(using(ospf=OSPF, bgp=BGP))["routing.json"])
        files = routing.settings(chosen, lambda name: "pw")
        for part in ("interface lan0\n ip ospf area 0\n", "message-digest-key 1 md5 pw", "router-id 10.2.0.1", "ip prefix-list ours seq 5 permit 10.2.0.0/24"):
            self.assertIn(part, files["ospfd"])
        for part in ("router bgp 65001", " neighbor 10.1.0.9 remote-as 65002", "neighbor 10.1.0.9 password pw", "neighbor 10.1.0.9 route-map ours out"):
            self.assertIn(part, files["bgpd"])
        for bad in ("x" * 17, "a b", "a\nb"):
            with self.assertRaises(ValueError):
                routing.settings({**chosen, "bgp": None}, lambda name, bad=bad: bad)
        self.assertEqual(set(routing.settings({**chosen, "ospf": None}, lambda name: "pw")), {"zebra", "bgpd"})
        self.assertEqual(routing.render(parse(lab())), {})

    def test_rip(self):
        with self.assertRaisesRegex(ConfigError, "RIP needs a network"):
            using(rip={"networks": []})
        config = using(rip={"networks": ["lan0"], "secret": KEY})
        self.assertIn('iifname { "lan0" } udp sport 520 udp dport 520 counter accept', compile_config(config))
        chosen = json.loads(routing.render(config)["routing.json"])
        files = routing.settings(chosen, lambda name: "pw")
        self.assertEqual(set(files), {"zebra", "ripd"})
        for part in ("  key-string pw\n", " ip rip authentication mode md5", "router rip\n version 2\n network lan0\n redistribute connected route-map ours", "permit 10.2.0.0/24"):
            self.assertIn(part, files["ripd"])
        with self.assertRaises(ValueError):
            routing.settings(chosen, lambda name: "a\nb")
        text = "  Routing for Networks:\n    lan0\n  Routing Information Sources:\n    Gateway          BadPackets BadRoutes  Distance Last Update\n    10.1.0.7                 0         0       120   00:00:12\n    10.1.0.8                 4         0       120   00:00:02\n  Distance: (default is 120)\n"
        self.assertEqual([(n["address"], n["up"]) for n in routing.rip_neighbors(text, [])], [("10.1.0.7", True), ("10.1.0.8", False)])
        self.assertTrue(all(n["up"] for n in routing.rip_neighbors(text, [{"from": "RIP", "gateway": "10.1.0.8"}])))

    def test_what_frrouting_says(self):
        chosen = {"bgp": {"neighbors": [{"name": "core", "address": "10.1.0.9"}, {"name": "b", "address": "10.1.0.8"}]}}
        found = routing.neighbors(chosen, {"neighbors": {"10.9.9.9": [{"nbrState": "Full/DR", "ifaceAddress": "10.1.0.7", "ifaceName": "lan0:10.1.0.1"}]}}, {"peers": {"10.1.0.9": {"state": "Established", "pfxRcd": 3}}})
        self.assertEqual([(n["kind"], n["address"], n["up"]) for n in found], [("OSPF", "10.1.0.7", True), ("BGP", "10.1.0.9", True), ("BGP", "10.1.0.8", False)])
        hop = {"ip": "10.1.0.7", "active": True, "interfaceName": "lan0"}
        routes = {"10.30.0.0/16": [{"protocol": "ospf", "selected": True, "installed": True, "nexthops": [hop]}], "10.4.0.0/16": [{"protocol": "bgp", "selected": True, "installed": True, "nexthops": [hop]}], "10.1.0.0/24": [{"protocol": "connected", "selected": True, "installed": True, "nexthops": []}],
                  "10.5.0.0/16": [{"protocol": "bgp", "nexthops": [hop]}]}
        self.assertEqual([r["network"] for r in routing.learned(routes)], ["10.4.0.0/16", "10.30.0.0/16"])


if __name__ == "__main__":
    unittest.main()
