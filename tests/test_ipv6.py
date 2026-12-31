"""IPv6: who may use it, the rules, and the settings of the ports. Real traffic is in tests/netns."""
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from fwcore import addresses, countries, ipv6, lists, monitor, services
from fwcore.compiler import Six, compile_config
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab, rule

PORTS = {"wan0": {"mode": "dhcp"}, "lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}}
FIXED = {"address": "2001:db8:1::2/64", "gateway": "2001:db8:1::1", "prefix": "2001:db8:5::/56"}
PC, TV, PHONE = (f"02:00:00:00:00:0{n}" for n in (1, 2, 3))
KNOWN = [("lan0", PC, "10.1.0.10"), ("lan0", TV, "10.1.0.20"), ("dmz0", PHONE, "10.2.0.30"), ("mgmt0", PC, "10.3.0.10")]


def config(networks=("lan0",), six=None, **more):
    return parse(lab(**{"interface_addresses": PORTS, "ipv6": {"port": "wan0", "networks": list(networks), **(six or {})}, "rules": [rule()], "isolated": [], **more}))


def chain(script, name="ipv6_forward"):
    found = re.search(rf"chain {name} \{{\n(.*?)\n\t\}}", script, re.S)
    return found[1] if found else ""


class Ipv6Test(unittest.TestCase):
    def names(self, chosen, known=KNOWN):
        return sorted(mac[-1] for _, mac in ipv6.allowed(chosen, known))

    def test_a_rule_for_a_part_of_a_zone(self):
        self.assertIn("rule r", chain(compile_config(config(rules=[rule(from_networks=["lan0"], to_networks=["wan0"])]))))
        two = {"lan0": "LAN", "lan1": "LAN", "dmz0": "DMZ", "mgmt0": "MGMT", "wan0": "WAN", "wan1": "WAN"}
        for part in ({"from_networks": ["lan1"]}, {"to_networks": ["wan1"]}):
            self.assertNotIn("rule r", chain(compile_config(config(interfaces=two, rules=[rule(**part)]))))
        # A block rule for another network takes IPv6 from nobody here.
        self.assertEqual(self.names(config(interfaces=two, rules=[rule(action="deny", source=["blocked-pc"], from_networks=["lan1"])])), ["1", "2"])

    def test_who_may_use_it(self):
        self.assertEqual(self.names(config()), ["1", "2"])
        self.assertEqual(self.names(config(["lan0", "dmz0"])), ["1", "2", "3"])
        self.assertEqual(self.names(parse(lab(interface_addresses=PORTS))), [])
        tv = {"addresses": [{"name": "tv", "value": "10.1.0.20"}, {"name": "tvmac", "value": TV}, {"name": "all", "value": "10.1.0.0/24"}], "address_groups": []}
        for more in ({"rules": [rule(source=["tv"], action="deny")]}, {"rules": [rule(source=["tvmac"], action="reject", schedule={"days": ["mon"], "from": "20:00", "to": "21:00"})]}, {"isolated": ["tv"]},
                     {"limits": [{"name": "slow", "devices": ["tv"], "down": 1}]}, {"network_templates": [{"name": "kids", "devices": ["tvmac"], "block": ["a.org"]}], "network_services": {"lan0": {}}},
                     {"guest_networks": [{"name": "g", "zone": "LAN", "address": "10.1.0.16/28"}]}):
            with self.subTest(more):
                self.assertEqual(self.names(config(**{**tv, **more})), ["1"])
        # What is not about the internet, only allows, or is for the whole network, says nothing about one device.
        for more in ({"rules": [rule(source=["tv"], action="deny", dst_zone="DMZ")]}, {"rules": [rule(source=["tv"])]}, {"rules": [rule(source=["all"], action="deny")]}, {"rules": [rule(source=["tv"], action="deny", enabled=False)]}):
            with self.subTest(more):
                self.assertEqual(self.names(config(**{**tv, **more})), ["1", "2"])
        # A device with two addresses, one of them with a rule.
        self.assertEqual(self.names(config(**tv, rules=[rule(source=["tv"], action="deny")]), [("lan0", PC, "10.1.0.10"), ("lan0", PC, "10.1.0.20")]), [])

    def test_networks_with_settings_of_their_own_stay_on_ipv4(self):
        limited = config(["lan0", "dmz0"], limits=[{"name": "slow", "networks": ["lan0"], "down": 1}])
        self.assertEqual((ipv6.networks(limited), ipv6.waiting(limited)), (["dmz0"], {"lan0": "it has a speed limit"}))
        self.assertNotIn("SendRA", addresses.render(limited)["05-fwcore-lan0.network"])
        self.assertIn('iifname { "dmz0" }', chain(compile_config(limited)))
        self.assertNotIn("lan0", chain(compile_config(limited)))

    def test_rules(self):
        self.assertNotIn("ipv6_forward", compile_config(parse(lab())))
        web = [{"name": "web", "protocol": "tcp", "ports": [443]}, {"name": "ping", "protocol": "icmp"}]
        script = compile_config(config(services=web, port_forwards=[], rules=[rule(name="a", services=["web", "ping"]), rule(name="b", dst_zone="DMZ"), rule(name="c", source=["pc"], action="deny"), rule(name="d", destination=["pc"], action="deny")],
                                       addresses=[{"name": "pc", "value": "10.1.0.10"}], address_groups=[]), six=Six(frozenset({("lan0", PC), ("gone0", TV)})))
        lines = chain(script)
        self.assertIn(f'elements = {{ "lan0" . {PC} }}', script)
        self.assertIn('iifname { "lan0" } oifname "wan0" tcp dport { 443 } counter accept comment "rule a"', lines)
        self.assertIn('icmpv6 type echo-request counter accept comment "rule a"', lines)
        self.assertEqual([word for word in ("rule b", "rule c", "rule d") if word in lines], [])
        self.assertTrue(lines.endswith('comment "default deny"'))
        self.assertLess(lines.index("@ipv6_devices"), lines.index("established"))
        # The old block stays behind it, so whatever falls through is dropped.
        for name in ("input", "forward"):
            self.assertRegex(chain(script, name), r"(?s)jump ipv6_\w+\n.*?ipv6 blocked")

    def test_openings(self):
        web = {"name": "web", "network": "lan0", "device": "2001:db8:5:0:1::25", "protocol": "tcp", "port": 443}
        for change, message in (({"network": "dmz0"}, "turn on IPv6"), ({"device": "10.1.0.5"}, "IPv6 address"), ({"device": "fe80::25"}, "internet can reach"), ({"device": "2001:db8:5::"}, "internet can reach"), ({"port": 0}, "port"), ({"protocol": "icmp"}, "protocol")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, message):
                config(six={"openings": [{**web, **change}]})
        script = compile_config(config(six={"openings": [web]}, countries={"codes": ["NL"], "incoming": True, "outgoing": False}), six=Six(countries=((1, 2),)))
        self.assertIn('iifname "wan0" oifname "lan0" ip6 daddr & ::ffff:ffff:ffff:ffff == ::1:0:0:25 tcp dport 443 counter accept comment "opening web"', chain(script))
        self.assertLess(chain(script).index("ip6 saddr @countries6 counter drop"), chain(script).index("opening web"))

    def test_countries_lists_and_filters(self):
        bad = {"name": "bad", "url": "https://www.spamhaus.org/drop/drop_v6.json"}
        script = compile_config(config(countries={"codes": ["NL"]}, address_lists=[bad], rules=[rule(destination=["bad"], action="deny"), rule(name="r2")], network_services={"lan0": {}}, dns_filter={"networks": ["lan0"], "lists": ["ads"]}),
                                six=Six(countries=((1, 2),), lists={"bad": ((5, 5),)}))
        for text in ("elements = { ::1-::2 }", "elements = { ::5 }", "ip6 daddr @countries6", "ip6 daddr @list6_0 counter drop", "2606:4700:4700::1111", "th dport { 53, 853 }"):
            self.assertIn(text, script)
        only_from = compile_config(config(address_lists=[bad], rules=[rule(name="no", source=["bad"], action="deny"), rule(name="r2", source=["bad"])]))
        self.assertIn('counter drop comment "rule no"', chain(only_from))
        self.assertNotIn("rule r2", chain(only_from))

    def test_settings_of_the_ports(self):
        files = addresses.render(config(["lan0", "dmz0"]))
        wan, lan, dmz = (files[f"05-fwcore-{name}.network"] for name in ("wan0", "lan0", "dmz0"))
        for text in ("LinkLocalAddressing=ipv6", "IPv6AcceptRA=yes", "DHCP=yes", "PrefixDelegationHint=::/56", "[DHCPv4]\nRouteMetric=100"):
            self.assertIn(text, wan)
        for text in ("IPv6SendRA=yes", "DHCPPrefixDelegation=yes", "UplinkInterface=wan0", "EmitDNS=no", "IPv6AcceptRA=no", "DHCP=no"):
            self.assertIn(text, lan)
        files = addresses.render(config(["lan0", "dmz0"], FIXED))
        wan, lan, dmz = (files[f"05-fwcore-{name}.network"] for name in ("wan0", "lan0", "dmz0"))
        self.assertIn("Address=2001:db8:1::2/64\nGateway=2001:db8:1::1\nDHCP=ipv4", wan)
        self.assertIn("Address=2001:db8:5::1/64", lan)
        self.assertIn("[IPv6Prefix]\nPrefix=2001:db8:5:1::/64", dmz)
        self.assertIn("LinkLocalAddressing=no\nIPv6AcceptRA=no", addresses.render(parse(lab(interface_addresses=PORTS)))["05-fwcore-lan0.network"])

    def test_what_is_refused(self):
        for six, message in (({"port": "lan0"}, "not an internet port"), ({"port": "wan0", "networks": ["wan0"]}, "not one of your networks"), ({"port": "wan0", "networks": ["mgmt0"]}, "not one of your networks"),
                             ({"port": "wan0", "address": "2001:db8::1/64"}, "as your provider"), ({"port": "wan0", **FIXED, "gateway": "2001:db8:7::1"}, "gateway"), ({"port": "wan0", **FIXED, "prefix": "2001:db8:1::/56"}, "own networks"),
                             ({"port": "wan0", **FIXED, "prefix": "2001:db8:5::/64", "networks": ["lan0", "dmz0"]}, "1 networks only"), ({"port": "wan0", **FIXED, "prefix": "2001:db8:5::/72"}, "own networks")):
            with self.subTest(six), self.assertRaisesRegex(ConfigError, message):
                parse(lab(interface_addresses=PORTS, ipv6=six))
        with self.assertRaisesRegex(ConfigError, "on the page Network first"):
            parse(lab(interface_addresses={}, ipv6={"port": "wan0"}))

    def test_the_engine_learns_the_devices(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        kernel, now = FakeKernel(), [100.0]
        kernel.ports |= {name: [] for name in PORTS}
        engine = Engine(Store(folder.name), kernel, lambda: now[0])
        self.assertIsNone(engine.follow_ipv6())
        kernel.near = [("lan0", PC, "10.1.0.10"), ("wan0", TV, "198.51.100.1")]
        engine.apply(json.dumps(lab(interface_addresses=PORTS, ipv6={"port": "wan0", "networks": ["lan0"]}, isolated=[], addresses=[{"name": "tv", "value": "10.1.0.20"}], address_groups=[], rules=[rule(source=["tv"], action="deny", name="no"), rule()])), 600)
        self.assertTrue(kernel.six)
        self.assertIn(PC, kernel.script)
        self.assertEqual((engine.follow_ipv6(), kernel.allowed), (5, {("lan0", PC)}))
        kernel.near, kernel.allowed = [("lan0", TV, "10.1.0.21")], None  # the PC is quiet, and stays known
        engine.follow_ipv6()
        self.assertEqual(kernel.allowed, {("lan0", PC), ("lan0", TV)})
        kernel.near = [("lan0", TV, "10.1.0.20")]
        engine.follow_ipv6()
        self.assertEqual(kernel.allowed, {("lan0", PC)})

    def test_lists_with_ipv6(self):
        text = "2001:db8::/32 ; x\n2a00::1\n1.2.3.4\nfe80\n::ffff\nnot:one\n"
        self.assertEqual(lists.parse6(text), ((0xFFFF, 0xFFFF), (0x20010DB8 << 96, (0x20010DB9 << 96) - 1), (0x2A00 << 112 | 1, 0x2A00 << 112 | 1)))
        self.assertEqual(lists.parse("2001:db8::/32\n"), ())
        both = "".join(f"1.0.{n}.0,1.0.{n}.9,A{chr(65 + n % 26)}\n" for n in range(26)) + "2a00::,2a00::ff,AA\n"
        self.assertEqual(countries.parse(both, True), {"AA": [(0x2A00 << 112, (0x2A00 << 112) + 255)]})

    def test_names_of_our_own_have_no_other_answer(self):
        text = services.render(parse(lab(interface_addresses=PORTS, network_services={"lan0": {}}, dns_names=[{"name": "cloud.home.org", "address": "10.1.0.5"}, {"name": "nas", "address": "10.1.0.6"}])))[services.DNS_FILE]
        self.assertIn("local=/cloud.home.org/\nhost-record=cloud.home.org,10.1.0.5", text)
        self.assertEqual(text.count("local=/"), 2)

    def test_activity_counts_it_for_the_same_device(self):
        activity = monitor.Activity(lambda: 7200)
        activity.watch(["10.1.0.0/24"])
        activity.other_names = {"2a00::10": "10.1.0.10"}
        activity.learn("10.1.0.10", "www.example.org", "2606:2800::1")
        activity.count([monitor.Flow(1, "2a00::10", "2606:2800::1", 443, 10, 90), monitor.Flow(2, "2a00::11", "2606:2800::1", 443, 10, 90), monitor.Flow(3, "2a00::10", "fe80::1", 443, 10, 90)])
        self.assertEqual(activity.take(), [(7200, "10.1.0.10", "example.org", 90, 10)])

    def test_nft_understands_it(self):
        if subprocess.run(["unshare", "-n", "nft", "list", "ruleset"], capture_output=True).returncode:
            self.skipTest("needs root and nft")
        script = compile_config(config(["lan0", "dmz0"], countries={"codes": ["NL"]}, network_services={"lan0": {}}, dns_filter={"networks": ["lan0"], "lists": ["ads"]}, address_lists=[{"name": "bad", "url": "https://a.org/x"}],
                                       rules=[rule(destination=["bad"], action="deny", log=True), rule(name="r2")]), six=Six(frozenset({("lan0", PC)}), ((1, 9),), {"bad": ((5, 5), (7, 9))}))
        done = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
