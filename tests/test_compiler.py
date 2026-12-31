import base64
import copy
import shutil
import subprocess
import unittest
import os
import time

from fwcore.compiler import compile_config, rules_on
from fwcore.model import ConfigError, parse
from tests.test_model import LAB, lab, rule


def text(data):
    return compile_config(parse(data))


def chain(ruleset, name):
    return ruleset.split(f"\tchain {name} {{\n")[1].split("\n\t}")[0]


class CompilerTest(unittest.TestCase):
    def test_replaces_only_our_table(self):
        out = text(LAB)
        self.assertTrue(out.startswith("table inet fwcore\ndelete table inet fwcore\ntable inet fwcore {\n"))
        self.assertNotIn("flush ruleset", out)
        self.assertEqual(out.count("table "), 5)  # and the two others only if they are there

    def test_default_drop_and_order_of_checks(self):
        for name in ["input", "forward"]:
            body = chain(text(LAB), name)
            self.assertIn("policy drop;", body)
            positions = [body.index(part) for part in
                         ["nfproto ipv6 counter drop", "ip saddr @isolated counter drop", "ct state established", "default deny"]]
            self.assertEqual(positions, sorted(positions))

    def test_rule_order_is_kept(self):
        body = chain(text(LAB), "forward")
        self.assertLess(body.index("rule block-pc-web"), body.index("rule lan-to-internet"))
        self.assertLess(body.index("rule lan-to-dmz-web"), body.index("forward public-web"))

    def test_rule_for_a_part_of_a_zone(self):
        ports = {"lan0": "LAN", "lan1": "LAN", "wan0": "WAN", "wan1": "WAN"}
        out = chain(text(lab(interfaces=ports, rules=[rule(from_networks=["lan1"], to_networks=["wan0"])])), "forward")
        self.assertIn('iifname "lan1" oifname "wan0"', out.replace("{ ", "").replace(" }", ""))
        self.assertNotIn("lan0", "".join(line for line in out.splitlines() if "rule r" in line))
        for wrong in ({"from_networks": ["wan0"]}, {"to_networks": ["lan0"]}, {"from_networks": ["eth9"]}, {"from_networks": "lan0"}):
            with self.assertRaises(ConfigError):
                parse(lab(interfaces=ports, rules=[rule(**wrong)]))

    def test_rule_for_several_zones(self):
        out = chain(text(lab(rules=[rule(name="r", src_zone="INSIDE", dst_zone="INSIDE", action="deny"), rule(name="s", src_zone="ANY", dst_zone="WAN", action="deny")])), "forward")
        inside = 'iifname { "dmz0", "lan0", "mgmt0" } oifname { "dmz0", "lan0", "mgmt0" }'
        self.assertIn(inside, out)
        self.assertIn('iifname { "dmz0", "lan0", "mgmt0", "wan0" } oifname { "wan0" }', out)
        with self.assertRaisesRegex(ConfigError, "zone WAN"):
            parse(lab(rules=[rule(src_zone="INSIDE", from_networks=["wan0"])]))

    def test_log_does_not_carry_the_verdict(self):
        lines = [l for l in text(LAB).splitlines() if "limit rate" in l]
        self.assertTrue(lines)
        for line in lines:
            self.assertNotRegex(line, r"accept|drop|reject with")

    def test_disabled_rule_and_empty_zone_emit_nothing(self):
        self.assertNotIn("rule r", text(lab(rules=[rule(enabled=False)])))
        self.assertNotIn("rule r", text(lab(interfaces={"lan0": "LAN"}, rules=[rule()])))

    def test_overlapping_members_are_merged(self):
        out = text(lab(rules=[rule(source=["lan-net", "blocked-pc"])]))
        self.assertIn("ip saddr { 10.1.0.0-10.1.0.255 }", out)

    def test_speed_limits(self):
        night, evening, noon = {"days": ["wed"], "from": "20:00", "to": "21:00"}, *(time.struct_time((2026, 12, 30, hour, 30, 0, 2, 364, 0)) for hour in (20, 12))
        config = parse(lab(limits=[{"name": "kids", "devices": ["10.1.0.5"], "down": 2.5}, {"name": "tv", "devices": ["10.1.0.6"], "up": 1, "together": True, "schedule": night}]))
        text = compile_config(config, evening)
        self.assertIn("update @limit_0_down_speed { ip daddr limit rate over 312500 bytes/second burst 100000 bytes } counter drop", text)
        self.assertNotIn("goto limit_0_up", text)
        forward = text[text.index("chain forward"):]
        self.assertLess(forward.index("jump limit_1"), forward.index("ct state established"))  # open connections too
        self.assertNotIn("limit_1", compile_config(config, noon))
        self.assertEqual((rules_on(config, noon), rules_on(config, evening)), ((), ("speed limit tv",)))
        for wrong in ({}, {"down": 0}, {"down": "10"}, {"down": True}, {"up": float("nan")}, {"up": 1, "together": 1}, {"devices": [], "up": 1}):
            with self.assertRaises(ConfigError, msg=wrong):
                parse(lab(limits=[{"name": "kids", "devices": ["10.1.0.5"], **wrong}]))

    def test_whole_internet_means_no_address_match(self):
        data = lab(addresses=[{"name": "all", "value": "0.0.0.0/0"}], rules=[rule(source=["all"])])
        self.assertIn('oifname { "wan0" } counter accept comment "rule r"', text(data))

    def test_vpn_groups_reach_only_what_was_chosen(self):
        key = lambda n: base64.b64encode(bytes([n] * 32)).decode()
        more = {"vpn": {"address": "10.8.0.1/24", "endpoint": "vpn.example.com"}, "vpn_users": [{"name": "ana", "groups": ["staff", "web"]}, {"name": "ben", "groups": ["web"]}],
                "vpn_devices": [{"name": n, "address": a, "public_key": key(k), "user": n} for k, (n, a) in enumerate((("ana", "10.8.0.2"), ("ben", "10.8.0.9")), 1)],
                "services": [{"name": "rdp", "protocol": "tcp", "ports": [3389]}],
                "vpn_groups": [{"name": "staff", "networks": ["lan0"], "devices": ["10.2.0.9"], "services": ["rdp"]}, {"name": "web", "internet": True}]}
        out = text(lab(rules=[rule(name="stop", action="deny", src_zone="VPN", dst_zone="LAN")], outbound_nat=[], **more))
        forward = chain(out, "forward")
        self.assertIn('iifname "vpn0" ip saddr { 10.8.0.2 } oifname { "lan0" } tcp dport { 3389 } counter accept comment "vpn group staff"', forward)
        self.assertIn('ip daddr { 10.2.0.9 } tcp dport { 3389 } counter accept comment "vpn group staff"', forward)
        self.assertIn('iifname "vpn0" ip saddr { 10.8.0.2, 10.8.0.9 } oifname { "wan0" } counter accept comment "vpn group web"', forward)
        self.assertLess(forward.index("rule stop"), forward.index("vpn group"))  # a rule can still block
        self.assertIn('iifname "vpn0" ip saddr { 10.8.0.2, 10.8.0.9 } oifname { "wan0" } masquerade comment "vpn group web"', chain(out, "postrouting"))
        self.assertNotIn("staff", chain(out, "postrouting"))
        self.assertNotIn("vpn", text(lab(rules=[], outbound_nat=[], **{**more, "vpn": {**more["vpn"], "enabled": False}})))

    def test_vpn_is_open_on_the_internet_side_only(self):
        vpn = {"address": "10.8.0.1/24", "endpoint": "vpn.example.com", "port": 5000}
        out = text(lab(vpn=vpn, rules=[rule(src_zone="VPN", dst_zone="LAN")], outbound_nat=[{"name": "n", "src_zone": "VPN"}]))
        self.assertIn('iifname { "wan0" } udp dport 5000 counter accept comment "vpn"', chain(out, "input"))
        self.assertIn('iifname { "vpn0" } oifname { "lan0" }', chain(out, "forward"))
        self.assertIn('iifname { "vpn0" } oifname { "wan0" } masquerade', chain(out, "postrouting"))
        self.assertNotIn("vpn", text(lab(vpn={**vpn, "enabled": False}, rules=[rule(src_zone="VPN", dst_zone="LAN")])))

    def test_dns_filter_catches_every_lookup(self):
        def with_(**more):
            return text(lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={"lan0": {}},
                            guest_networks=[{"name": "visitors", "zone": "LAN", "address": "10.1.0.128/25"}], dns_filter={"networks": ["lan0"], **more}))

        out = with_()
        self.assertIn('iifname { "lan0" } meta l4proto { tcp, udp } th dport 53 counter redirect to :5300', chain(out, "prerouting"))
        self.assertIn('iifname { "lan0" } ct status dnat meta l4proto { tcp, udp } th dport 5300 counter accept', chain(out, "input"))
        self.assertIn("th dport 853 counter reject", chain(out, "forward"))
        self.assertLess(chain(out, "forward").index("encrypted dns"), chain(out, "forward").index("guest visitors"))
        self.assertEqual(with_(skip=["10.1.0.7"]).count("ip saddr != { 10.1.0.7 }"), 4)
        self.assertNotIn("5300", with_(networks=[]))

    def test_guest_rules_come_before_all_others(self):
        out = text(lab(guest_networks=[{"name": "visitors", "zone": "LAN", "address": "10.1.0.128/25"}]))
        for name, first in (("input", 'comment "management"'), ("forward", "rule block-pc-web")):
            self.assertLess(chain(out, name).index("guest visitors"), chain(out, name).index(first))
        self.assertNotIn("guest", text(lab(interfaces={"wan0": "WAN"}, guest_networks=[{"name": "v", "zone": "LAN", "address": "10.1.0.9"}])))

    def test_removing_a_template_removes_exactly_what_it_added(self):
        used = lab(isolated_devices=[{"name": "tv", "address": "10.1.0.9"}], guest_networks=[{"name": "v", "zone": "LAN", "address": "10.1.0.128/25"}])
        self.assertNotEqual(text(used), text(LAB))
        self.assertEqual(text({**used, "isolated_devices": [], "guest_networks": []}), text(LAB))

    def test_snat_to_a_fixed_address(self):
        out = text(lab(outbound_nat=[{"name": "o", "src_zone": "LAN", "snat_to": "198.51.100.1"}]))
        self.assertIn("snat ip to 198.51.100.1", out)
        self.assertNotIn("masquerade", out)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "needs root and nft")
    def test_nft_accepts_every_variant(self):
        many = copy.deepcopy(LAB)
        many["interfaces"]["lan1"] = "LAN"
        many["address_groups"] = [{"name": "g", "members": ["lan-net", "blocked-pc", "web-server"]}]
        many["isolated"] = ["g"]
        many["isolated_devices"] = [{"name": "tv", "address": "10.9.0.9"}]
        many["guest_networks"] = [{"name": "v", "zone": "LAN", "address": "10.1.0.128-10.1.0.140"}]
        many["services"].append({"name": "mix", "protocol": "udp", "ports": [53, "50-60", "1000-2000"]})
        many["rules"].append(rule(name="N" * 32, source=["g"], services=["mix", "web", "ping"], action="reject", log=True))
        many["outbound_nat"].append({"name": "d", "src_zone": "DMZ", "snat_to": "198.51.100.1"})
        filtered = lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={"lan0": {}}, dns_filter={"networks": ["lan0"], "skip": ["10.1.0.7"]})
        both = {**filtered, "activity": {"networks": ["lan0"]}}
        self.assertLess(chain(text(both), "prerouting").index(":5300"), chain(text(both), "prerouting").index(":5301"))
        own = {**both, "dns_filter": {**filtered["dns_filter"], "skip": ["10.1.0.7", "00:15:5d:01:02:04"], "allow_for": [{"site": "x.com", "devices": ["10.1.0.8"]}, {"site": "y.com", "devices": ["00:15:5d:01:02:03"]}]},
               "isolated": ["00:15:5d:01:02:05"], "block_page": {}, "rules": [{"name": "r", "src_zone": "LAN", "dst_zone": "WAN", "action": "deny", "source": ["10.1.0.9", "00:15:5d:01:02:06"]}]}
        rules = chain(text(own), "prerouting")
        self.assertLess(rules.index("ip saddr { 10.1.0.8 } ether saddr { 00:15:5d:01:02:03 }"), rules.index(":5300"))
        self.assertIn("th dport { 5300, 5310, 5311, 5312 }", text(own))
        for data in [LAB, many, filtered, both, own, {**both, "dns_filter": None}, {"version": 1, "interfaces": {}}]:
            # A new network namespace keeps this away from the machine's rules.
            done = subprocess.run(["unshare", "-n", "nft", "-f", "-"], input=text(data), text=True, capture_output=True)
            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
