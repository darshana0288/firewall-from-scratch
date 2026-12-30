"""Real traffic through the compiled rules, in throwaway network namespaces.

Needs root. IPv6 tests are skipped without kernel support, unless
FW_REQUIRE_IPV6=1 is set, which turns the skip into a failure.
"""
import os
import subprocess
import sys
import unittest
from unittest import mock

from fwcore import kernel
from fwcore.compiler import compile_config
from fwcore.model import parse
from tests.netns.lab import DMZ, FW_WAN, HAS_IPV6, LAN, MGMT, NETS, PREFIX, SECOND_PC, WAN, NetLab, inside, needs_root, run
from tests.test_model import LAB, lab


@needs_root
class TrafficTest(NetLab):
    def test_01_baseline_everything_is_reachable(self):
        self.check_all([(self.assertOpen, ns, f"{v4}.{host}", 9999)
                        for ns in NETS for zone, (v4, _, host) in NETS.items() if zone != ns])
        self.check_all([(self.assertOpen, ns, f"{v4}.1", 443) for ns, (v4, _, _) in NETS.items()])

    def test_allowed_lan_traffic_leaves_through_nat(self):
        self.load()
        self.assertOpen("lan", WAN, 443, seen=FW_WAN)

    def test_no_matching_rule_means_blocked(self):
        self.load()
        hosts = {"lan": LAN, "dmz": DMZ, "mgmt": MGMT, "wan": WAN}
        self.check_all([(self.assertBlocked, ns, host, 9999) for ns in NETS for zone, host in hosts.items() if zone != ns])
        self.assertBlocked("lan", WAN, 443, kind="udp")

    def test_dmz_server_is_reached_only_through_the_port_forward(self):
        self.load()
        self.assertOpen("wan", FW_WAN, 8080, seen=WAN)
        self.assertBlocked("wan", DMZ, 80)
        self.assertBlocked("wan", FW_WAN, 80)

    def test_a_deny_rule_can_restrict_a_port_forward(self):
        data = lab(addresses=LAB["addresses"] + [{"name": "bad", "value": WAN}])
        data["rules"].insert(0, {"name": "no-bad", "src_zone": "WAN", "dst_zone": "DMZ", "source": ["bad"], "action": "deny"})
        self.load(data)
        self.assertBlocked("wan", FW_WAN, 8080)

    def test_first_matching_rule_wins_and_reject_answers(self):
        self.load()
        self.assertOpen("lan", WAN, 443, source=LAN)
        self.assertBlocked("lan", WAN, 443, source=SECOND_PC, reason="OSError")

    def test_management_only_from_lan_and_mgmt(self):
        self.load()
        self.check_all([(self.assertOpen if ns in ("lan", "mgmt") else self.assertBlocked, ns, f"{v4}.1", 443)
                        for ns, (v4, _, _) in NETS.items()])
        self.check_all([(self.assertBlocked, ns, f"{v4}.1", 22) for ns, (v4, _, _) in NETS.items()])

    def test_isolation_cuts_an_open_connection_at_once(self):
        self.load()
        isolated = self.hold("lan", DMZ, 80, SECOND_PC)
        neighbour = self.hold("lan", DMZ, 80, LAN)
        self.load(lab(isolated=["blocked-pc"]))
        self.assertEqual((isolated(), neighbour()), ("blocked", "open"))
        self.assertBlocked("lan", "10.1.0.1", 443, source=SECOND_PC)
        self.assertOpen("lan", "10.1.0.1", 443, source=LAN)

    def test_a_device_by_its_hardware_address(self):
        mac = run(*inside("lan", "cat", "/sys/class/net/eth0/address")).stdout.strip()
        rule = {"name": "web", "src_zone": "LAN", "dst_zone": "DMZ", "action": "allow"}
        self.load(lab(rules=[{**rule, "source": [mac, "10.1.0.77"]}]))  # either one
        self.assertOpen("lan", DMZ, 80, source=LAN)
        self.load(lab(rules=[{**rule, "source": ["02:00:00:00:00:77", "10.1.0.77"]}]))
        self.assertBlocked("lan", DMZ, 80, source=LAN)
        self.load()
        connection = self.hold("lan", DMZ, 80, LAN)
        self.load(lab(isolated_devices=[{"name": "pc", "address": mac}]))
        self.assertEqual(connection(), "blocked")
        self.assertBlocked("lan", "10.1.0.1", 443, source=LAN)

    def test_a_blocked_country_reaches_nothing_and_is_not_reached(self):
        there = ((3325256714, 3325256714),)  # the host on the WAN side
        for way, comes_in, goes_out in (({}, False, False), ({"outgoing": False}, False, True), ({"incoming": False}, True, False)):
            config = parse(lab(countries={"codes": ["AU"], **way}))
            run(*inside("fw", "nft", "-f", "-"), input=compile_config(config, None, there))
            (self.assertOpen if comes_in else self.assertBlocked)("wan", FW_WAN, 8080)
            (self.assertOpen if goes_out else self.assertBlocked)("lan", WAN, 443)
        self.assertOpen("lan", DMZ, 80)
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(config, None, ((1 << 24, (1 << 24) + 255),)))
        self.assertOpen("lan", WAN, 443)

    def test_a_decoy_answers_a_ping_and_nothing_else(self):
        run("ip", "-n", PREFIX + "fw", "addr", "add", "10.1.0.200/32", "dev", "lan0")
        self.addCleanup(run, "ip", "-n", PREFIX + "fw", "addr", "del", "10.1.0.200/32", "dev", "lan0")
        self.load(lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, decoys=[{"name": "nas", "address": "10.1.0.200"}]))
        ask = "from fwcore.monitor import ping; print(list(ping(['10.1.0.200'], 1)))"
        self.assertIn("10.1.0.200", run(*inside("lan", sys.executable, "-c", ask)).stdout)
        self.check_all([(self.assertBlocked, "lan", "10.1.0.200", port) for port in (22, 80, 443)])
        self.assertOpen("lan", "10.1.0.1", 443)
        self.assertIn('fwcore deny *decoy', run(*inside("fw", "nft", "list", "chain", "inet", "fwcore", "input")).stdout)

    def test_friction_mode_stops_open_connections_and_lets_them_go_on(self):
        self.load(lab(friction=[{"name": "pc", "address": SECOND_PC}]))
        first, neighbour = self.hold("lan", DMZ, 80, SECOND_PC), self.hold("lan", DMZ, 80, LAN)
        with mock.patch.object(kernel, "_nft", lambda *args, script: run(*inside("fw", "nft", *args), input=script)):
            kernel.hold({SECOND_PC})
            self.assertEqual((first(), neighbour()), ("blocked", "open"))
            self.assertBlocked("lan", DMZ, 80, source=SECOND_PC)
            kernel.hold(set())
            self.assertOpen("lan", DMZ, 80, source=SECOND_PC)

    def test_isolate_template_stops_a_connection_and_ends_with_it(self):
        self.load()
        connection = self.hold("lan", DMZ, 80, SECOND_PC)
        self.load(lab(isolated_devices=[{"name": "pc", "address": SECOND_PC}]))
        self.assertEqual(connection(), "blocked")
        self.assertBlocked("lan", "10.1.0.1", 443, source=SECOND_PC)
        self.assertBlocked("dmz", SECOND_PC, 9999)
        self.load()
        self.assertOpen("lan", DMZ, 80, source=SECOND_PC)

    def test_guest_reaches_the_internet_and_nothing_else(self):
        zones = ["LAN", "DMZ", "MGMT"]
        # Everything else is allowed and there is no other NAT, so only the template can explain the results.
        data = lab(outbound_nat=[], guest_networks=[{"name": "visitors", "zone": "LAN", "address": SECOND_PC}],
                   rules=[{"name": f"{a}-{b}", "src_zone": a, "dst_zone": b, "action": "allow"} for a in zones for b in zones if a != b])
        self.load(data)
        self.assertOpen("lan", WAN, 443, source=SECOND_PC, seen=FW_WAN)
        self.check_all([(self.assertBlocked, "lan", host, 443, SECOND_PC) for host in (DMZ, MGMT, "10.1.0.1", "10.3.0.1", FW_WAN)])
        self.check_all([(self.assertOpen, "lan", host, 443, LAN) for host in (DMZ, MGMT, "10.1.0.1")])

    def test_other_changes_leave_open_connections_alone(self):
        self.load()
        connection = self.hold("lan", DMZ, 80, LAN)
        self.load(lab(rules=[]))
        self.assertEqual(connection(), "open")
        self.assertBlocked("lan", DMZ, 80)

    def test_other_tables_are_untouched_and_bad_rules_change_nothing(self):
        run(*inside("fw", "nft", "add", "table", "inet", "someone_else"))
        self.addCleanup(run, *inside("fw", "nft", "delete", "table", "inet", "someone_else"))
        self.load()
        before = run(*inside("fw", "nft", "list", "ruleset")).stdout
        self.assertIn("someone_else", before)
        broken = compile_config(parse(LAB)).replace("policy drop", "policy nonsense")
        self.assertNotEqual(subprocess.run(inside("fw", "nft", "-f", "-"), input=broken, text=True, capture_output=True).returncode, 0)
        self.assertEqual(run(*inside("fw", "nft", "list", "ruleset")).stdout, before)

    def test_ipv6_is_open_before_and_blocked_after(self):
        if not HAS_IPV6:
            if os.environ.get("FW_REQUIRE_IPV6") == "1":
                self.fail("this kernel has no IPv6 support")
            self.skipTest("this kernel has no IPv6 support")
        pairs = [(ns, f"{v6}:{host}", 443) for ns in NETS for zone, (_, v6, host) in NETS.items() if zone != ns]
        pairs += [(ns, f"{v6}:1", 443) for ns, (_, v6, _) in NETS.items()]
        self.check_all([(self.assertOpen, *pair) for pair in pairs])
        # Allow everything, so only the IPv6 block can stop this traffic.
        zones = ["LAN", "DMZ", "MGMT", "WAN"]
        self.load(lab(rules=[{"name": f"{a}-{b}", "src_zone": a, "dst_zone": b, "action": "allow"}
                             for a in zones for b in zones if a != b]))
        self.assertOpen("lan", DMZ, 9999)
        self.check_all([(self.assertBlocked, *pair) for pair in pairs])


if __name__ == "__main__":
    unittest.main()
