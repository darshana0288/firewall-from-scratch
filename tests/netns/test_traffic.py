"""Real traffic through the compiled rules, in throwaway network namespaces.

Needs root. IPv6 tests are skipped without kernel support, unless
FW_REQUIRE_IPV6=1 is set, which turns the skip into a failure.
"""
import base64
import os
import subprocess
import sys
import time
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

    def test_a_rule_for_one_network_of_a_zone(self):
        """Two networks in the zone LAN; the rule names only one of them."""
        self.load(lab(interfaces={**LAB["interfaces"], "mgmt0": "LAN"}, port_forwards=[], rules=[
            {"name": "one", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow", "from_networks": ["mgmt0"], "to_networks": ["wan0"]}]))
        self.assertOpen("mgmt", WAN, 9999)
        self.assertBlocked("lan", WAN, 9999)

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

    def test_vpn_users_reach_what_their_group_allows(self):
        """The LAN side stands in for the VPN: the rules know a user only by the interface and the address of the key."""
        def people(*ana, **group):
            data = lab(rules=[], outbound_nat=[], port_forwards=[], vpn={"address": "10.1.0.1/24", "endpoint": "vpn.example.com"},
                       vpn_users=[{"name": "ana", "groups": list(ana)}, {"name": "ben"}], vpn_groups=[{"name": "staff", **group}],
                       vpn_devices=[{"name": n, "address": a, "user": n, "public_key": base64.b64encode(bytes([k] * 32)).decode()} for k, (n, a) in enumerate((("ana", LAN), ("ben", SECOND_PC)), 1)])
            data["interfaces"] = {name: zone for name, zone in data["interfaces"].items() if zone != "LAN"}
            data["management"] = {"zones": ["MGMT"], "tcp_ports": [443]}
            side = next(name for name, zone in LAB["interfaces"].items() if zone == "LAN")
            run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(data)).replace('"vpn0"', f'"{side}"'))

        dmz = next(name for name, zone in LAB["interfaces"].items() if zone == "DMZ")
        people("staff", networks=[dmz])
        self.check_all([(self.assertOpen, "lan", DMZ, 80), (self.assertBlocked, "lan", MGMT, 9999), (self.assertBlocked, "lan", WAN, 443), (self.assertBlocked, "lan", "10.1.0.1", 443)])
        self.assertBlocked("lan", DMZ, 80, source=SECOND_PC)  # ben is in no group
        people("staff", devices=[MGMT], internet=True)
        self.check_all([(self.assertOpen, "lan", MGMT, 9999), (self.assertBlocked, "lan", DMZ, 80)])
        self.assertOpen("lan", WAN, 443, seen=FW_WAN)
        self.assertBlocked("lan", WAN, 443, source=SECOND_PC)
        people(networks=[dmz], internet=True)  # a group without users lets nobody in
        self.check_all([(self.assertBlocked, "lan", DMZ, 80), (self.assertBlocked, "lan", WAN, 443)])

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


SPEED_SERVER = """import socket, threading
def serve(c):
    way = c.recv(1)
    try:
        while c.sendall(bytes(65536)) is None if way == b"d" else c.recv(65536): pass
    except OSError: pass
s = socket.create_server(("", 5201))
print("ready", flush=True)
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()"""
# Prints megabits per second. For uploads, what the kernel says was acknowledged (tcpi_bytes_acked).
SPEED = """import socket, struct, sys, time
way, source, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
s = socket.create_connection((sys.argv[4], 5201), 5, (source, 0)); s.sendall(way.encode()); s.settimeout(0.2)
start, got = time.monotonic(), 0
acked = lambda: struct.unpack_from("Q", s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 192), 120)[0]
before = None
while time.monotonic() - start < seconds + 2:
    if before is None and time.monotonic() - start > 2: got, before = 0, acked()  # a limit lets the first second through
    try:
        if way == "d": got += len(s.recv(65536))
        else: s.send(bytes(65536))
    except TimeoutError: pass
if way == "u": got = acked() - before
print(got * 8 / 1e6 / (time.monotonic() - start - 2))"""


@needs_root
class LimitTest(NetLab):
    """How fast devices really are with a speed limit."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        server = subprocess.Popen(inside("wan", sys.executable, "-c", SPEED_SERVER), stdout=subprocess.PIPE, text=True)
        cls.addClassCleanup(server.stdout.close)
        cls.addClassCleanup(server.wait)
        cls.addClassCleanup(server.kill)
        server.stdout.readline()

    def speeds(self, *asked, seconds=4):
        running = [subprocess.Popen(inside("lan", sys.executable, "-c", SPEED, way, source, str(seconds), WAN), stdout=subprocess.PIPE, text=True) for way, source in asked]
        return [float(process.communicate(timeout=20)[0]) for process in running]

    def limit(self, now=None, **item):
        rules = [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}]
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(lab(rules=rules, limits=[{"name": "kids", **item}])), now))

    def test_each_device_gets_its_speed(self):
        self.limit(devices=[LAN, SECOND_PC], down=10, up=4)
        for way, limit in (("d", 10), ("u", 4)):
            for speed in self.speeds((way, LAN), (way, SECOND_PC)):
                self.assertTrue(limit * 0.5 < speed < limit * 1.1, (way, speed))

    def test_together_and_by_hardware_address(self):
        mac = run(*inside("lan", "cat", "/sys/class/net/eth0/address")).stdout.strip()
        self.limit(devices=[mac, LAN], down=10, together=True)  # both addresses belong to the same computer here
        both = sum(self.speeds(("d", LAN), ("d", SECOND_PC)))
        self.assertTrue(5 < both < 11, both)
        self.assertGreater(self.speeds(("u", LAN), seconds=1)[0], 50)

    def test_a_network_and_a_template(self):
        rules = [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}]
        # The whole network has 10, each device by itself, and SECOND_PC has 4 from its template.
        self.load(lab(rules=rules, limits=[{"name": "lan", "networks": ["lan0"], "down": 10, "up": 10}], network_templates=[{"name": "slow", "devices": [SECOND_PC], "down": 4, "up": 4}]))
        for way in "du":
            for speed, limit in zip(self.speeds((way, LAN), (way, SECOND_PC)), (10, 4)):
                self.assertTrue(limit * 0.5 < speed < limit * 1.1, (way, limit, speed))
        self.load(lab(rules=rules, limits=[{"name": "lan", "networks": ["lan0"], "down": 10, "together": True}]))
        both = sum(self.speeds(("d", LAN), ("d", SECOND_PC)))
        self.assertTrue(5 < both < 11, both)

    def test_others_and_other_times_are_not_limited(self):
        self.limit(devices=[SECOND_PC], down=5, up=5)
        self.assertGreater(self.speeds(("d", LAN), seconds=1)[0], 50)
        self.limit(now=time.struct_time((2026, 12, 30, 12, 0, 0, 2, 364, 0)), devices=[LAN], down=5, schedule={"days": ["wed"], "from": "20:00", "to": "21:00"})
        self.assertGreater(self.speeds(("d", LAN), seconds=1)[0], 50)


if __name__ == "__main__":
    unittest.main()
