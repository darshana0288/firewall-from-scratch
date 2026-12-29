"""Real traffic through the compiled rules, in throwaway network namespaces.

Nothing here touches the machine's own interfaces, rules or settings.
Needs root. IPv6 tests are skipped without kernel support, unless
FW_REQUIRE_IPV6=1 is set, which turns the skip into a failure.
"""
import os
import shutil
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fwcore.compiler import compile_config
from fwcore.model import parse
from tests.test_model import LAB, lab

PROBE = str(Path(__file__).parent / "probe.py")
PREFIX = f"fwt{os.getpid()}-"
HAS_IPV6 = os.path.exists("/proc/sys/net/ipv6")
PORTS = ["80", "443", "22", "8080", "9999"]
# zone: (IPv4 prefix, IPv6 prefix, host number)
NETS = {
    "lan": ("10.1.0", "fd00:1:", 10),
    "dmz": ("10.2.0", "fd00:2:", 10),
    "mgmt": ("10.3.0", "fd00:3:", 10),
    "wan": ("198.51.100", "fd00:4:", 10),
}
LAN, DMZ, MGMT, WAN = (f"{NETS[z][0]}.10" for z in NETS)
FW_WAN = "198.51.100.1"
SECOND_PC = "10.1.0.11"


def run(*command, **options):
    return subprocess.run(command, check=True, text=True, capture_output=True, **options)


def inside(ns, *command):
    return ["ip", "netns", "exec", PREFIX + ns, *command]


def cleanup():
    for ns in ["fw", *NETS]:
        subprocess.run(["ip", "netns", "del", PREFIX + ns], capture_output=True)


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("ip") and shutil.which("nft"), "needs root, ip and nft")
class TrafficTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(cleanup)
        for ns in ["fw", *NETS]:
            run("ip", "netns", "add", PREFIX + ns)
            run("ip", "-n", PREFIX + ns, "link", "set", "lo", "up")
        settings = ["net.ipv4.ip_forward=1"]
        if HAS_IPV6:
            settings.append("net.ipv6.conf.all.forwarding=1")
        for setting in settings:
            run(*inside("fw", "sysctl", "-w", setting))
        for zone, (v4, v6, host) in NETS.items():
            run("ip", "link", "add", f"{zone}0", "netns", PREFIX + "fw", "type", "veth",
                "peer", "name", "eth0", "netns", PREFIX + zone)
            addresses = [("fw", f"{zone}0", f"{v4}.1/24"), (zone, "eth0", f"{v4}.{host}/24")]
            if zone == "lan":
                addresses.append((zone, "eth0", SECOND_PC + "/24"))
            if HAS_IPV6:
                addresses += [("fw", f"{zone}0", f"{v6}:1/64"), (zone, "eth0", f"{v6}:{host}/64")]
            for ns, dev, address in addresses:
                extra = ["nodad"] if ":" in address else []
                run("ip", "-n", PREFIX + ns, "addr", "add", address, "dev", dev, *extra)
            run("ip", "-n", PREFIX + "fw", "link", "set", f"{zone}0", "up")
            run("ip", "-n", PREFIX + zone, "link", "set", "eth0", "up")
            # Every host, WAN included, routes through the firewall. So a
            # blocked result comes from the rules, not from a missing route.
            run("ip", "-n", PREFIX + zone, "route", "add", "default", "via", f"{v4}.1")
            if HAS_IPV6:
                run("ip", "-n", PREFIX + zone, "-6", "route", "add", "default", "via", f"{v6}:1")
        for ns in ["fw", *NETS]:
            server = subprocess.Popen(inside(ns, sys.executable, PROBE, "serve", *PORTS), stdout=subprocess.PIPE, text=True)
            cls.addClassCleanup(server.stdout.close)
            cls.addClassCleanup(server.wait)
            cls.addClassCleanup(server.kill)
            assert server.stdout.readline() == "ready\n"

    def setUp(self):
        subprocess.run(inside("fw", "nft", "delete", "table", "inet", "fwcore"), capture_output=True)

    def load(self, data=LAB):
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(data)))

    def probe(self, ns, host, port, source="", kind="tcp"):
        args = [str(port), source] if source else [str(port)]
        return run(*inside(ns, sys.executable, PROBE, kind, host, *args)).stdout.split()

    def assertOpen(self, *args, seen=None, **options):
        result = self.probe(*args, **options)
        self.assertEqual(result[0], "open", args)
        if seen:
            self.assertEqual(result[1], seen)

    def assertBlocked(self, *args, reason="TimeoutError", **options):
        self.assertEqual(self.probe(*args, **options), ["blocked", reason], args)

    def check_all(self, checks):
        """Run (check, *args) tuples side by side; blocked ones each wait a second."""
        with ThreadPoolExecutor(8) as pool:
            for future in [pool.submit(check, *args) for check, *args in checks]:
                future.result()

    def hold(self, ns, host, port, source):
        process = subprocess.Popen(inside(ns, sys.executable, PROBE, "hold", host, str(port), source),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(process.communicate)

        def use():
            process.stdin.write("x\n")
            process.stdin.flush()
            return process.stdout.readline().split()[0]

        self.assertEqual(process.stdout.readline().split()[0], "open")
        return use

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
