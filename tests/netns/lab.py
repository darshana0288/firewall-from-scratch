"""A throwaway network for tests: LAN, DMZ, MGMT and WAN hosts around a firewall.

Nothing here touches the machine's own interfaces, rules or settings.
Needs root.
"""
import os
import shutil
import socket
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fwcore.compiler import compile_config
from fwcore.model import parse
from tests.test_model import LAB

PROBE = str(Path(__file__).parent / "probe.py")
PREFIX = f"fwt{os.getpid()}-"
HAS_IPV6 = os.path.exists("/proc/sys/net/ipv6")
try:
    socket.socket(24, socket.SOCK_STREAM, 0).close()  # AF_PPPOX; asking for it loads it
    HAS_PPPOE = True
except OSError:
    HAS_PPPOE = False
HAS_IPSEC = os.geteuid() == 0 and os.path.exists("/usr/sbin/charon-systemd") and os.path.exists("/usr/sbin/swanctl") and subprocess.run(["unshare", "--net", "ip", "link", "add", "x0", "type", "xfrm", "dev", "lo", "if_id", "9"], capture_output=True).returncode == 0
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
    done = subprocess.run(command, text=True, capture_output=True, **options)
    if done.returncode:
        print(done.stderr[-2000:], file=sys.stderr)
    done.check_returncode()
    return done


def inside(ns, *command):
    return ["ip", "netns", "exec", PREFIX + ns, *command]


def cleanup():
    for ns in ["fw", *NETS]:
        subprocess.run(["ip", "netns", "del", PREFIX + ns], capture_output=True)


def has_vlans():
    """Whether this kernel can do VLANs. Tried in a network of its own."""
    script = "ip link add a0 type veth peer name b0 && ip link add link a0 name a0.5 type vlan id 5"
    return os.geteuid() == 0 and subprocess.run(["unshare", "--net", "sh", "-c", script], capture_output=True).returncode == 0


def has_wireguard():
    script = "ip link add w0 type wireguard && wg show w0"
    return os.geteuid() == 0 and subprocess.run(["unshare", "--net", "sh", "-c", script], capture_output=True).returncode == 0


needs_wireguard = unittest.skipUnless(has_wireguard(), "this kernel or machine has no WireGuard")
needs_vlans = unittest.skipUnless(has_vlans(), "this kernel has no VLAN support")
needs_root = unittest.skipUnless(
    os.geteuid() == 0 and shutil.which("ip") and shutil.which("nft"), "needs root, ip and nft"
)


class NetLab(unittest.TestCase):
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
        subprocess.run(inside("fw", "nft", "destroy table inet fwcore; destroy table arp fwcore; destroy table bridge fwcore"), capture_output=True)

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
