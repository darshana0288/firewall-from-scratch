"""Address changes with a real systemd-networkd, run by test_addresses.py.

It runs in its own network and mount namespace, so the machine's own network
and files are out of reach.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore import ike, intrusion, kernel, nat64, openvpn, ovpnsites, portlogin, pppoe
from fwcore.audit import Audit
from fwcore.engine import ApplyError, Engine
from fwcore.store import State, Store
from tests.test_intrusion import EVIL, MILD, archive
from tests.netns.lab import HAS_IPSEC, HAS_IPV6, HAS_PPPOE, needs_vlans, needs_wireguard, run

BUS = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/></policy></busconfig>"""
UBUNTU = "[Match]\nName=eth1\n[Network]\nLinkLocalAddressing=no\nAddress=10.10.10.50/24\n"


def config(vlans=(), more=None, **addresses):
    zones = {"eth0": "WAN", "eth1": "MGMT", "eth2": "LAN", **{f"eth2.{number}": "LAN" for number in vlans}}
    return json.dumps({
        "version": 1, "interfaces": zones, "vlans": [{"name": f"v{number}", "port": "eth2", "id": number} for number in vlans],
        "interface_addresses": {name: a if isinstance(a, dict) else {"mode": "static", "address": a} for name, a in addresses.items()},
        **(more or {}),
    })


def everybody_may_use_tun() -> None:
    """As udev leaves it on a real machine."""
    if not os.path.exists("/run/tun"):
        os.mknod("/run/tun", stat.S_IFCHR | 0o666, os.makedev(10, 200))
        os.chmod("/run/tun", 0o666)
        run("mount", "--bind", "/run/tun", "/dev/net/tun")


class NetworkdTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FW_NETWORKD_LAB") != "1" or len(kernel.interfaces()) > 0:
            raise unittest.SkipTest("runs only through test_addresses.py")
        run("mount", "-t", "tmpfs", "lab", "/run")
        run("mount", "-t", "tmpfs", "lab", "/etc/systemd/network")
        os.makedirs("/etc/fwcore", exist_ok=True)
        run("mount", "-t", "tmpfs", "lab", "/etc/fwcore")  # never the real files of this machine
        run("mount", "-t", "sysfs", "lab", "/sys")
        if os.path.exists("/etc/ppp"):
            run("mount", "-t", "tmpfs", "lab", "/etc/ppp")
        if HAS_PPPOE and not os.path.exists("/dev/ppp"):
            os.mknod("/dev/ppp", 0o600 | stat.S_IFCHR, os.makedev(108, 0))
        # networkd waits until udev has seen a new port. This one has no rules, so it only takes notes.
        run("mount", "-t", "tmpfs", "lab", "/usr/lib/udev/rules.d")
        for folder in ("dbus", "systemd/network", "systemd/system", "systemd/netif/links", "systemd/netif/leases"):
            Path("/run", folder).mkdir(parents=True, exist_ok=True)
        run("chown", "-R", "systemd-network", "/run/systemd/netif")
        run("ip", "link", "set", "lo", "up")
        cls.log = open("/run/networkd.log", "w+")
        cls.addClassCleanup(cls.log.close)
        cls.start("/usr/lib/systemd/systemd-udevd", "--resolve-names=never")
        cls.until("udev", lambda: os.path.exists("/run/udev/control"))
        for number in range(3):
            run("ip", "link", "add", f"eth{number}", "type", "veth", "peer", "name", f"far{number}")
        for number in (0, 1):
            run("ip", "link", "set", f"far{number}", "up")  # eth2 stays without a cable
        Path("/run/bus.conf").write_text(BUS)
        Path("/run/systemd/network/10-netplan-eth1.network").write_text(UBUNTU)
        cls.start("dbus-daemon", "--config-file=/run/bus.conf", "--nofork")
        cls.networkd = cls.start("/usr/lib/systemd/systemd-networkd", stderr=cls.log)

    @classmethod
    def start(cls, *command, stderr=subprocess.DEVNULL):
        process = subprocess.Popen(command, stderr=stderr)
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.kill)
        return process

    @staticmethod
    def until(what, ready, seconds=20, why=str):
        end = time.monotonic() + seconds
        while not ready():
            assert time.monotonic() < end, f"{what} did not start {why()}"
            time.sleep(0.05)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.audit = Audit(Path(folder.name) / "audit.log")
        self.store = Store(folder.name)
        self.engine = self.restarted()
        for file in kernel.NETWORK_FILES.iterdir():
            file.unlink()
        for name in kernel.UNITS:
            (kernel.DNS_FILES / name).unlink(missing_ok=True)  # there is no systemd here that could stop their services
        self.until("networkd", lambda: self.networkd.poll() is not None or subprocess.run(["networkctl", "reload"], capture_output=True).returncode == 0, why=self.networkd_says)
        self.assertIsNone(self.networkd.poll(), f"networkd ended by itself: {self.networkd_says()}")
        self.wait_for({"eth1": ["10.10.10.50/24"], "eth2": []})

    def networkd_says(self):
        return Path(self.log.name).read_text(errors="replace")[-3000:]

    def restarted(self):
        return Engine(self.store, audit=self.audit)

    def now(self):
        return {item["name"]: item["addresses"] for item in kernel.interfaces()}

    def wait_for(self, expected, seconds=8):
        end = time.monotonic() + seconds
        while {name: self.now()[name] for name in expected} != expected:
            self.assertLess(time.monotonic(), end, (self.now(), expected, self.networkd.poll(), self.networkd_says()))
            time.sleep(0.1)

    def apply(self, **addresses):
        token = self.engine.apply(config(**addresses))["token"]
        time.sleep(min(self.engine.tick(), 2))
        self.engine.tick()
        return token

    def keep(self, **addresses):
        token = self.apply(**addresses)
        self.engine.confirm(token, time.monotonic())

    def test_set_change_and_give_back(self):
        old = time.monotonic()
        token = self.apply(eth1="10.10.10.60/24", eth2="192.168.50.1/24")
        self.assertEqual((self.now()["eth1"], self.now()["eth2"]), (["10.10.10.60/24"], ["192.168.50.1/24"]))
        with self.assertRaisesRegex(ApplyError, "new connection"):
            self.engine.confirm(token, old)
        self.engine.confirm(token, time.monotonic())
        self.apply(eth1="10.10.10.70/24")
        self.assertEqual((self.now()["eth1"], self.now()["eth2"]), (["10.10.10.70/24"], []))
        self.restarted().start()  # a crash before the confirm
        self.assertEqual((self.now()["eth1"], self.now()["eth2"]), (["10.10.10.60/24"], ["192.168.50.1/24"]))
        self.keep()
        self.wait_for({"eth1": ["10.10.10.50/24"], "eth2": []})  # back to the settings from Ubuntu

    def test_static_routes(self):
        def routes():
            return [line for line in run("ip", "route").stdout.splitlines() if line.startswith("10.20.")]

        def through(router, destination="10.20.0.0/16"):
            return {"more": {"routes": [{"name": "r", "destination": destination, "gateway": router}]}, "eth2": "192.168.50.1/24"}

        self.keep(**through("192.168.50.2"))
        self.until("the route", lambda: "10.20.0.0/16 via 192.168.50.2 dev eth2" in " ".join(routes()))
        self.apply(**through("192.168.50.3"))
        self.until("the changed route", lambda: len(routes()) == 1 and "via 192.168.50.3" in routes()[0])
        self.engine.cancel()
        self.until("the old route", lambda: len(routes()) == 1 and "via 192.168.50.2" in routes()[0])
        with self.assertRaisesRegex(ApplyError, "directly connected to eth1"):
            self.engine.apply(config(**through("192.168.50.2", "10.10.10.0/25")))
        self.keep(eth2="192.168.50.1/24")
        self.until("no route", lambda: not routes())

    def test_two_internet_connections(self):
        def metrics():
            return {route["dev"]: route["metric"] for route in json.loads(run("ip", "-j", "-4", "route", "show", "default").stdout or "[]")}

        def two(**change):
            ways = {name: {"mode": "static", "address": f"{net}.2/24", "gateway": f"{net}.1"} for name, net in (("eth0", "203.0.113"), ("eth2", "198.51.100"))}
            return {**ways, **change, "more": {"interfaces": {"eth0": "WAN", "eth1": "MGMT", "eth2": "WAN"}, "failover": {"backup": "eth2"}}}

        self.keep(**two())
        self.until("both ways", lambda: metrics() == {"eth0": 100, "eth2": 200})
        with mock.patch.object(kernel, "internet_works", lambda: {"eth0": False, "eth2": True}), mock.patch.object(kernel, "end_connections"):
            self.engine.follow_internet()
            self.assertIn("dev eth2", run("ip", "route", "get", "1.1.1.1").stdout)
            self.keep(**two(eth1="10.10.10.60/24"))  # networkd reads its files again
            self.engine.follow_internet()
            self.assertIn("dev eth2", run("ip", "route", "get", "1.1.1.1").stdout)
        self.keep()
        self.assertIsNone(self.engine.follow_internet())
        self.until("no way left", lambda: metrics() == {})

    @needs_vlans
    def test_vlans_come_and_go(self):
        both = {"eth2": "192.168.50.1/24", "eth2.20": "192.168.60.1/24"}
        self.keep(vlans=[20, 30], **both)
        self.assertEqual({name: self.now()[name] for name in ("eth2", "eth2.20", "eth2.30")}, {**{n: [a] for n, a in both.items()}, "eth2.30": []})
        link = json.loads(run("ip", "-d", "-j", "link", "show", "eth2.20").stdout)[0]
        self.assertEqual((link["link"], link["linkinfo"]["info_data"]["id"]), ("eth2", 20))

        def marks():
            data = json.loads(run("ip", "-d", "-j", "link", "show", "eth2.20").stdout)[0]["linkinfo"]["info_data"]
            return {entry["to"] for entry in data.get("egress_qos", [])}
        self.assertEqual([kernel.mark_vlans({"eth2.20": 6}), marks(), kernel.mark_vlans({"eth2.20": 6})], [True, {6}, False])
        self.assertTrue(kernel.mark_vlans({"eth2.20": 0}))
        self.assertLessEqual(marks(), {0})
        self.apply(vlans=[40], eth2="192.168.50.1/24", **{"eth2.40": "192.168.60.1/24"})
        self.assertEqual([name for name in sorted(self.now()) if name.startswith("eth2")], ["eth2", "eth2.40"])
        self.engine.cancel()
        self.wait_for({"eth2.20": ["192.168.60.1/24"]})
        self.assertEqual([name for name in sorted(self.now()) if name.startswith("eth2")], ["eth2", "eth2.20", "eth2.30"])
        self.keep()
        self.assertEqual([name for name in self.now() if "." in name], [])

    @needs_wireguard
    def test_vpn(self):
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        # The phone sits on the internet side, in a network namespace of its own.
        elsewhere = subprocess.Popen(["unshare", "--net", "sleep", "100"])
        self.addCleanup(elsewhere.wait)
        self.addCleanup(elsewhere.kill)
        phone = ["nsenter", "-t", str(elsewhere.pid), "-n"]
        self.until("the other side", lambda: os.readlink(f"/proc/{elsewhere.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        run("ip", "link", "set", "far0", "netns", str(elsewhere.pid))
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        self.addCleanup(run, *phone, "ip", "link", "set", "far0", "netns", str(os.getpid()))
        run(*phone, "ip", "addr", "add", "203.0.113.2/24", "dev", "far0")
        run(*phone, "ip", "link", "set", "far0", "up")

        def device(number):
            private = run("wg", "genkey").stdout
            return private, {"name": f"d{number}", "address": f"10.8.0.{number}", "public_key": run("wg", "pubkey", input=private).stdout.strip()}

        def vpn(*devices, **changes):
            return {"more": {"vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.1", **changes}, "vpn_devices": list(devices),
                             "services": [{"name": "web", "protocol": "tcp", "ports": [80]}],
                             "rules": [{"name": "vpn-web", "src_zone": "VPN", "dst_zone": "LAN", "services": ["web"], "action": "allow"}]},
                    "eth0": "203.0.113.1/24", "eth2": "192.168.50.1/24"}

        def reaches(address, port):
            script = f"import socket; socket.create_connection(('{address}', {port}), 1.5)"
            done = subprocess.run([*phone, sys.executable, "-c", script], capture_output=True, text=True)
            return done.returncode == 0

        (private, first), (_, second) = device(2), device(3)
        self.keep(**vpn(first))
        self.assertEqual(self.now()["vpn0"], ["10.8.0.1/24"])
        key = Path("/etc/fwcore/vpn.key")
        self.assertEqual((key.stat().st_mode & 0o777, key.group()), (0o640, "systemd-network"))
        self.assertNotIn(key.read_text().strip(), self.store.read(self.store.state().confirmed))

        Path("/run/phone.key").write_text(private)
        run(*phone, "ip", "link", "add", "wg0", "type", "wireguard")
        run(*phone, "wg", "set", "wg0", "private-key", "/run/phone.key", "peer", self.engine.vpn()["public_key"],
            "allowed-ips", "10.8.0.0/24,192.168.50.0/24", "endpoint", "203.0.113.1:51820")
        run(*phone, "ip", "addr", "add", "10.8.0.2/24", "dev", "wg0")
        run(*phone, "ip", "link", "set", "wg0", "up")
        run(*phone, "ip", "route", "add", "192.168.50.0/24", "dev", "wg0")
        # A web server in the LAN.
        run("ip", "link", "set", "far2", "up")
        self.addCleanup(run, "ip", "link", "set", "far2", "down")
        inside = subprocess.Popen(["unshare", "--net", "sh", "-c", "ip link set lo up; while ! ip link show far2; do sleep .1; done; ip addr add 192.168.50.9/24 dev far2; "
                                   "ip link set far2 up; ip route add default via 192.168.50.1; exec python3 -m http.server 80"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(inside.wait)
        self.addCleanup(inside.kill)
        self.until("the server", lambda: os.readlink(f"/proc/{inside.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        run("ip", "link", "set", "far2", "netns", str(inside.pid))
        self.addCleanup(run, "nsenter", "-t", str(inside.pid), "-n", "ip", "link", "set", "far2", "netns", str(os.getpid()))
        self.until("the web server", lambda: reaches("192.168.50.9", 80))
        self.assertFalse(reaches("192.168.50.9", 22))  # no rule
        self.assertFalse(reaches("10.8.0.1", 443))  # the firewall's own page
        seen = {d["public_key"]: d for d in self.engine.vpn()["devices"]}[first["public_key"]]
        self.assertGreater(seen["seen"], time.time() - 60)
        self.assertTrue(seen["from"].startswith("203.0.113.2:"))
        # A device that turns its VPN off goes quiet, without a word to the firewall.
        there = lambda: self.engine.vpn()["devices"][0]["online"]  # noqa: E731
        with mock.patch("fwcore.engine.VPN_QUIET", 2):
            self.assertTrue(there())
            run(*phone, "ip", "link", "set", "wg0", "down")
            self.until("the device to be gone", lambda: not there())
            run(*phone, "ip", "link", "set", "wg0", "up")
            run(*phone, "ip", "route", "add", "192.168.50.0/24", "dev", "wg0")
            self.until("the device to be back", lambda: reaches("192.168.50.9", 80) and there(), 30)
        seen = {d["public_key"]: d for d in self.engine.vpn()["devices"]}[first["public_key"]]

        # A second device does not disturb the first one.
        self.keep(**vpn(first, second))
        after = {d["public_key"]: d for d in self.engine.vpn()["devices"]}
        self.assertEqual(len(after), 2)
        if int(run("systemctl", "--version").stdout.split()[1]) < 256:
            self.assertEqual(after[first["public_key"]]["seen"], seen["seen"])
            self.assertTrue(reaches("192.168.50.9", 80))
        else:  # networkd of Ubuntu 26.04 sets every key again when its file changes, so the device has to connect anew
            self.until("the first device after a second one", lambda: reaches("192.168.50.9", 80), 30)
        # A device that is deleted is out at once. Undo brings it back.
        self.apply(**vpn(second))
        self.assertFalse(reaches("192.168.50.9", 80))
        self.engine.cancel()
        self.assertEqual({d["public_key"] for d in self.engine.vpn()["devices"]}, {first["public_key"], second["public_key"]})
        # It notices that its old connection is gone after 15 seconds without an answer.
        self.until("the first device", lambda: reaches("192.168.50.9", 80), 30)
        # Another port and address.
        self.keep(**vpn(first, port=5000, address="10.8.0.5/24"))
        self.assertEqual((self.now()["vpn0"], run("wg", "show", "vpn0", "listen-port").stdout.strip()), (["10.8.0.5/24"], "5000"))
        # Off, and undone.
        self.apply(**vpn(first, enabled=False))
        self.assertNotIn("vpn0", self.now())
        self.engine.cancel()
        self.wait_for({"vpn0": ["10.8.0.5/24"]})
        self.assertEqual([d["public_key"] for d in self.engine.vpn()["devices"]], [first["public_key"]])
        self.keep()
        self.assertNotIn("vpn0", self.now())
        self.assertTrue(key.exists())  # turning the VPN on again keeps the devices working

    @needs_wireguard
    @unittest.skipUnless(shutil.which("pppd") and HAS_PPPOE, "this machine has no PPPoE")
    def test_pppoe(self):
        """A provider that asks for a user name. A wrong password is refused, the right one leads to the internet."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        other = subprocess.Popen(["unshare", "--net", "sleep", "100"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        run("ip", "link", "set", "far0", "netns", str(other.pid))
        there = ["nsenter", "-t", str(other.pid), "-n"]
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        self.addCleanup(run, *there, "ip", "link", "set", "far0", "netns", str(os.getpid()))
        for line in ("ip link set lo up", "ip addr add 9.9.9.9/32 dev lo", "ip link set far0 up"):
            run(*there, *line.split())
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        provider = subprocess.Popen([*there, sys.executable, str(Path(__file__).parent / "pppoe_provider.py"), "far0", str(folder)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(provider.stdout.close)
        self.addCleanup(provider.wait)
        self.addCleanup(provider.terminate)
        self.assertEqual(provider.stdout.readline(), "ready\n")
        secret = "s" + "0" * 24
        (folder / secret).write_text("wrong")
        self.keep(eth0={"mode": "pppoe", "user": "dana@isp", "secret": secret}, eth2="192.168.50.1/24")
        self.assertEqual(self.now()["eth0"], [])
        (folder / "pppoe.json").write_text(pppoe.render(self.engine._timed[1])["pppoe.json"])
        code = f"from pathlib import Path; from fwcore import pppoe; pppoe.RUN = pppoe.SECRETS = Path('{folder}'); pppoe.serve('{folder}/pppoe.json')"

        def sign_in():
            client = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "PYTHONPATH": "src"})
            self.addCleanup(client.wait)
            self.addCleanup(client.terminate)
            return client

        def status():
            return json.loads((folder / "status.json").read_text()) if (folder / "status.json").exists() else {}

        client = sign_in()
        self.until("the wrong password is refused", lambda: "password" in (status().get("problem") or ""), 30)
        self.assertEqual((folder / "options").stat().st_mode & 0o777, 0o600)
        client.terminate()
        client.wait(10)
        (folder / secret).write_text("right one")
        client = sign_in()
        self.until("the connection", lambda: status().get("state") == "connected", 30)
        self.assertEqual((status()["address"], status()["problem"]), ("203.0.113.50", None))
        self.assertIn("default dev pppoe0", run("ip", "route").stdout)
        self.assertEqual(run("ping", "-c1", "-W2", "-s", "1464", "-M", "do", "9.9.9.9").returncode, 0)  # the largest packet that fits
        rules = run("nft", "list", "chain", "inet", "fwcore", "segment_size").stdout
        self.assertIn('oifname "pppoe0"', rules)
        client.terminate()
        client.wait(10)
        self.until("the end", lambda: "pppoe0" not in run("ip", "-br", "link").stdout)

    def two_sites(self, *unshare):
        """(router, lan, seen_as): the router of another site, a device here, and which address a server in one of them sees."""
        def far(port):
            other = subprocess.Popen(["unshare", "--net", *(unshare if port == "far0" else ()), "sleep", "150"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            run("ip", "link", "set", port, "netns", str(other.pid))
            there = ["nsenter", "-t", str(other.pid), "-n"]
            self.addCleanup(run, *there, "ip", "link", "set", port, "netns", str(os.getpid()))
            return there

        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        router, lan = far("far0"), far("far2")
        for line in ("ip link set lo up", "ip addr add 192.168.70.9/24 dev lo", "ip addr add 203.0.113.2/24 dev far0", "ip link set far0 up"):
            run(*router, *line.split())
        for line in ("ip addr add 192.168.50.9/24 dev far2", "ip link set far2 up", "ip route add default via 192.168.50.1"):
            run(*lan, *line.split())
        code = "import socket\ns = socket.create_server(('', 80))\nwhile True: c, a = s.accept(); c.sendall(a[0].encode()); c.close()"
        for place in (router, lan):
            server = subprocess.Popen([*place, sys.executable, "-c", code])
            self.addCleanup(server.wait)
            self.addCleanup(server.kill)

        def seen_as(place, host, device):
            script = f"import socket; print(socket.create_connection(('{host}', 80), 2, ('{device}', 0)).recv(99).decode())"
            return subprocess.run([*place, sys.executable, "-c", script], capture_output=True, text=True).stdout.strip()

        return router, lan, seen_as

    def test_vpn_sites(self):
        """Another router with a network of its own. We call it, and both networks reach each other."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))

        router, lan, seen_as = self.two_sites()
        private = run("wg", "genkey").stdout
        Path("/run/site.key").write_text(private)
        public = run("wg", "pubkey", input=private).stdout.strip()
        site = {"name": "office", "networks": ["192.168.70.0/24"], "ours": ["eth2"], "public_key": public, "endpoint": "203.0.113.2:51821"}
        ways = {"eth0": "203.0.113.1/24", "eth2": "192.168.50.1/24"}

        def use(**changes):
            self.keep(more={"vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.1"}, "vpn_sites": [{**site, **changes}]}, **ways)

        self.keep(more={"vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.1"}}, **ways)
        for line in ("ip link add wg0 type wireguard", f"wg set wg0 private-key /run/site.key listen-port 51821 peer {self.engine.vpn()['public_key']} allowed-ips 192.168.50.0/24", "ip link set wg0 up", "ip route add 192.168.50.0/24 dev wg0"):
            run(*router, *line.split())
        use()  # the VPN runs already, so this changes it
        self.until("the way to the site", lambda: seen_as(lan, "192.168.70.9", "192.168.50.9") == "192.168.50.9", 20)  # and with its own address
        self.assertEqual(seen_as(router, "192.168.50.9", "192.168.70.9"), "192.168.70.9")
        self.assertTrue(self.engine.vpn()["devices"][0]["online"])
        use(start="here")
        self.until("only we may start", lambda: seen_as(lan, "192.168.70.9", "192.168.50.9") == "192.168.50.9", 20)
        self.assertEqual(seen_as(router, "192.168.50.9", "192.168.70.9"), "")
        use(enabled=False)
        self.assertEqual(seen_as(lan, "192.168.70.9", "192.168.50.9"), "")
        self.assertNotIn("192.168.70.0/24", run("ip", "route").stdout)
        self.keep(more={}, **ways)
        use()  # from nothing, networkd makes it with the site
        self.until("the way to the site", lambda: seen_as(lan, "192.168.70.9", "192.168.50.9") == "192.168.50.9", 20)

    @unittest.skipUnless(HAS_IPSEC, "this machine has no strongSwan, or this kernel no IPsec interfaces")
    def test_ipsec(self):
        """A firewall of another brand: strongSwan with settings of its own, that knows nothing of our interface."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        router, lan, seen_as = self.two_sites("--mount", "--propagation", "private")
        net, router = router, [*router, "-m", "-r"]
        for folder in ("/etc/swanctl/conf.d", "/etc/strongswan.d"):
            for number, place in enumerate(([], router)):
                run(*place, "sh", "-c", f"rm -rf /run/{number}{folder} && mkdir -p /run/{number}{folder} && cp -r {folder}/. /run/{number}{folder} && mount --bind /run/{number}{folder} {folder}")
            self.addCleanup(run, "umount", folder)  # the next test does this again
        theirs = """connections { us { version = 2
            proposals = aes256-sha256-modp2048
            local { auth = psk
              id = 203.0.113.2 }
            remote { auth = psk
              id = 203.0.113.1 }
            children { all { local_ts = 192.168.70.0/24
              remote_ts = 192.168.50.0/24
              esp_proposals = aes256-sha256-modp2048 } } } }
            secrets { ike-us { secret = "a long key, shared \\"here\\"" } }"""
        run(*router, "sh", "-c", "cat > /etc/swanctl/conf.d/theirs.conf", input=theirs)
        run(*router, "sh", "-c", "rm -rf /run/own && mkdir -p /run/own && mount --bind /run/own /run")  # its socket is not ours
        run(*router, "ip", "route", "add", "192.168.50.0/24", "via", "203.0.113.1", "src", "192.168.70.9")
        other = subprocess.Popen([*router, "/usr/sbin/charon-systemd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.until("their strongSwan", lambda: subprocess.run([*router, "swanctl", "--load-all", "--noprompt"], capture_output=True).returncode == 0)

        secrets = Path("/etc/fwcore/secrets")
        secrets.mkdir(exist_ok=True)
        good, bad = "s" + "1" * 24, "s" + "2" * 24
        (secrets / good).write_text('a long key, shared "here"\n')
        (secrets / bad).write_text("another long key\n")
        Path("/run/fwcore-ipsec").mkdir(exist_ok=True)
        running = []

        def use(**changes):
            self.keep(more={"ipsec_sites": [{"name": "office", "networks": ["192.168.70.0/24"], "ours": ["eth2"], "endpoint": "203.0.113.2", "secret": good, **changes}]}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
            for process in running:
                process.terminate()
                process.wait()
            running[:] = [subprocess.Popen([sys.executable, "-m", "fwcore", "ipsec"])]
            self.addCleanup(running[0].wait)
            self.addCleanup(running[0].kill)

        def state():
            return self.engine.vpn()["ipsec"].get("office", {})
        use(secret=bad)
        self.until("the wrong key", lambda: "do not match" in (state().get("problem") or ""), 40)
        self.assertEqual(seen_as(lan, "192.168.70.9", "192.168.50.9"), "")
        use()
        self.until("the way to the site", lambda: seen_as(lan, "192.168.70.9", "192.168.50.9") == "192.168.50.9", 40)  # and with its own address
        self.assertEqual(seen_as(net, "192.168.50.9", "192.168.70.9"), "192.168.70.9")
        self.until("the state", lambda: state().get("connected") and state()["received"] > 0, 15)
        self.assertIsNone(state()["problem"])
        self.assertIn("proto esp", run(*router, "ip", "xfrm", "state").stdout)
        big = "import socket; s = socket.create_connection(('192.168.70.9', 80), 3, ('192.168.50.9', 0)); print(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))"
        self.assertLessEqual(int(run(*lan, sys.executable, "-c", big).stdout), 1360)
        use(start="here")
        self.until("only we may start", lambda: seen_as(lan, "192.168.70.9", "192.168.50.9") == "192.168.50.9", 40)
        self.assertEqual(seen_as(net, "192.168.50.9", "192.168.70.9"), "")
        self.keep(more={}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        self.assertNotIn("ipsec0", run("ip", "link").stdout)
        self.assertEqual(seen_as(lan, "192.168.70.9", "192.168.50.9"), "")

    def test_ports_as_one(self):
        """Two devices at two ports: one network, or kept apart, or two cables of one line, and back."""
        run("ip", "link", "add", "eth3", "type", "veth", "peer", "name", "far3")
        self.addCleanup(subprocess.run, ["ip", "link", "delete", "eth3"], capture_output=True)
        ping = {"management": {"zones": ["MGMT", "LAN"], "tcp_ports": [443]}}
        places = {}
        for number in (2, 3):
            other = subprocess.Popen(["unshare", "--net", "sleep", "150"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            there = places[number] = ["nsenter", "-t", str(other.pid), "-n"]
            run("ip", "link", "set", f"far{number}", "netns", str(other.pid))
            if number == 2:
                self.addCleanup(run, *there, "ip", "link", "set", "far2", "netns", str(os.getpid()))
            run(*there, "ip", "addr", "add", f"192.168.50.{number}/24", "dev", f"far{number}")
            run(*there, "ip", "link", "set", f"far{number}", "up")

        def reaches(place, address):
            return subprocess.run([*places[place], "ping", "-c", "1", "-W", "1", address], capture_output=True).returncode == 0
        zones, mine = {"eth0": "WAN", "eth1": "MGMT", "sw-lan": "LAN"}, {"sw-lan": {"mode": "static", "address": "192.168.50.1/24"}}
        self.keep(more=ping, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        self.assertTrue(reaches(2, "192.168.50.1"))
        self.assertFalse(reaches(3, "192.168.50.2"))

        def use(kind="switch", **more):
            name = {"switch": "sw-lan"}.get(kind, "lag-lan")
            self.keep(more={**ping, "interfaces": {**{k: v for k, v in zones.items() if k != "sw-lan"}, name: "LAN"}, "interface_addresses": {name: mine["sw-lan"], "eth0": {"mode": "static", "address": "203.0.113.1/24"}}, "port_groups": [{"name": "lan", "kind": kind, "ports": ["eth2", "eth3"], **more}]})
        use()
        self.until("the switch", lambda: reaches(2, "192.168.50.3"), 15)
        self.assertTrue(reaches(2, "192.168.50.1") and reaches(3, "192.168.50.1"))
        self.assertEqual(self.now()["eth2"], [])
        use(apart=True)
        self.until("the ports to be apart", lambda: not reaches(2, "192.168.50.3"), 15)
        self.until("the firewall", lambda: reaches(2, "192.168.50.1") and reaches(3, "192.168.50.1"), 15)
        if subprocess.run(["unshare", "--net", "ip", "link", "add", "x0", "type", "bond"], capture_output=True).returncode == 0:
            for kind, mode in (("backup", "active-backup"), ("lacp", "802.3ad")):
                use(kind)
                self.assertIn(mode, Path("/proc/net/bonding/lag-lan").read_text())
                self.until("both cables", lambda: Path("/proc/net/bonding/lag-lan").read_text().count("Slave Interface") == 2,
                           why=lambda: subprocess.run("tail -40 /run/networkd.log; ip -d link; networkctl; head -50 /etc/systemd/network/*eth[23]* /etc/systemd/network/*lag*", shell=True, text=True, capture_output=True).stdout)
                if kind == "backup":
                    self.until("one cable that works", lambda: reaches(2, "192.168.50.1") or reaches(3, "192.168.50.1"))
        self.keep(more=ping, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        names = [item["name"] for item in kernel.interfaces()]
        self.assertFalse({"sw-lan", "lag-lan"} & set(names), names)
        self.assertFalse(Path("/sys/class/net/eth3/master").exists())
        self.until("the port", lambda: reaches(2, "192.168.50.1"))

    @unittest.skipUnless(shutil.which("openvpn"), "this machine has no OpenVPN")
    def test_openvpn_site(self):
        """The other side is an OpenVPN server, as on a pfSense. We only have the file that it gives."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        everybody_may_use_tun()
        router, lan, seen_as = self.two_sites()
        folder = Path("/run/server")
        (folder / "clients").mkdir(parents=True)
        server, server_cert, _ = openvpn.certificate("office", True)
        ours, our_cert, _ = openvpn.certificate("branch", False)
        for name, text in {"key": server, "cert": server_cert, "ca": our_cert, "clients/branch": "iroute 192.168.50.0 255.255.255.0\n"}.items():
            (folder / name).write_text(text)
        (folder / "conf").write_text(f"""mode server
tls-server
dev tun9
topology subnet
ifconfig 10.44.0.1 255.255.255.0
ifconfig-pool 10.44.0.2 10.44.0.9
push "topology subnet"
push "route 0.0.0.0 0.0.0.0"
push "redirect-gateway def1"
route 192.168.50.0 255.255.255.0 10.44.0.2
port 1195
proto udp4
dh none
key {folder}/key
cert {folder}/cert
<peer-fingerprint>
{":".join(re.findall("..", hashlib.sha256(ssl.PEM_cert_to_DER_cert(our_cert)).hexdigest().upper()))}
</peer-fingerprint>
client-config-dir {folder}/clients
keepalive 1 4
disable-dco
""")
        there = subprocess.Popen([*router, "openvpn", "--config", str(folder / "conf")], stdout=self.enterContext(open("/run/server/log", "w")), stderr=subprocess.STDOUT)
        self.addCleanup(there.wait)
        self.addCleanup(there.kill)
        profile = f"client\ndev tun\nremote 203.0.113.2 1195 udp\ndata-ciphers AES-256-GCM\nkeepalive 1 4\n<ca>\n{server_cert}</ca>\n<cert>\n{our_cert}</cert>\n<key>\n{ours}</key>\n"
        kernel.SECRETS.mkdir(exist_ok=True)
        run("chmod", "755", "/etc/fwcore")
        who = {"user": "test"}
        with mock.patch.object(kernel.grp, "getgrnam", lambda _: mock.Mock(gr_gid=65534)), mock.patch.object(ovpnsites, "netdev", lambda site: f"[NetDev]\nName={site.interface}\nKind=tun\n\n[Tun]\nUser=nobody\nGroup=nogroup\n"):
            saved = self.engine.save_ovpn(profile, "", "", who)
            self.assertEqual(saved["server"], "203.0.113.2:1195 (UDP)")
            site = {"name": "office", "networks": ["192.168.70.0/24"], "ours": ["eth2"], **saved}
            self.keep(more={"openvpn_sites": [site], "rules": []}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
            name = "ovs-" + saved["profile"][1:9]
            self.until("the route", lambda: "192.168.70.0/24 dev " + name in run("ip", "route").stdout)
            self.assertEqual(seen_as(lan, "192.168.70.9", "192.168.50.9"), "")  # and before it is connected, nothing goes into the open
            ovpnsites.RUN.mkdir(exist_ok=True)
            run("chown", "nobody", str(ovpnsites.RUN))
            us = subprocess.Popen(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--bounding-set=-all", "--no-new-privs", sys.executable, "-m", "fwcore", "openvpn-sites"])
            self.addCleanup(us.wait)
            self.addCleanup(us.terminate)

            def state():
                return self.engine.vpn()["openvpn_sites"].get("office", {})
            try:
                self.until("the tunnel", lambda: state().get("connected"), 15)
            except AssertionError:
                raise AssertionError((state(), Path("/run/server/log").read_text()[-2500:])) from None
            self.assertEqual(seen_as(lan, "192.168.70.9", "192.168.50.9"), "192.168.50.9")
            self.assertEqual(seen_as(router, "192.168.50.9", "192.168.70.9"), "192.168.70.9")
            self.assertEqual(len([line for line in run("ip", "route").stdout.splitlines() if name in line]), 1)  # the other side cannot take our internet traffic
            there.kill()
            there.wait()
            self.until("the end of the tunnel", lambda: not state()["connected"], 15)
            self.keep(more={"openvpn_sites": [{**site, "start": "there"}], "rules": []}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
            self.keep(more={}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        self.assertNotIn(name, run("ip", "link").stdout)

    @unittest.skipUnless(HAS_IPSEC, "this machine has no strongSwan, or this kernel no IPsec interfaces")
    def test_ike_for_devices(self):
        """Two keys, used by a strongSwan that asks for the same things as the client in an iPhone."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        phone, lan, seen_as = self.two_sites("--mount", "--propagation", "private")
        net, phone = phone, [*phone, "-m", "-r"]
        for folder in ("/etc/swanctl", "/etc/strongswan.d"):
            for number, place in enumerate(([], phone)):
                run(*place, "sh", "-c", f"rm -rf /run/{number}{folder} && mkdir -p /run/{number}{folder} && cp -r {folder}/. /run/{number}{folder} && mount --bind /run/{number}{folder} {folder}")
            self.addCleanup(run, "umount", folder)  # the next test does this again
        run(*phone, "sh", "-c", "rm -rf /run/own && mkdir -p /run/own && mount --bind /run/own /run")
        run(*net, "ip", "addr", "add", "203.0.113.3/24", "dev", "far0")
        keys, devices = {}, []
        for number, name in ((2, "anna"), (3, "ben"), (2, "stranger")):
            key, _, kept = ike.device(f"m{number:016x}.vpn")
            keys[name] = (number, ike._pem(key), ike.pem(base64.b64decode(kept["certificate"])))
            if name != "stranger":
                devices.append({"name": name, "user": name, "address": f"10.11.0.{number}", "networks": ["192.168.50.0/24", "10.11.0.0/24"], **kept})
        Path("/run/fwcore-ipsec").mkdir(exist_ok=True)
        self.keep(more={"vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.1"}, "ike": {"address": "10.11.0.1/24"}, "vpn_devices": devices, "rules": [],
                        "vpn_users": [{"name": "anna", "groups": ["family"]}, {"name": "ben"}], "vpn_groups": [{"name": "family", "networks": ["eth2"]}]}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        ours = subprocess.Popen([sys.executable, "-m", "fwcore", "ipsec"])
        self.addCleanup(ours.wait)
        self.addCleanup(ours.terminate)
        self.until("strongSwan", lambda: os.path.exists("/run/fwcore-ipsec/phones.json"))
        running = []

        def call(name, address="203.0.113.2", goodbye=True):
            for process in running:
                (process.terminate if goodbye else process.kill)()
                process.wait()
            if not goodbye:  # what a phone without power leaves behind
                for line in ("ip xfrm state flush", "ip xfrm policy flush", "ip addr flush dev far0", "ip addr add 203.0.113.2/24 dev far0", "ip addr add 203.0.113.3/24 dev far0"):
                    run(*net, *line.split())
            number, key, cert = keys[name]
            run(*phone, "sh", "-c", "rm -f /etc/swanctl/x509/* /etc/swanctl/private/*")
            for place, text in (("private/k.pem", key), ("x509/c.pem", cert), ("x509ca/ca.pem", ike.pem(base64.b64decode(kernel.ike_certificate()))), ("conf.d/c.conf", f"""connections {{ fw {{ version = 2
                local_addrs = {address}
                remote_addrs = 203.0.113.1
                vips = 0.0.0.0
                proposals = aes256gcm16-prfsha256-ecp256
                local {{ auth = pubkey
                  certs = c.pem
                  id = m{number:016x}.vpn }}
                remote {{ auth = pubkey
                  id = 203.0.113.1 }}
                children {{ all {{ remote_ts = 0.0.0.0/0
                  esp_proposals = aes256gcm16-ecp256 }} }} }} }}""")):
                run(*phone, "sh", "-c", f"cat > /etc/swanctl/{place}", input=text)
            running[:] = [subprocess.Popen([*phone, "/usr/sbin/charon-systemd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
            self.addCleanup(running[0].wait)
            self.addCleanup(running[0].kill)
            self.until("the strongSwan of the phone", lambda: subprocess.run([*phone, "swanctl", "--load-all", "--noprompt"], capture_output=True).returncode == 0)
            return subprocess.run([*phone, "swanctl", "--initiate", "--child", "all", "--timeout", "10"], capture_output=True, text=True)

        def there():
            return {device["online"]: device for device in self.engine.vpn()["devices"] if device["public_key"] == devices[0]["public_key"]}
        done = call("anna")
        self.assertEqual(done.returncode, 0, done.stdout[-1500:] + Path("/run/charon.fwcore.log").read_text()[-1500:])
        self.assertEqual(seen_as(net, "192.168.50.9", "10.11.0.2"), "10.11.0.2")
        self.assertIn("dst 192.168.50.0/24", run(*net, "ip", "xfrm", "policy").stdout)  # only what the settings say
        self.assertEqual(seen_as(net, "192.168.50.9", "203.0.113.2"), "")
        self.until("the state", lambda: True in (now := there()) and now[True]["received"] > 0, 15)  # the first look can come before the traffic
        self.assertTrue(there()[True]["from"].startswith("203.0.113.2:"))
        self.assertEqual(call("anna", "203.0.113.3", goodbye=False).returncode, 0)  # from another network, and we did not hear that it left
        self.assertEqual(seen_as(net, "192.168.50.9", "10.11.0.2"), "10.11.0.2")
        self.assertNotEqual(call("stranger").returncode, 0)
        self.assertEqual(seen_as(net, "192.168.50.9", "10.11.0.2"), "")
        self.until("the state", lambda: False in there(), 15)
        self.assertGreater(there()[False]["seen"], 0)
        self.assertEqual(call("ben").returncode, 0)
        self.assertIn("10.11.0.3", run(*net, "ip", "addr").stdout)
        self.assertEqual(seen_as(net, "192.168.50.9", "10.11.0.3"), "")  # no user group, so nothing
        self.keep(more={}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")
        self.assertNotIn("ike0", run("ip", "link").stdout)

    @unittest.skipUnless(os.path.exists("/usr/lib/frr/zebra"), "this machine has no FRRouting")
    def test_dynamic_routing(self):
        """A router tells us about its network, with OSPF and then with BGP, and learns ours. A wrong key brings nothing."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        other = subprocess.Popen(["unshare", "--net", "--mount", "--propagation", "private", "sleep", "400"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        run("ip", "link", "set", "far2", "netns", str(other.pid))
        net = ["nsenter", "-t", str(other.pid), "-n"]
        router = [*net, "-m", "-r"]
        self.addCleanup(run, *net, "ip", "link", "set", "far2", "netns", str(os.getpid()))
        for line in ("ip link set lo up", "ip addr add 192.168.70.1/24 dev lo", "ip addr add 192.168.50.2/24 dev far2", "ip link set far2 up"):
            run(*net, *line.split())
        run("install", "-d", "-o", "frr", "-g", "frr", "/run/frr", "/run/theirs")
        run("install", "-d", "/run/fwcore-routing")
        run(*router, "sh", "-c", "mount -t tmpfs own /run/frr && chown frr:frr /run/frr")
        theirs = {"zebra": "", "ospfd": "interface far2\n ip ospf area 0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 good-key\n ip ospf hello-interval 10\ninterface lo\n ip ospf area 0\nrouter ospf\n",
                  "bgpd": "router bgp 65002\n no bgp ebgp-requires-policy\n neighbor 192.168.50.1 remote-as 65001\n neighbor 192.168.50.1 timers connect 1\n address-family ipv4 unicast\n  network 192.168.71.0/24\n  neighbor 192.168.50.1 activate\n"}
        run(*net, "ip", "addr", "add", "192.168.71.1/24", "dev", "lo")
        theirs["ripd"] = ("key chain k\n key 1\n  key-string good-key\n exit\nexit\ninterface far2\n ip rip authentication mode md5\n ip rip authentication key-chain k\nexit\n"
                          "router rip\n version 2\n network far2\n network 192.168.72.0/24\n timers basic 5 30 20\nexit\n")
        run(*net, "ip", "addr", "add", "192.168.72.1/24", "dev", "lo")
        if os.path.exists("/usr/lib/frr/mgmtd"):
            theirs = {"mgmtd": "", **theirs}
        for name, text in theirs.items():
            Path(f"/run/theirs/{name}").write_text(text)
            run("chown", "frr:frr", f"/run/theirs/{name}")
            process = subprocess.Popen([*router, f"/usr/lib/frr/{name}", "-u", "frr", "-g", "frr", "-A", "127.0.0.1", "-P", "0", *(["-f", f"/run/theirs/{name}"] if name not in ("mgmtd", "ripd") else [])], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(process.wait)
            self.addCleanup(process.terminate)
            time.sleep(0.5)
        run(*router, "vtysh", "-f", "/run/theirs/ripd")
        secrets = Path("/etc/fwcore/secrets")
        secrets.mkdir(exist_ok=True)
        good, bad = "s" + "1" * 24, "s" + "2" * 24
        (secrets / good).write_text("good-key\n")
        (secrets / bad).write_text("bad-key\n")
        running = []

        def stop():
            for process in running:
                process.terminate()
                process.wait()
            running.clear()
        self.addCleanup(stop)

        def use(**item):
            self.keep(more={"routing": {"announce": ["eth1"], **item}}, eth1="10.10.10.50/24", eth2="192.168.50.1/24")
            stop()
            running.append(subprocess.Popen([sys.executable, "-m", "fwcore", "routing"]))

        def ways(*place):
            return re.sub(r" nhid \d+", "", run(*place, "ip", "route").stdout)
        use(ospf={"networks": ["eth2"], "secret": bad})
        time.sleep(6)
        self.assertNotIn("192.168.70.0", ways())
        use(ospf={"networks": ["eth2"], "secret": good})
        self.until("OSPF", lambda: "192.168.70.1 via 192.168.50.2" in ways() or "192.168.70.0/24 via 192.168.50.2" in ways(), 75)
        self.until("our network there", lambda: "10.10.10.0/24 via 192.168.50.1" in ways(*net), 20)
        self.until("the state", lambda: any(n["up"] for n in self.engine.routing()["neighbors"]) and self.engine.routing()["routes"], 10)
        self.assertEqual(self.engine.routing()["neighbors"][0]["address"], "192.168.50.2")
        use(bgp={"as": 65001, "neighbors": [{"name": "core", "address": "192.168.50.2", "as": 65002}]})
        self.until("BGP", lambda: "192.168.71.0/24 via 192.168.50.2" in ways(), 40)
        self.assertNotIn("192.168.70", ways())
        self.until("the state", lambda: [(n["name"], n["up"]) for n in self.engine.routing()["neighbors"]] == [("core", True)], 10)
        self.until("our network there", lambda: "10.10.10.0/24 via 192.168.50.1" in ways(*net), 20)

        def near():
            return [(n["kind"], n["address"], n["up"]) for n in self.engine.routing()["neighbors"]]
        use(rip={"networks": ["eth2"], "secret": bad})
        self.until("the refusal", lambda: near() == [("RIP", "192.168.50.2", False)], 30)
        self.assertNotIn("192.168.7", ways())
        use(rip={"networks": ["eth2"], "secret": good})
        self.until("RIP", lambda: "192.168.72.0/24 via 192.168.50.2" in ways(), 40)
        self.until("the state", lambda: near() == [("RIP", "192.168.50.2", True)], 10)
        self.until("our network there", lambda: "10.10.10.0/24 via 192.168.50.1" in ways(*net), 40)
        stop()
        self.assertNotIn("192.168.7", ways())

    @unittest.skipUnless(shutil.which("hostapd") and shutil.which("wpa_supplicant"), "this machine has no hostapd")
    def test_port_login(self):
        """A switch that lets a port in only after a sign-in: with a password, and with a certificate. A wrong one is refused."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        other = subprocess.Popen(["unshare", "--net", "sleep", "200"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        run("ip", "link", "set", "far0", "netns", str(other.pid))
        there = ["nsenter", "-t", str(other.pid), "-n"]
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        self.addCleanup(run, *there, "ip", "link", "set", "far0", "netns", str(os.getpid()))
        run(*there, "ip", "link", "set", "far0", "up")
        folder = Path("/run/switch")
        folder.mkdir()
        switch_key, switch_cert, _ = openvpn.certificate("switch", True)
        our_key, our_cert, _ = openvpn.certificate("us", False)
        (folder / "key").write_text(switch_key)
        (folder / "cert").write_text(switch_cert)
        (folder / "ca").write_text(switch_cert + our_cert)
        (folder / "users").write_text('"dana" PEAP\n"us" TLS\n"dana" MSCHAPV2 "right one" [2]\n')
        (folder / "conf").write_text(f"interface=far0\ndriver=wired\nlogger_stdout=-1\nlogger_stdout_level=1\nieee8021x=1\neap_reauth_period=0\nuse_pae_group_addr=1\neap_server=1\neap_user_file={folder}/users\nca_cert={folder}/ca\nserver_cert={folder}/cert\nprivate_key={folder}/key\n")
        switch = subprocess.Popen([*there, "hostapd", str(folder / "conf")], stdout=self.enterContext(open("/run/switch/log", "w")), stderr=subprocess.STDOUT)
        self.addCleanup(switch.wait)
        self.addCleanup(switch.terminate)
        kernel.SECRETS.mkdir(exist_ok=True)
        portlogin.RUN.mkdir(exist_ok=True)
        running = []

        def stop():
            for process in running:
                process.terminate()
                process.wait()
            running.clear()
        self.addCleanup(stop)

        def use(method, user, password="", certificates=""):
            stop()
            (portlogin.RUN / "status.json").unlink(missing_ok=True)
            secret = self.engine.save_port_login(method, password, certificates, {"user": "test"})["secret"]
            self.keep(more={"port_logins": {"eth0": {"method": method, "user": user, "secret": secret}}}, eth0={"mode": "dhcp"}, eth2="192.168.50.1/24")
            running.append(subprocess.Popen([sys.executable, "-m", "fwcore", "port-login"], stdout=subprocess.DEVNULL))

        def login():
            return next(item for item in self.engine.overview()["interfaces"] if item["name"] == "eth0")["login"]

        def said():
            return (login(), Path("/run/switch/log").read_text()[-2500:])
        use("peap", "dana", "wrong", switch_cert)
        self.until("the refusal", lambda: "did not accept" in (login()["problem"] or ""), 30, said)
        use("peap", "dana", "right one", our_cert)  # not the certificate of this switch, so it does not get the password
        self.until("the refusal", lambda: "did not accept" in (login()["problem"] or ""), 30, said)
        use("peap", "dana", "right one", switch_cert)
        self.until("the sign-in with a password", lambda: login()["open"], 40, said)
        use("tls", "us", certificates=our_key + our_cert + switch_cert)
        self.until("the sign-in with a certificate", lambda: login()["open"], 40, said)
        for name in ("eth0.key", "eth0.conf"):
            self.assertEqual((portlogin.RUN / name).stat().st_mode & 0o777, 0o600)
        stop()
        self.keep(more={}, eth0="203.0.113.1/24", eth2="192.168.50.1/24")

    def test_vpn_service(self):
        """One device goes out through a VPN service, the other one does not, and nothing leaves next to it."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))

        def far(port):
            other = subprocess.Popen(["unshare", "--net", "sleep", "100"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            run("ip", "link", "set", port, "netns", str(other.pid))
            there = ["nsenter", "-t", str(other.pid), "-n"]
            self.addCleanup(run, *there, "ip", "link", "set", port, "netns", str(os.getpid()))
            return there

        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        internet, lan = far("far0"), far("far2")
        ours, theirs = (run("wg", "genkey").stdout.strip() for _ in range(2))
        public = [run("wg", "pubkey", input=key).stdout.strip() for key in (ours, theirs)]
        Path("/run/service.key").write_text(theirs)
        # 9.9.9.9 is a server on the internet, and 203.0.113.2 the one of the VPN service.
        for line in ("ip link set lo up", "ip addr add 9.9.9.9/32 dev lo", "ip addr add 203.0.113.2/24 dev far0", "ip link set far0 up", "ip link add wg0 type wireguard",
                     f"wg set wg0 private-key /run/service.key listen-port 51820 peer {public[0]} allowed-ips 10.2.0.2/32", "ip addr add 10.2.0.1/24 dev wg0", "ip link set wg0 up"):
            run(*internet, *line.split())
        for line in ("ip addr add 192.168.50.9/24 dev far2", "ip addr add 192.168.50.8/24 dev far2", "ip link set far2 up", "ip route add default via 192.168.50.1"):
            run(*lan, *line.split())
        code = "import socket\ns = socket.create_server(('', 80))\nwhile True: c, a = s.accept(); c.sendall(a[0].encode()); c.close()"
        server = subprocess.Popen([*internet, sys.executable, "-c", code])
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)

        def seen_as(device, host="9.9.9.9"):
            """The address that the server on the internet sees."""
            script = f"import socket; print(socket.create_connection(('{host}', 80), 2, ('{device}', 0)).recv(99).decode())"
            return subprocess.run([*lan, sys.executable, "-c", script], capture_output=True, text=True).stdout.strip()

        self.assertEqual(self.engine.vpn_key(ours, "", {"user": "test"})["key"], public[0])
        service = {"name": "proton", "server": "203.0.113.2", "port": 51820, "public_key": public[1], "address": "10.2.0.2/32", "key": public[0], "preshared": False}
        more = {"vpn_services": [service], "network_templates": [{"name": "private", "devices": ["192.168.50.9"], "service": "proton"}],
                "rules": [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}], "outbound_nat": [{"name": "nat", "src_zone": "LAN"}]}
        ways = {"eth0": {"mode": "static", "address": "203.0.113.1/24", "gateway": "203.0.113.2"}, "eth2": "192.168.50.1/24"}
        self.keep(more=more, **ways)
        self.assertNotIn(ours, self.store.read(self.store.state().confirmed))
        self.until("the VPN service", lambda: seen_as("192.168.50.9") == "10.2.0.2", 25)
        self.assertEqual(seen_as("192.168.50.8"), "203.0.113.1")
        found = self.engine.vpn()["services"]
        self.assertEqual([each["public_key"] for each in found], [public[1]])
        self.assertGreater(found[0]["seen"], time.time() - 60)
        # The service does not answer: nothing, and not the normal way.
        run(*internet, "ip", "link", "set", "wg0", "down")
        self.assertEqual((seen_as("192.168.50.9"), seen_as("192.168.50.8")), ("", "203.0.113.1"))
        # The interface itself is gone, so the routing would choose the normal way.
        name = next(name for name in self.now() if name.startswith("vpnout-"))
        run("ip", "link", "delete", name)
        self.assertEqual((seen_as("192.168.50.9"), seen_as("192.168.50.8")), ("", "203.0.113.1"))
        self.keep(eth2="192.168.50.1/24")
        self.assertEqual([name for name in self.now() if name.startswith("vpnout-")], [])
        self.assertNotIn("fwmark", run("ip", "rule").stdout)

    @unittest.skipUnless(shutil.which("keepalived") and shutil.which("conntrackd"), "this machine has no keepalived or conntrackd")
    def test_shared_address(self):
        """The address that belongs to two firewalls stays when networkd changes something, or comes back at once."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        self.addCleanup(run, "ip", "link", "set", "far2", "down")
        run("ip", "link", "set", "far2", "up")
        name = "s" + "3" * 24
        Path("/etc/fwcore/secrets").mkdir(exist_ok=True)
        (Path("/etc/fwcore/secrets") / name).write_text("a long secret\n")
        Path("/run/fwcore-pair").mkdir(exist_ok=True)

        def use(last, **more):
            pair = {"port": "eth1", "peer": "10.10.10.51", "secret": name, "addresses": {"eth2": {"shared": "192.168.50.1", "other": "192.168.50.3"}}}
            self.keep(more={"pair": pair, "network_services": {"eth2": {"dhcp": {"from": "192.168.50.100", "to": last}}}, **more}, eth1="10.10.10.50/24", eth2="192.168.50.2/24")
        use("192.168.50.120")
        code = "from fwcore import pair; pair.serve('/etc/fwcore/pair.json', lambda *a, **b: {'settings': None, 'files': {}})"
        service = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(service.wait)
        self.addCleanup(service.terminate)
        both = ["192.168.50.1/24", "192.168.50.2/24"]
        self.until("the shared address", lambda: sorted(self.now()["eth2"]) == both and kernel.pair_status().get("active"), 15)
        self.assertIn("does not answer", kernel.pair_status()["problem"])
        use("192.168.50.130", dns_servers=["9.9.9.9"])
        run("networkctl", "reload")
        run("networkctl", "reconfigure", "eth2")
        time.sleep(1)
        self.until("the shared address again", lambda: sorted(self.now()["eth2"]) == both, 12)
        time.sleep(4)
        self.assertEqual(sorted(self.now()["eth2"]), both)
        self.assertIn("67", run("nft", "list", "set", "inet", "fwcore", "pair_active").stdout.split("inet_service")[1])
        service.terminate()
        service.wait()
        self.until("no shared address", lambda: self.now()["eth2"] == ["192.168.50.2/24"], 5)

    @unittest.skipUnless(os.path.exists("/usr/bin/suricata"), "this machine has no Suricata")
    def test_intrusion_protection(self):
        """Suricata sees an attack on the way through, tells it, and stops it if it may. Without it, the traffic passes."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        sides = []
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        for port in ("far0", "far2"):
            other = subprocess.Popen(["unshare", "--net", "sleep", "170"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            run("ip", "link", "set", port, "netns", str(other.pid))
            sides.append(["nsenter", "-t", str(other.pid), "-n"])
            self.addCleanup(run, *sides[-1], "ip", "link", "set", port, "netns", str(os.getpid()))
        internet, lan = sides
        for line in ("ip link set lo up", "ip addr add 9.9.9.9/32 dev lo", "ip addr add 203.0.113.2/24 dev far0", "ip link set far0 up"):
            run(*internet, *line.split())
        for line in ("ip addr add 192.168.50.9/24 dev far2", "ip link set far2 up", "ip route add default via 192.168.50.1"):
            run(*lan, *line.split())
        server = subprocess.Popen([*internet, sys.executable, "-m", "http.server", "80", "--directory", "/usr/lib/python3/dist-packages"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)

        def answers(path):
            return subprocess.run([*lan, "curl", "-s", "-m", "3", "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", f"http://9.9.9.9{path}"], capture_output=True, text=True).stdout
        for folder in (intrusion.FOLDER, intrusion.RUN):
            folder.mkdir(parents=True, exist_ok=True)
        for name in ("events.json", "firewall.rules"):
            (intrusion.FOLDER / name).unlink(missing_ok=True)
        (intrusion.FOLDER / "rules.tar.gz").write_bytes(archive(emerging__malware=EVIL + "\n" + EVIL.replace("evil", "strange").replace("100", "101") + "\n" + MILD))
        running = []

        def stop():
            for process in running:
                process.terminate()
                process.wait()
            running.clear()
        self.addCleanup(stop)

        def use(**item):
            ways = {"eth0": {"mode": "static", "address": "203.0.113.1/24", "gateway": "203.0.113.2"}, "eth2": "192.168.50.1/24"}
            self.keep(more={"rules": [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}], "outbound_nat": [{"name": "nat", "src_zone": "LAN"}], "network_services": {"eth2": {}}, "intrusion": {"networks": ["eth2"], **item}}, **ways)
            stop()
        use()
        self.until("traffic without Suricata", lambda: answers("/evil") == "404")
        running.append(subprocess.Popen([sys.executable, "-m", "fwcore", "intrusion"]))
        self.until("Suricata", lambda: self.engine.threats()["status"]["state"] == "on", 60)
        self.assertEqual((answers("/"), answers("/evil")), ("200", "404"))
        question = "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(bytes.fromhex('123401000001000000000000046d696c6404746573740000010001'), ('192.168.50.1', 53))"
        run(*lan, sys.executable, "-c", question)
        self.until("both alerts", lambda: {(e["sid"], e["device"], e["action"]) for e in self.engine.threats()["events"]} == {(100, "192.168.50.9", "seen"), (200, "192.168.50.9", "seen")}, 15)
        use(block=True, ignore=[{"sid": 101, "name": "Strange"}])
        running.append(subprocess.Popen([sys.executable, "-m", "fwcore", "intrusion"]))
        self.until("Suricata", lambda: self.engine.threats()["status"]["state"] == "on", 60)
        self.assertEqual((answers("/"), answers("/evil"), answers("/strange")), ("200", "000", "404"))
        self.until("the block", lambda: self.engine.threats()["events"][0]["action"] == "blocked", 15)
        stop()
        self.assertEqual(answers("/evil"), "404")

    @unittest.skipUnless(HAS_IPV6, "this kernel has no IPv6")
    def test_ipv6_from_the_provider(self):
        """A provider that announces itself and hands out a prefix (DHCPv6-PD), and a device that makes its address from it."""
        others = []
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        for port in ("far0", "far2"):
            other = subprocess.Popen(["unshare", "--net", "sleep", "100"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            run("ip", "link", "set", port, "netns", str(other.pid))
            there = ["nsenter", "-t", str(other.pid), "-n"]
            self.addCleanup(run, *there, "ip", "link", "set", port, "netns", str(os.getpid()))
            others.append(there)
        provider, device = others
        for line in ("ip link set lo up", "ip link set far0 up", "ip addr add 2001:db8:1::1/64 dev far0 nodad"):
            run(*provider, *line.split())
        run(*device, "sysctl", "-w", "net.ipv6.conf.far2.accept_ra=2")
        run(*device, "ip", "link", "set", "far2", "up")
        server = subprocess.Popen([*provider, sys.executable, str(Path(__file__).parent / "provider.py"), "far0"], stdout=subprocess.PIPE, text=True)
        self.addCleanup(server.stdout.close)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        self.assertEqual(server.stdout.readline(), "ready\n")

        def six(name, where=()):
            found = json.loads(run(*where, "ip", "-j", "-6", "addr", "show", "dev", name, "scope", "global").stdout)
            return [a["local"] for item in found for a in item.get("addr_info", []) if "local" in a and not a.get("tentative")]

        ways = {"eth0": {"mode": "dhcp"}, "eth2": "192.168.50.1/24"}
        self.keep(more={"ipv6": {"port": "eth0", "networks": ["eth2"]}}, **ways)
        self.until("an address on the internet port", lambda: any(a.startswith("2001:db8:1:") for a in six("eth0")), 30)
        self.until("a network from the provider", lambda: any(a.startswith("2001:db8:77") for a in six("eth2")), 30)
        self.until("an address of the device", lambda: any(a.startswith("2001:db8:77") for a in six("far2", device)), 30)
        self.assertIn("default", run(*device, "ip", "-6", "route").stdout)
        self.assertIn("default", run("ip", "-6", "route").stdout)
        self.keep(more={"ipv6": {"port": "eth0", "networks": ["eth2"], "address": "2001:db8:1::2/64", "gateway": "2001:db8:1::1", "prefix": "2001:db8:88::/56"}}, **ways)
        self.until("the fixed addresses", lambda: "2001:db8:1::2" in six("eth0") and "2001:db8:88::1" in six("eth2"))
        self.until("an address of the device from the fixed prefix", lambda: any(a.startswith("2001:db8:88:") for a in six("far2", device)), 30)
        self.keep(**ways)
        self.until("no IPv6", lambda: not six("eth0") and not six("eth2"))
        self.log.seek(0)
        for word in ("Unknown", "ignoring assignment", "Failed to parse"):
            self.assertNotIn(word, self.log.read())
            self.log.seek(0)

    @unittest.skipUnless(HAS_IPV6 and shutil.which("tayga") and shutil.which("dnsmasq"), "needs IPv6, tayga and dnsmasq")
    def test_devices_without_ipv4(self):
        """A device that has only IPv6 asks for a name, and opens the page of a server that has only IPv4."""
        tell = kernel._tell
        self.enterContext(mock.patch.object(kernel, "_tell", lambda what, *command: "" if command[0] == "systemctl" else tell(what, *command)))
        everybody_may_use_tun()
        self.addCleanup(run, "ip", "link", "set", "far0", "up")
        others = []
        for port in ("far0", "far2"):
            other = subprocess.Popen(["unshare", "--net", "sleep", "200"])
            self.addCleanup(other.wait)
            self.addCleanup(other.kill)
            self.until("the other side", lambda other=other: os.readlink(f"/proc/{other.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
            run("ip", "link", "set", port, "netns", str(other.pid))
            there = ["nsenter", "-t", str(other.pid), "-n"]
            self.addCleanup(run, *there, "ip", "link", "set", port, "netns", str(os.getpid()))
            others.append(there)
        internet, device = others
        for line in ("ip link set lo up", "ip link set far0 up", "ip addr add 203.0.113.2/24 dev far0", "ip addr add 2001:db8:1::1/64 dev far0 nodad"):
            run(*internet, *line.split())
        server = subprocess.Popen([*internet, sys.executable, "-c", """import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode() + b"." * (200000 if "big" in self.path else 0))
http.server.ThreadingHTTPServer(("203.0.113.2", 80), H).serve_forever()"""], stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        run(*device, "sysctl", "-w", "net.ipv6.conf.far2.accept_ra=2")
        run(*device, "ip", "link", "set", "far2", "up")
        mac = json.loads(run(*device, "ip", "-j", "link", "show", "far2").stdout)[0]["address"]
        ways = {"eth0": "203.0.113.1/24", "eth2": "192.168.50.1/24"}
        allow = {"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}
        more = {"network_services": {"eth2": {}}, "dns_names": [{"name": "shop.example.org", "address": "203.0.113.2"}, {"name": "desk.example.org", "address": "10.10.10.50"}], "rules": [allow], "outbound_nat": [{"name": "lan", "src_zone": "LAN"}],
                "ipv6": {"port": "eth0", "networks": ["eth2"], "nat64": ["eth2"], "address": "2001:db8:1::2/64", "gateway": "2001:db8:1::1", "prefix": "2001:db8:88::/56"}}
        run("chmod", "755", "/etc/fwcore")
        with mock.patch.object(nat64, "netdev", lambda: "[Tun]\nUser=nobody\nGroup=nogroup\n"):
            self.keep(more=more, **ways)
            self.until("the way into the translator", lambda: "fd6e:a35b:91c4::/96 dev nat64-0" in run("ip", "-6", "route").stdout, why=lambda: run("ip", "-6", "route").stdout)
            Path("/run/systemd/resolve").mkdir(exist_ok=True)
            Path("/run/systemd/resolve/resolv.conf").touch()
            names = subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--user=root", "--pid-file=", f"--conf-file={kernel.DNS_FILES / 'dnsmasq.conf'}"], stderr=subprocess.DEVNULL)
            self.addCleanup(names.wait)
            self.addCleanup(names.kill)
            nat64.RUN.mkdir(exist_ok=True)
            run("chown", "nobody", str(nat64.RUN))
            us = subprocess.Popen(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--bounding-set=-all", "--no-new-privs", sys.executable, "-m", "fwcore", "nat64"])
            self.addCleanup(us.wait)
            self.addCleanup(us.terminate)
            self.until("an address of the device", lambda: any(a["local"].startswith("2001:db8:88:") and not a.get("tentative") for item in json.loads(run(*device, "ip", "-j", "-6", "addr", "show", "dev", "far2", "scope", "global").stdout) for a in item.get("addr_info", []) if "local" in a), 30)
            gateway = json.loads(run(*device, "ip", "-j", "-6", "route", "show", "default").stdout)[0]["gateway"]

            def looked_up(name="shop.example.org", server=f"{gateway}%far2", tcp=False):
                """What the device hears about a name."""
                query = b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0\0\x1c\0\1"
                script = f"""import socket, struct
s = socket.socket(socket.AF_INET6, socket.{"SOCK_STREAM" if tcp else "SOCK_DGRAM"}); s.settimeout(2)
s.connect(socket.getaddrinfo({server!r}, 53)[0][4]); q = {query!r}
s.sendall({"struct.pack('!H', len(q)) + q" if tcp else "q"}); print(s.recv(4096){"[2:]" if tcp else ""}.hex())"""
                done = subprocess.run([*device, sys.executable, "-c", script], text=True, capture_output=True)
                if not done.stdout.strip():
                    return done.stderr[-200:]
                said = nat64.read(bytes.fromhex(done.stdout))
                return f"error {said[0] & 15}" if said[0] & 15 else [str(ipaddress.IPv6Address(r.data)) for r in said[4]]

            def page(address="fd6e:a35b:91c4::cb00:7102", path=""):
                done = subprocess.run([*device, sys.executable, "-c", f"import urllib.request; print(urllib.request.urlopen('http://[{address}]/{path}', timeout=3).read().decode())"], text=True, capture_output=True)
                return done.stdout.strip()
            self.until("the names", lambda: looked_up() == ["fd6e:a35b:91c4::cb00:7102"], 20, why=looked_up)
            self.assertEqual(looked_up(tcp=True), ["fd6e:a35b:91c4::cb00:7102"])
            self.assertEqual(looked_up(server="2001:4860:4860::8888"), ["fd6e:a35b:91c4::cb00:7102"])  # whichever server it asks
            self.assertEqual(page(), "203.0.113.1")
            self.assertEqual(len(page(path="big")), 200011)
            # The rules for IPv4 decide: nothing allows the way to the other network.
            self.assertEqual(looked_up("desk.example.org"), ["fd6e:a35b:91c4::a0a:a32"])
            self.assertEqual(run(*device, "sh", "-c", "ping -6 -c 1 -W 2 fd6e:a35b:91c4::cb00:7102 | grep -c ' 0% packet loss'").stdout.strip(), "1")
            for changed in ({"rules": [{**allow, "name": "no", "action": "deny", "destination": ["shop"]}, allow], "addresses": [{"name": "shop", "value": "203.0.113.2"}]},
                            {"rules": [{**allow, "name": "no", "action": "deny", "source": ["it"]}, allow], "addresses": [{"name": "it", "value": mac}]}, {"rules": []}):
                self.keep(more={**more, **changed}, **ways)
                self.assertEqual(page(), "")
            self.keep(more=more, **ways)
            self.until("the page again", lambda: page() == "203.0.113.1")
            # Once it has IPv4 too, it hears only the truth.
            run(*device, "ip", "addr", "add", "192.168.50.9/24", "dev", "far2")
            run(*device, "sh", "-c", "ping -c 1 -W 2 192.168.50.1 || true")
            self.until("no more translated names", lambda: looked_up() == [], why=looked_up)
            us.terminate()
            self.assertEqual(us.wait(10), 0)
            self.keep(**ways)
        self.assertNotIn("nat64", run("ip", "link").stdout)
        self.log.seek(0)
        said = self.log.read()
        for word in ("Unknown", "ignoring assignment", "Failed to parse"):
            self.assertNotIn(word, said)

    def test_wan_and_automatic_addresses(self):
        self.keep(eth0={"mode": "static", "address": "203.0.113.2/29", "gateway": "203.0.113.1", "dns": ["1.1.1.1"]}, eth2={"mode": "dhcp"})
        end = time.monotonic() + 5
        while "default via 203.0.113.1 dev eth0" not in run("ip", "route").stdout:
            self.assertLess(time.monotonic(), end, "no default route")
            time.sleep(0.1)
        self.keep(eth0={"mode": "dhcp"})
        self.wait_for({"eth0": []})
        said = Path("/run/networkd.log").read_text().replace("Failed to set master interface: Invalid argument", "")  # that is about a port, not a file
        for word in ("Unknown", "nvalid", "ignoring assignment", "Failed to parse"):
            self.assertNotIn(word, said)

    def test_a_dead_networkd_undoes_the_change(self):
        self.keep()
        self.networkd.send_signal(19)  # SIGSTOP: it no longer answers
        self.addCleanup(self.networkd.send_signal, 18)
        real, kernel.RELOAD_SECONDS = kernel.RELOAD_SECONDS, 1
        self.addCleanup(setattr, kernel, "RELOAD_SECONDS", real)
        with self.assertLogs("fwcore", "ERROR"):
            self.apply(eth1="10.10.10.60/24")
        self.assertEqual(self.store.state(), State(confirmed=1))
        self.assertEqual(kernel.setting_files(), {})
        self.assertIn("eth1", self.now())
        self.assertIn("new network settings did not work", self.audit.read(1)[0]["detail"])


if __name__ == "__main__":
    unittest.main()
