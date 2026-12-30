"""Address changes with a real systemd-networkd, run by test_addresses.py.

It runs in its own network and mount namespace, so the machine's own network
and files are out of reach.
"""
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from fwcore import kernel
from fwcore.audit import Audit
from fwcore.engine import ApplyError, Engine
from fwcore.store import State, Store
from tests.netns.lab import needs_vlans, run

BUS = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/></policy></busconfig>"""
UBUNTU = "[Match]\nName=eth1\n[Network]\nLinkLocalAddressing=no\nAddress=10.10.10.50/24\n"


def config(vlans=(), **addresses):
    zones = {"eth0": "WAN", "eth1": "MGMT", "eth2": "LAN", **{f"eth2.{number}": "LAN" for number in vlans}}
    return json.dumps({
        "version": 1, "interfaces": zones, "vlans": [{"name": f"v{number}", "port": "eth2", "id": number} for number in vlans],
        "interface_addresses": {name: a if isinstance(a, dict) else {"mode": "static", "address": a} for name, a in addresses.items()},
    })


class NetworkdTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FW_NETWORKD_LAB") != "1" or len(kernel.interfaces()) > 0:
            raise unittest.SkipTest("runs only through test_addresses.py")
        run("mount", "-t", "tmpfs", "lab", "/run")
        run("mount", "-t", "tmpfs", "lab", "/etc/systemd/network")
        kernel.DNS_FILES = Path("/etc/systemd/network/dns")  # never the real ones of this machine
        run("mount", "-t", "sysfs", "lab", "/sys")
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
    def until(what, ready):
        end = time.monotonic() + 8
        while not ready():
            assert time.monotonic() < end, f"{what} did not start"
            time.sleep(0.05)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.audit = Audit(Path(folder.name) / "audit.log")
        self.store = Store(folder.name)
        self.engine = self.restarted()
        for file in kernel.NETWORK_FILES.glob("*.*"):
            file.unlink()
        subprocess.run(["networkctl", "reload"], capture_output=True)
        self.wait_for({"eth1": ["10.10.10.50/24"], "eth2": []})

    def restarted(self):
        return Engine(self.store, audit=self.audit)

    def now(self):
        return {item["name"]: item["addresses"] for item in kernel.interfaces()}

    def wait_for(self, expected, seconds=8):
        end = time.monotonic() + seconds
        while {name: self.now()[name] for name in expected} != expected:
            self.assertLess(time.monotonic(), end, (self.now(), expected))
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

    @needs_vlans
    def test_vlans_come_and_go(self):
        both = {"eth2": "192.168.50.1/24", "eth2.20": "192.168.60.1/24"}
        self.keep(vlans=[20, 30], **both)
        self.assertEqual({name: self.now()[name] for name in ("eth2", "eth2.20", "eth2.30")}, {**{n: [a] for n, a in both.items()}, "eth2.30": []})
        link = json.loads(run("ip", "-d", "-j", "link", "show", "eth2.20").stdout)[0]
        self.assertEqual((link["link"], link["linkinfo"]["info_data"]["id"]), ("eth2", 20))
        self.apply(vlans=[40], eth2="192.168.50.1/24", **{"eth2.40": "192.168.60.1/24"})
        self.assertEqual([name for name in sorted(self.now()) if name.startswith("eth2")], ["eth2", "eth2.40"])
        self.engine.cancel()
        self.wait_for({"eth2.20": ["192.168.60.1/24"]})
        self.assertEqual([name for name in sorted(self.now()) if name.startswith("eth2")], ["eth2", "eth2.20", "eth2.30"])
        self.keep()
        self.assertEqual([name for name in self.now() if "." in name], [])

    def test_wan_and_automatic_addresses(self):
        self.keep(eth0={"mode": "static", "address": "203.0.113.2/29", "gateway": "203.0.113.1", "dns": ["1.1.1.1"]}, eth2={"mode": "dhcp"})
        end = time.monotonic() + 5
        while "default via 203.0.113.1 dev eth0" not in run("ip", "route").stdout:
            self.assertLess(time.monotonic(), end, "no default route")
            time.sleep(0.1)
        self.keep(eth0={"mode": "dhcp"})
        self.wait_for({"eth0": []})
        self.log.seek(0)
        for word in ("Unknown", "nvalid", "ignoring assignment", "Failed to parse"):
            self.assertNotIn(word, self.log.read())
            self.log.seek(0)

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
