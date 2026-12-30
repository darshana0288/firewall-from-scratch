"""DHCP and DNS with the real dnsmasq, the real rules and real packets."""
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore import kernel
from fwcore.compiler import compile_config
from fwcore.model import parse
from fwcore.services import DNS_FILE, LEASES, render
from tests.netns.lab import LAN, SECOND_PC, WAN, NetLab, inside, needs_root, run
from tests.test_model import lab

CLIENT = str(Path(__file__).parent / "client.py")
PC, PRINTER = "02:00:00:00:00:01", "02:00:00:00:00:02"
SERVICES = {
    "interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}},
    "network_services": {"lan0": {"dhcp": {"from": "10.1.0.100", "to": "10.1.0.110"}}, "dmz0": {}},
    "reservations": [{"name": "printer", "mac": PRINTER, "address": "10.1.0.40"}],
    "dns_servers": [WAN],
}


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class ServiceTest(NetLab):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.folder.chmod(0o755)
        cls.start("wan", "bind-dynamic\nno-hosts\nno-resolv\naddress=/example.org/203.0.113.5\n")
        cls.start("fw", render(parse(lab(**SERVICES)))[DNS_FILE].replace(LEASES, str(cls.folder / "leases")))

    @classmethod
    def start(cls, ns, text):
        file = cls.folder / f"{ns}.conf"
        file.write_text(text)
        run("dnsmasq", "--test", f"--conf-file={file}")
        process = subprocess.Popen(inside(ns, "dnsmasq", "--keep-in-foreground", "--user=root", "--pid-file=", f"--conf-file={file}"),
                                   stderr=subprocess.DEVNULL)
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.kill)
        end = time.monotonic() + 5
        while ":53 " not in run(*inside(ns, "ss", "-Hlnu")).stdout:
            assert time.monotonic() < end, f"dnsmasq did not start in {ns}"
            time.sleep(0.05)

    def ask(self, ns, *args):
        return run(*inside(ns, sys.executable, CLIENT, *args)).stdout.strip()

    def load(self, **more):
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(lab(**SERVICES, **more))))

    def test_devices_get_addresses_and_names(self):
        self.load()
        address, router, dns, domain = self.ask("lan", "dhcp", PC, "my-pc").split()
        self.assertIn(address, [f"10.1.0.{n}" for n in range(100, 111)])
        self.assertEqual((router, dns, domain), ("10.1.0.1", "10.1.0.1", "lan"))
        self.assertEqual(self.ask("lan", "dhcp", PRINTER).split()[0], "10.1.0.40")
        with mock.patch.object(kernel, "LEASES", str(self.folder / "leases")):
            found = {item["mac"]: item for item in kernel.leases()}
        self.assertEqual((found[PC]["address"], found[PC]["name"], found[PRINTER]["name"]), (address, "my-pc", "printer"))
        self.assertGreater(found[PC]["expires"], time.time() + 11 * 3600)
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "my-pc.lan"), address)
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "printer.lan"), "10.1.0.40")
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "unknown.lan"), "error 3")

    def test_no_device_can_become_the_proxy(self):
        self.load()
        self.ask("lan", "dhcp", "02:00:00:00:00:03", "wpad")
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "wpad.lan"), "error 3")

    def test_dns_answers_only_where_it_is_on(self):
        self.load()
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org"), "203.0.113.5")
        self.assertEqual(self.ask("dmz", "dns", "10.2.0.1", "example.org"), "203.0.113.5")
        self.assertEqual(self.ask("wan", "dns", "198.51.100.1", "example.org"), "nothing")
        self.assertEqual(self.ask("mgmt", "dns", "10.3.0.1", "example.org"), "nothing")
        self.assertEqual(self.ask("dmz", "dhcp", PC), "nothing")

    def test_guests_may_use_it_and_isolated_devices_may_not(self):
        self.load(guest_networks=[{"name": "visitors", "zone": "LAN", "address": SECOND_PC}])
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", SECOND_PC), "203.0.113.5")
        self.assertBlocked("lan", "10.1.0.1", 443, source=SECOND_PC)
        self.load(isolated_devices=[{"name": "pc", "address": SECOND_PC}])
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", SECOND_PC), "nothing")
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", LAN), "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
