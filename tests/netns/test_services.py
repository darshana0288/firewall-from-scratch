"""DHCP and DNS with the real dnsmasq, the real rules and real packets."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore import filter, kernel, monitor, page
from fwcore.compiler import compile_config
from fwcore.engine import Engine
from fwcore.model import parse
from fwcore.services import DNS_FILE, LEASES, SCRIPT, render
from tests.netns.lab import DMZ, LAN, PREFIX, SECOND_PC, WAN, NetLab, inside, needs_root, needs_vlans, run
from tests.test_model import LAB, lab

ROOT = Path(__file__).parents[2]
CLIENT = str(Path(__file__).parent / "client.py")
PC, PRINTER = "02:00:00:00:00:01", "02:00:00:00:00:02"
SERVICES = {
    "interfaces": {**LAB["interfaces"], "lan0.20": "LAN"},
    "vlans": [{"name": "guests", "port": "lan0", "id": 20}],
    "interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "lan0.20": {"mode": "static", "address": "10.5.0.1/24"},
                            "dmz0": {"mode": "static", "address": "10.2.0.1/24"}},
    "network_services": {"lan0": {"dhcp": {"from": "10.1.0.100", "to": "10.1.0.110"}},
                         "lan0.20": {"dhcp": {"from": "10.5.0.100", "to": "10.5.0.110"}}, "dmz0": {}},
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
        cls.start("fw", render(parse(lab(**SERVICES)))[DNS_FILE].replace(LEASES, str(cls.folder / "leases")).replace(SCRIPT, str(ROOT / "packaging" / "lease-seen")))

    @classmethod
    def start(cls, ns, text):
        file = cls.folder / f"{ns}.conf"
        file.write_text(text)
        run("dnsmasq", "--test", f"--conf-file={file}")
        process = subprocess.Popen(inside(ns, "dnsmasq", "--keep-in-foreground", "--user=root", "--pid-file=", f"--conf-file={file}"),
                                   stderr=subprocess.DEVNULL, env={**os.environ, "VENDORS": str(cls.folder / "vendors")})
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
        # What the devices say about themselves, for their pictures.
        said, end = [f"{PC} MSFT 5.0", f"{PRINTER} MSFT 5.0"], time.monotonic() + 5  # dnsmasq does not wait for the script
        while not set(said) <= set((self.folder / "vendors").read_text().splitlines()):
            self.assertLess(time.monotonic(), end, (self.folder / "vendors").read_text())
            time.sleep(0.1)
        with mock.patch.object(kernel, "LEASES", str(self.folder / "leases")):
            found = {item["mac"]: item for item in kernel.leases()}
        self.assertEqual((found[PC]["address"], found[PC]["name"], found[PRINTER]["name"]), (address, "my-pc", "printer"))
        self.assertGreater(found[PC]["expires"], time.time() + 3000)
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

    @needs_vlans
    def test_a_vlan_is_a_network_of_its_own(self):
        run("ip", "netns", "add", PREFIX + "vlan")
        self.addCleanup(run, "ip", "netns", "delete", PREFIX + "vlan")
        # With Ubuntu's default, a host without any address drops every answer. Real DHCP clients read below that check.
        run(*inside("vlan", "sysctl", "-w", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"))
        run(*inside("fw", "ip", "link", "add", "link", "lan0", "name", "lan0.20", "type", "vlan", "id", "20"))
        self.addCleanup(run, *inside("fw", "ip", "link", "delete", "lan0.20"))
        run(*inside("fw", "ip", "addr", "add", "10.5.0.1/24", "dev", "lan0.20"))
        run(*inside("fw", "ip", "link", "set", "lan0.20", "up"))
        # A device on the cable of the LAN, but with tagged traffic.
        run(*inside("lan", "ip", "link", "add", "link", "eth0", "name", "eth0.20", "type", "vlan", "id", "20"))
        run(*inside("lan", "ip", "link", "set", "eth0.20", "netns", PREFIX + "vlan", "name", "eth0"))
        run(*inside("vlan", "ip", "link", "set", "eth0", "up"))
        self.load()
        address, router, *_ = self.ask("vlan", "dhcp", "02:00:00:00:00:04").split()
        self.assertRegex(address, r"10\.5\.0\.10[0-9]|10\.5\.0\.110")
        self.assertEqual(router, "10.5.0.1")
        run(*inside("vlan", "ip", "addr", "add", f"{address}/24", "dev", "eth0"))
        run(*inside("vlan", "ip", "route", "add", "default", "via", router))
        self.assertOpen("vlan", router, 443)
        self.assertEqual(self.ask("vlan", "dns", router, "example.org"), "203.0.113.5")
        # Its former neighbour is in the same zone, but out of reach until a rule allows it.
        self.assertBlocked("vlan", LAN, 443)
        self.load(rules=[{"name": "inside", "src_zone": "LAN", "dst_zone": "LAN", "action": "allow"}])
        self.assertOpen("vlan", LAN, 443, seen=address)

    @needs_vlans
    def test_the_firewall_moves_a_device_into_a_vlan(self):
        """The device sends without a tag, as behind a switch that knows no VLANs."""
        if type(self) is not ServiceTest:
            self.skipTest("the other services change nothing here")
        mac = run(*inside("lan", "cat", "/sys/class/net/eth0/address")).stdout.strip()
        run(*inside("fw", "ip", "link", "add", "link", "lan0", "name", "lan0.20", "type", "vlan", "id", "20"))
        self.addCleanup(run, *inside("fw", "ip", "link", "delete", "lan0.20"))
        run(*inside("fw", "ip", "addr", "add", "10.5.0.1/24", "dev", "lan0.20"))
        run(*inside("fw", "ip", "link", "set", "lan0.20", "up"))
        move = lambda *devices: run(*inside("fw", sys.executable, "-c", f"from fwcore.kernel import place_devices; print(place_devices({list(devices)!r}))"), env={**os.environ, "PYTHONPATH": str(ROOT / "src")}).stdout.strip()  # noqa: E731
        chosen = {"device_vlans": {mac: {"vlan": "lan0.20"}}}
        self.addCleanup(self.load)
        self.addCleanup(move)

        # Until the kernel moves it, it reaches nothing, rather than the main network.
        self.load(**chosen)
        self.assertBlocked("lan", "10.1.0.1", 443)
        self.assertEqual(move(("lan0", "lan0.99", mac)), "False")
        for _ in range(2):  # doing it again changes nothing
            self.assertEqual(move(("lan0", "lan0.20", mac), ("lan0", "lan0.20", PRINTER)), "True")
        filters = run(*inside("fw", "tc", "filter", "show", "dev", "lan0", "ingress")).stdout
        self.assertEqual((filters.count(f"src_mac {mac}"), filters.count("mirred")), (1, 2), filters)

        address, gateway, *_ = self.ask("lan", "dhcp", PC).split()
        self.assertRegex(address, r"10\.5\.0\.10[0-9]|10\.5\.0\.110")
        self.assertEqual(gateway, "10.5.0.1")
        run(*inside("lan", "ip", "addr", "flush", "dev", "eth0"))
        self.addCleanup(self.back)
        run(*inside("lan", "ip", "addr", "add", f"{address}/24", "dev", "eth0"))
        run(*inside("lan", "ip", "route", "add", "default", "via", gateway))
        self.assertOpen("lan", gateway, 443)
        self.assertEqual(self.ask("lan", "dns", gateway, "example.org"), "203.0.113.5")
        self.load(**chosen, rules=[])
        self.assertBlocked("lan", DMZ, 443)
        self.load(**chosen, rules=[{"name": "out", "src_zone": "LAN", "dst_zone": "DMZ", "action": "allow"}])
        self.assertOpen("lan", DMZ, 443, seen=address)
        near = run(*inside("fw", "ip", "neigh")).stdout
        self.assertIn(f"{address} dev lan0.20 lladdr {mac}", near)
        # The firewall finds it by itself too, though that question goes to everyone.
        run(*inside("fw", "ip", "neigh", "flush", "dev", "lan0.20"))
        self.load(**chosen, rules=[{"name": "in", "src_zone": "DMZ", "dst_zone": "LAN", "action": "allow"}])
        self.assertOpen("dmz", address, 443)
        # The address of the main network does not help it.
        run(*inside("lan", "ip", "addr", "add", f"{SECOND_PC}/24", "dev", "eth0"))
        self.assertBlocked("lan", "10.2.0.1", 443, source=SECOND_PC)

        # And back.
        self.assertEqual(move(), "True")
        self.assertNotIn("src_mac", run(*inside("fw", "tc", "filter", "show", "dev", "lan0", "ingress")).stdout)
        self.load()
        self.assertRegex(self.ask("lan", "dhcp", PC).split()[0], r"10\.1\.0\.1[01][0-9]")

    def back(self):
        run(*inside("lan", "ip", "addr", "flush", "dev", "eth0"))
        for address in (LAN, SECOND_PC):
            run(*inside("lan", "ip", "addr", "add", f"{address}/24", "dev", "eth0"))
        run(*inside("lan", "ip", "route", "add", "default", "via", "10.1.0.1"))

    def test_guests_may_use_it_and_isolated_devices_may_not(self):
        self.load(guest_networks=[{"name": "visitors", "zone": "LAN", "address": SECOND_PC}])
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", SECOND_PC), "203.0.113.5")
        self.assertBlocked("lan", "10.1.0.1", 443, source=SECOND_PC)
        self.load(isolated_devices=[{"name": "pc", "address": SECOND_PC}])
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", SECOND_PC), "nothing")
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "example.org", LAN), "203.0.113.5")


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class RebindTest(NetLab):
    """A name on the internet that leads to an address inside gets no answer."""

    start, ask = ServiceTest.__dict__["start"], ServiceTest.ask

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.folder.chmod(0o755)
        cls.start("wan", "bind-dynamic\nno-hosts\nno-resolv\naddress=/site.example/9.9.9.9\naddress=/evil.example/10.2.0.10\naddress=/home.plex.direct/10.1.0.40\n")
        text = render(parse(lab(**{**SERVICES, "dns_servers": ["9.9.9.9"]})))[DNS_FILE].replace("server=9.9.9.9", f"server={WAN}")
        cls.start("fw", text.replace(LEASES, str(cls.folder / "leases")).replace(SCRIPT, str(ROOT / "packaging" / "lease-seen")))

    def test_only_addresses_of_the_internet_come_back(self):
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(lab(**SERVICES))))
        found = {name: self.ask("lan", "dns", "10.1.0.1", name) for name in ("site.example", "evil.example", "home.plex.direct")}
        self.assertEqual((found["site.example"], found["home.plex.direct"]), ("9.9.9.9", "10.1.0.40"))
        self.assertNotIn("10.", found["evil.example"])


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class FilterTest(ServiceTest):
    """The same, with the DNS filter in front, as the service runs it."""

    FILTER = {"networks": ["lan0"], "lists": ["ads"], "allow": ["good.ads.example.com"], "block": ["casino.example.org"], "skip": [SECOND_PC], "safe": ["search", "youtube"]}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        config = parse(lab(**SERVICES, dns_filter=cls.FILTER))
        cls.settings, state = cls.folder / filter.FILTER_FILE, cls.folder / "state"
        cls.settings.write_text(filter.render(config)[filter.FILTER_FILE])
        state.mkdir()
        for name in ("ads", "bypass"):  # fresh, so nothing is fetched
            (state / f"{name}.txt").write_text("ads.example.com\n" if name == "ads" else "dns.example.net\n")
        cls.serve(cls.settings, cls.folder, ":5300 ")

    @classmethod
    def serve(cls, settings, run_folder, port):
        code = f"import sys; from fwcore import filter; sys.exit(filter.serve({str(settings)!r}, {str(cls.folder / 'state')!r}, {str(run_folder)!r}))"
        cls.process = process = subprocess.Popen(inside("fw", sys.executable, "-c", code))
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.terminate)
        end = time.monotonic() + 8
        while port not in run(*inside("fw", "ss", "-Hlnu")).stdout:
            assert time.monotonic() < end, "the filter did not start"
            time.sleep(0.05)

    @classmethod
    def start(cls, ns, text):
        super().start(ns, text.replace("except-interface=lo\n", "") + ("address=/example.com/203.0.113.6\naddress=/bing.com/203.0.113.7\naddress=/strict.bing.com/203.0.113.8\n" if ns == "wan" else ""))

    def load(self, **more):
        super().load(**{"dns_filter": self.FILTER, **more})

    def test_blocked_names_do_not_exist(self):
        self.load()
        ask = lambda name, server="10.1.0.1", source=LAN: self.ask("lan", "dns", server, name, source)  # noqa: E731
        for name in ("ads.example.com", "x.y.ads.example.com", "casino.example.org", "dns.example.net", "use-application-dns.net"):
            self.assertEqual(ask(name), "error 3", name)
        self.assertEqual(ask("www.example.com"), "203.0.113.6")
        self.assertEqual(ask("a.good.ads.example.com"), "203.0.113.6")
        # Another DNS server does not help, because the same filter answers. This one is off in the lab.
        self.assertEqual(ask("ads.example.com", "9.9.9.9"), "error 3")
        self.assertEqual(ask("www.example.com", "9.9.9.9"), "203.0.113.6")
        # A device without the filter, and a network without it.
        self.assertEqual(ask("ads.example.com", source=SECOND_PC), "203.0.113.6")
        self.assertEqual(self.ask("dmz", "dns", "10.2.0.1", "ads.example.com"), "203.0.113.6")
        end = time.monotonic() + 6
        while time.monotonic() < end:
            shown = json.loads((self.folder / "status.json").read_text())
            if shown["blocked"] >= 6:
                break
            time.sleep(0.2)
        self.assertIn(["ads.example.com", 2], shown["names"])
        self.assertEqual([d[0] for d in shown["devices"]], [LAN])

    def test_safe_search(self):
        self.load()
        for name, device, answer in (("www.bing.com", LAN, "203.0.113.8"), ("maps.bing.com", LAN, "203.0.113.7"), ("www.bing.com", SECOND_PC, "203.0.113.7")):
            self.assertEqual(self.ask("lan", "dns", "10.1.0.1", name, device), answer, (name, device))

    def test_a_site_allowed_for_one_device(self):
        """SECOND_PC and LAN are two devices here, and only one has the exception."""

        def back():
            type(self).process.terminate()
            type(self).process.wait()
            self.serve(self.settings, self.folder, ":5300 ")
        self.addCleanup(back)
        self.load()
        chosen = {**self.FILTER, "skip": [], "allow_for": [{"site": "casino.example.org", "devices": [SECOND_PC]}]}
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "casino.example.org", LAN), "error 3")
        run_folder = self.folder / "own"
        run_folder.mkdir()
        (run_folder / "filter.json").write_text(filter.render(parse(lab(**SERVICES, dns_filter=chosen)))[filter.FILTER_FILE])
        type(self).process.terminate()
        type(self).process.wait()
        self.serve(run_folder / "filter.json", run_folder, ":5310 ")
        self.load(dns_filter=chosen)
        for device, site, answer in ((SECOND_PC, "casino.example.org", "203.0.113.5"), (LAN, "casino.example.org", "error 3"),
                                     (SECOND_PC, "ads.example.com", "error 3"), (SECOND_PC, "good.ads.example.com", "203.0.113.6")):
            self.assertEqual(self.ask("lan", "dns", "10.1.0.1", site, device), answer, (device, site))
        end = time.monotonic() + 8
        while (shown := json.loads((run_folder / "status.json").read_text()) if (run_folder / "status.json").exists() else {}).get("blocked", 0) < 2:
            assert time.monotonic() < end, shown
            time.sleep(0.2)
        self.assertEqual({device[0] for device in shown["devices"]}, {LAN, SECOND_PC})  # both filters count
        self.assertEqual(shown["allowed"], {"good.ads.example.com": "list:ads", "casino.example.org": "own"})
        self.assertBlocked("lan", "10.1.0.1", 5310, source=LAN)
        # By hardware address, inside a group. Both addresses are on the same network card.
        mac = run(*inside("lan", "cat", "/sys/class/net/eth0/address")).stdout.strip()
        kids = [{"name": "kids", "members": [mac]}]
        self.load(address_groups=kids, dns_filter={**chosen, "allow_for": [{"site": "casino.example.org", "devices": ["kids"]}]})
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "casino.example.org", LAN), "203.0.113.5")
        self.load(address_groups=kids, dns_filter={**chosen, "allow_for": [], "skip": ["kids"]})
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "ads.example.com", LAN), "203.0.113.6")

    def test_large_lists_with_the_page(self):
        """300,000 names that lead to the page. Then the lists change while the filter runs, and in the end it stops at once."""
        if type(self) is not FilterTest:
            self.skipTest("once is enough")

        def back():
            type(self).process.terminate()
            type(self).process.wait()
            (self.folder / "state" / "adult.txt").unlink()
            self.serve(self.settings, self.folder, ":5300 ")
        self.addCleanup(back)
        chosen = {**self.FILTER, "lists": ["ads", "adult"]}
        run_folder, names = self.folder / "large", self.folder / "state" / "adult.txt"
        run_folder.mkdir()
        names.write_text("".join(f"a{number}.site{number % 977}.example.net\n" for number in range(300_000)))
        config = lab(**SERVICES, dns_filter=chosen, block_page={"contact": ""})
        (run_folder / "filter.json").write_text(filter.render(parse(config))[filter.FILTER_FILE])
        self.process.terminate()
        self.process.wait()
        code = f"""import sys, time
from fwcore import filter
def update(self, done=[]):
    if done: return False
    done.append(1); time.sleep(4)
    with open({str(names)!r}, "a") as file: file.write("new.example.com\\n")
    return True
filter.Lists.update = update
sys.exit(filter.serve({str(run_folder / "filter.json")!r}, {str(self.folder / "state")!r}, {str(run_folder)!r}))"""
        type(self).process = process = subprocess.Popen(inside("fw", sys.executable, "-c", code))
        self.addClassCleanup(process.wait)
        self.addClassCleanup(process.terminate)
        self.load(dns_filter=chosen, block_page={"contact": ""})

        def wait(name, answer, seconds):
            end = time.monotonic() + seconds
            while (found := self.ask("lan", "dns", "10.1.0.1", name, LAN)) != answer:
                self.assertLess(time.monotonic(), end, (name, found))
                time.sleep(0.1)
        wait("www.a7.site7.example.net", "192.0.2.1", 15)
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "new.example.com", LAN), "203.0.113.6")
        wait("new.example.com", "192.0.2.1", 20)
        wait("www.example.com", "203.0.113.6", 1)
        start = time.monotonic()
        process.terminate()
        process.wait(10)
        self.assertLess(time.monotonic() - start, 5)

    def test_encrypted_dns_is_refused(self):
        self.load(rules=[{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}])
        for host, port in ((WAN, 853), ("8.8.8.8", 443)):
            self.assertBlocked("lan", host, port, reason="OSError", source=LAN)
        self.assertOpen("lan", WAN, 443, source=LAN)
        # The port of the filter itself is not open to anyone.
        self.assertBlocked("lan", "10.1.0.1", 5300, source=LAN)


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class TemplateTest(FilterTest):
    """Two devices with two network templates, next to the filter for everyone."""

    TEMPLATES = [{"name": "kids", "devices": [SECOND_PC], "block": ["news.example.com"], "safe": ["search"], "vpn": "block"},
                 {"name": "school", "devices": [LAN], "access": "only", "allow": ["example.com"], "block": ["chat.example.com"]}]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.process.terminate()
        cls.process.wait()
        (cls.folder / "state" / "vpn.txt").write_text("vpn.example.org\n")
        cls.config = {"dns_filter": {**cls.FILTER, "skip": []}, "network_templates": cls.TEMPLATES}
        cls.settings.write_text(filter.render(parse(lab(**SERVICES, **cls.config)))[filter.FILTER_FILE])
        cls.serve(cls.settings, cls.folder, ":5321 ")

    def load(self, **more):
        super().load(**{**self.config, **more})

    def test_names(self):
        self.load()
        for device, name, answer in ((SECOND_PC, "www.example.com", "203.0.113.6"), (SECOND_PC, "news.example.com", "error 3"), (SECOND_PC, "vpn.example.org", "error 3"),
                                     (SECOND_PC, "www.bing.com", "203.0.113.8"), (SECOND_PC, "ads.example.com", "203.0.113.6"),
                                     (LAN, "news.example.com", "203.0.113.6"), (LAN, "chat.example.com", "error 3"), (LAN, "example.org", "error 3"), (LAN, "www.bing.com", "error 3")):
            self.assertEqual(self.ask("lan", "dns", "10.1.0.1", name, device), answer, (name, device))
            self.assertEqual(self.ask("lan", "dns", "9.9.9.9", name, device), answer, (name, device))

    def test_vpn_is_blocked_only_there(self):
        self.load(rules=[{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}])
        handshake = "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 0)); s.sendto(b'\\1\\0\\0\\0' + bytes(144), ('" + WAN + "', 9999)); s.settimeout(2)\n"
        handshake += "try: print(len(s.recv(999)) > 0)\nexcept OSError: print(False)"
        for device, works in ((LAN, "True"), (SECOND_PC, "False")):
            self.assertEqual(run(*inside("lan", sys.executable, "-c", handshake, device)).stdout.strip(), works, device)
        self.assertOpen("lan", WAN, 9999, kind="udp", source=SECOND_PC)  # other traffic on that port works

    # What the class before tests is not about templates.
    test_blocked_names_do_not_exist = test_safe_search = test_a_site_allowed_for_one_device = test_encrypted_dns_is_refused = None
    test_devices_get_addresses_and_names = test_no_device_can_become_the_proxy = test_dns_answers_only_where_it_is_on = test_a_vlan_is_a_network_of_its_own = test_guests_may_use_it_and_isolated_devices_may_not = None


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class ActivityTest(ServiceTest):
    """Names from the DNS filter and bytes from the kernel come together."""

    SITE = "151.101.1.1"
    ON = {"activity": {"networks": ["lan0"]}, "dns_filter": {"networks": ["dmz0"]}}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        run(*inside("wan", "ip", "addr", "add", cls.SITE + "/32", "dev", "lo"))
        run(*inside("fw", "ip", "route", "add", cls.SITE + "/32", "via", WAN))
        run(*inside("fw", "sh", "-c", "echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct"))
        files = {**monitor.render(config := parse(lab(**SERVICES, **cls.ON))), **filter.render(config)}
        for name, text in files.items():
            (cls.folder / name).write_text(text)
        (cls.folder / "state").mkdir()
        for name in ("ads", "bypass"):
            (cls.folder / "state" / f"{name}.txt").write_text("ads.example.com\n")
        cls.run_python("from fwcore import monitor; monitor.COUNT_SECONDS = 1; monitor.LIVE_SECONDS = 0.5; from pathlib import Path; "
                       f"monitor.serve({str(cls.folder / monitor.ACTIVITY_FILE)!r}, folder=Path({str(cls.folder)!r}), run=Path({str(cls.folder)!r}))", "names.sock")
        cls.run_python(f"from fwcore import filter; filter.MONITOR = {str(cls.folder / 'names.sock')!r}; "
                       f"filter.serve({str(cls.folder / filter.FILTER_FILE)!r}, {str(cls.folder / 'state')!r}, {str(cls.folder)!r})", "status.json")

    @classmethod
    def run_python(cls, code, made):
        process = subprocess.Popen(inside("fw", sys.executable, "-c", code))
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.terminate)
        end = time.monotonic() + 8
        while not (cls.folder / made).exists():
            assert time.monotonic() < end, f"{made} is not there"
            time.sleep(0.05)

    @classmethod
    def start(cls, ns, text):
        super().start(ns, text.replace("except-interface=lo\n", "") + (f"address=/reddit.com/{cls.SITE}\n" if ns == "wan" else ""))

    def load(self, **more):
        super().load(**{**self.ON, **more})

    def test_a_site_appears_under_the_device_that_opened_it(self):
        self.load(rules=[{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}])
        self.assertEqual(self.ask("lan", "dns", "9.9.9.9", "www.reddit.com", LAN), self.SITE)
        use = self.hold("lan", self.SITE, 443, LAN)
        for _ in range(20):
            use()
            time.sleep(0.05)
        self.assertOpen("lan", self.SITE, 80, source=LAN)
        reader, end = monitor.Reader(self.folder, self.folder), time.monotonic() + 75
        self.assertIsNotNone(reader.live())
        while not (rows := reader.activity(24)["sites"]) and time.monotonic() < end:  # it writes once a minute
            time.sleep(0.5)
        self.assertEqual([row[0] for row in rows], ["reddit.com"])
        self.assertGreater(rows[0][1], 1000)
        self.assertEqual([d[0] for d in reader.activity(24)["devices"]], [LAN])


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class FrictionTest(ActivityTest):
    """Friction Mode for one app: its connections stop, and nothing else does."""

    ON = {"dns_filter": {"networks": ["dmz0"]}, "address_groups": [{"name": "kids", "members": [LAN]}], "friction": [{"name": "kids", "devices": ["kids"], "apps": ["Reddit"]}]}
    test_a_site_appears_under_the_device_that_opened_it = None

    def test_only_the_app_is_interrupted(self):
        self.load(rules=[{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}])
        for device, server in ((LAN, "9.9.9.9"), (SECOND_PC, "10.1.0.1")):  # only the first one is led to our DNS service
            self.assertEqual(self.ask("lan", "dns", server, "www.reddit.com", device), self.SITE)
        self.assertBlocked("lan", WAN, 853, reason="OSError", source=LAN)
        app, other, neighbour = self.hold("lan", self.SITE, 443, LAN), self.hold("lan", WAN, 443, LAN), self.hold("lan", self.SITE, 443, SECOND_PC)
        engine, end = Engine(None, kernel), time.monotonic() + 8
        entries = parse(lab(**SERVICES, **self.ON)).friction
        with mock.patch.object(kernel, "FILTER_SITES", self.folder / "sites.json"), \
                mock.patch.object(kernel, "_nft", lambda *args, script: run(*inside("fw", "nft", *args), input=script)):
            while not (found := engine._to_sites(entries, 0)) and time.monotonic() < end:
                time.sleep(0.1)
            self.assertEqual(found, {(LAN, self.SITE)})
            kernel.hold(set(), set(), found)
            self.assertEqual((app(), other(), neighbour()), ("blocked", "open", "open"))
            self.assertBlocked("lan", self.SITE, 80, source=LAN)
            kernel.hold({"10.1.0.70-10.1.0.90", "10.1.0.5"}, {"02:00:00:00:00:09"}, set())  # as groups can be
            self.assertOpen("lan", self.SITE, 80, source=LAN)


@needs_root
@unittest.skipUnless(shutil.which("dnsmasq"), "needs dnsmasq")
class BlockPageTest(ActivityTest):
    """A browser on a device gets the page instead of what is blocked."""

    ON = {"dns_filter": {"networks": ["lan0"], "lists": ["ads", "adult"], "block": ["casino.example.org"]}, "block_page": {"contact": "Sam", "https": True}}
    OUT = {"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}
    test_a_site_appears_under_the_device_that_opened_it = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        (cls.folder / "ca").mkdir()
        settings = cls.folder / page.PAGE_FILE
        settings.write_text(page.render(parse(lab(**SERVICES, **cls.ON)))[page.PAGE_FILE])
        cls.run_python(f"from fwcore import page; from pathlib import Path; page.serve({str(settings)!r}, Path({str(cls.folder / 'ca')!r}))", "ca/ca.pem")
        end = time.monotonic() + 8
        while ":5380 " not in run(*inside("fw", "ss", "-Hlnt")).stdout:
            assert time.monotonic() < end, "the page did not start"
            time.sleep(0.05)

    def visit(self, url, address, source=LAN, more=()):
        host = url.split("/")[2]
        port = 443 if url.startswith("https") else 80
        return subprocess.run(inside("lan", "curl", "-sS", "-m", "3", "--noproxy", "*", "--interface", source, "--resolve", f"{host}:{port}:{address}", *more, url), text=True, capture_output=True)

    def test_a_blocked_name_leads_to_the_page(self):
        self.load()
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "www.casino.example.org", LAN), "192.0.2.1")
        self.assertEqual(self.ask("lan", "dns", "10.1.0.1", "ads.example.com", LAN), "error 3")
        self.assertIn("<strong>www.casino.example.org</strong> is blocked", self.visit("http://www.casino.example.org/x", "192.0.2.1").stdout)
        self.assertIn(f"Your device: {LAN}", self.visit("https://www.casino.example.org/", "192.0.2.1", more=("--cacert", str(self.folder / "ca" / "ca.pem"))).stdout)
        self.assertIn("certificate", self.visit("https://www.casino.example.org/", "192.0.2.1").stderr)
        self.assertBlocked("lan", "192.0.2.1", 8080, reason="OSError", source=LAN)

    def test_a_rule_leads_to_the_page(self):
        self.load(rules=[{**self.OUT, "name": "no", "action": "deny", "destination": ["shop"]}, self.OUT], addresses=[{"name": "shop", "value": WAN}])
        self.assertIn("is blocked", self.visit("http://shop.example.org/", WAN).stdout)
        self.assertOpen("lan", self.SITE, 80, source=LAN)
        self.assertOpen("lan", self.SITE, 443, source=LAN)

    def test_nobody_else_gets_in(self):
        self.load(rules=[self.OUT], isolated_devices=[{"name": "bad", "address": SECOND_PC}])
        self.assertBlocked("lan", "10.1.0.1", 5380, source=LAN)
        self.assertBlocked("wan", "198.51.100.1", 5380)
        self.assertNotIn("is blocked", self.visit("http://casino.example.org/", "192.0.2.1", SECOND_PC).stdout)


if __name__ == "__main__":
    unittest.main()
