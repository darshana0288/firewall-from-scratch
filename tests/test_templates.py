"""Network templates, VPN services and speed limits: what is accepted, and what comes out."""
import base64
import subprocess
import tempfile
import unittest
from pathlib import Path

from fwcore import addresses, filter
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from fwcore.vpn import read_service
from tests.test_model import lab

KEY = base64.b64encode(bytes(range(32))).decode()
MAC = "02:00:00:00:00:01"
SERVICE = {"name": "proton", "server": "203.0.113.9", "port": 51820, "public_key": KEY, "address": "10.2.0.2/32", "key": KEY, "preshared": False}
DNS = {"network_services": {"lan0": {}}, "interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}}


def template(**more):
    return {"name": "kids", "devices": ["10.1.0.10"], **more}


class TemplateTest(unittest.TestCase):
    def rejects(self, message, **changes):
        with self.assertRaisesRegex(ConfigError, message):
            parse(lab(**DNS, **changes))

    def test_what_is_refused(self):
        self.rejects("two|already|both", network_templates=[template(block=["reddit.com"]), template(name="teens", block=["9gag.com"])])
        self.rejects("Solitaire", network_templates=[template(apps=["Solitaire"])])
        self.rejects("service", network_templates=[template(service="proton")])
        self.rejects("network", limits=[{"name": "slow", "networks": ["eth9"], "down": 5}])
        self.rejects("", limits=[{"name": "slow", "down": 5}])

    def test_older_settings_still_work(self):
        config = parse(lab(limits=[{"name": "slow", "devices": ["10.1.0.10"], "down": 5}]))
        self.assertEqual((config.limits[0].networks, config.templates, config.vpn_services), ((), (), ()))
        self.assertNotIn("template", compile_config(config))

    def test_the_most_exact_choice_counts(self):
        """The device has its own template, and its network another one."""
        text = compile_config(parse(lab(**DNS, network_templates=[
            {"name": "guests", "networks": ["lan0"], "block": ["reddit.com"]}, template(devices=[MAC, "10.1.0.10"], block=["9gag.com"])])))
        chain = text.partition("chain templates {")[2].partition("\n\t}")[0]
        self.assertLess(chain.index(MAC), chain.index("lan0"), chain)
        self.assertLess(chain.index("10.1.0.10"), chain.index("lan0"), chain)

    def test_vpn_service_never_leaks(self):
        config = parse(lab(**DNS, vpn_services=[SERVICE], network_templates=[template(service="proton")]))
        self.assertIn("vpnout-", compile_config(config))
        files = addresses.render(config)
        netdev = next(text for name, text in files.items() if name.endswith(".netdev"))
        self.assertIn("Endpoint=203.0.113.9:51820", netdev)
        self.assertNotIn("PrivateKey=", netdev)

    def test_a_template_as_names(self):
        with tempfile.TemporaryDirectory() as folder:
            lists = filter.Lists(Path(folder), ["ads"])
            lists._file("ads").write_text("ads.net\nads.khanacademy.org\n")
            only = {"name": "school", "only": True, "allow": ["khanacademy.org"], "block": ["chat.khanacademy.org"], "lists": ["ads"], "safe": []}
            text = filter.template_servers(only, lists.names(["ads"]))
            for line in ("server=/khanacademy.org/127.0.0.1", "server=/chat.khanacademy.org/", "server=/ads.khanacademy.org/", "server=/msftconnecttest.com/127.0.0.1"):
                self.assertIn(line + "\n", text)
            self.assertNotIn("server=/ads.net/", text)  # not allowed in any case
            self.assertEqual(filter.template_why(only, lists, "reddit.com"), "template:school")
            kids = {**only, "name": "kids", "only": False, "allow": [], "block": ["reddit.com"]}
            self.assertEqual([filter.template_why(kids, lists, name) for name in ("reddit.com", "x.ads.net")], ["template:kids", "list:ads"])

    def test_device_names_and_kinds(self):
        parse(lab(device_info=[{"name": "Ana's laptop", "device": MAC, "kind": "windows-laptop"}]))
        self.rejects("", device_info=[{"name": "x", "device": MAC, "kind": "spaceship"}])
        self.rejects("", device_info=[{"name": "x", "device": MAC}, {"name": "y", "device": MAC}])
        self.rejects("", device_info=[{"name": "x\ny", "device": MAC}])


class ServiceFileTest(unittest.TestCase):
    FILE = f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {KEY}\nPresharedKey = {KEY}\nEndpoint = 203.0.113.9:51820  # New York\n"

    def test_reading(self):
        self.assertEqual(read_service(self.FILE), {"private": KEY, "preshared": KEY, "public_key": KEY, "server": "203.0.113.9", "port": 51820, "address": "10.2.0.2/32"})
        for text, message in ((None, "missing"), ("[Interface]", "missing"), (self.FILE.replace("10.2.0.2/32", "fd00::2/128"), "IPv6"), (self.FILE + "[Peer]\nPublicKey = x\n", "more than one")):
            with self.assertRaisesRegex(ConfigError, message):
                read_service(text)


class LeaseSeenTest(unittest.TestCase):
    def test_vendor_class_is_kept_once_for_each_device(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "vendors"
            script = str(Path(__file__).parent.parent / "packaging" / "lease-seen")
            for action, mac, vendor in (("add", MAC, "MSFT 5.0"), ("old", MAC, "MSFT 5.0\nevil x"), ("add", "02:00:00:00:00:02", "android-dhcp-14"), ("del", MAC, "gone"), ("old", MAC, "")):
                subprocess.run(["sh", script, action, mac, "10.1.0.5"], env={"PATH": "/usr/bin:/bin", "VENDORS": str(file), "DNSMASQ_VENDOR_CLASS": vendor}, check=True)
            self.assertEqual(file.read_text(), f"{MAC} MSFT 5.0evil x\n02:00:00:00:00:02 android-dhcp-14\n")


if __name__ == "__main__":
    unittest.main()
