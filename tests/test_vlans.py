"""The VLAN of each device: the settings, and the answers to switches, asked by the clients of FreeRADIUS and hostapd where they are installed."""
import json
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fwcore import vlanserver
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

TV, CAMERA, PHONE = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
BASE = {
    "interfaces": {"wan0": "WAN", "lan0": "LAN", "lan0.20": "LAN"},
    "interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "lan0.20": {"mode": "static", "address": "10.5.0.1/24"}},
    "vlans": [{"name": "guests", "port": "lan0", "id": 20}],
    "vlan_switches": [{"name": "office", "address": "10.1.0.5"}],
}


def config(**more):
    return parse(lab(**{**BASE, **more}))


class SettingsTest(unittest.TestCase):
    def test_the_rules_stop_a_device_that_is_not_in_its_vlan(self):
        rules = compile_config(config(device_vlans={TV.upper(): {"vlan": "lan0.20"}, CAMERA: {"vlan": "lan0.20", "by": "switch"}}))
        self.assertEqual(rules.count(f'iifname "lan0" ether saddr {{ {TV} }} counter drop comment "belongs in a vlan"'), 2)  # to us, and through us
        self.assertEqual(rules.count(f'iifname "lan0.20" ether saddr {{ {TV} }} ip saddr != {{ 0.0.0.0, 10.5.0.0/24 }} udp dport != 67 counter drop'), 2)
        self.assertNotIn(CAMERA, rules)
        self.assertIn('ip saddr { 10.1.0.5 } udp dport 1812 counter accept comment "vlan questions"', rules)
        self.assertNotIn("1812", compile_config(config(vlan_switches=[])))

    def test_refused(self):
        for more, text in (
            ({"device_vlans": {TV: {"vlan": "lan0.30"}}}, "is not a VLAN"),
            ({"device_vlans": {"tv": {"vlan": "lan0.20"}}}, "hardware"),
            ({"device_vlans": {TV: {"vlan": "lan0.20"}, TV.replace(":", "-"): {"vlan": "lan0.20"}}}, "already"),
            ({"device_vlans": {TV: {"vlan": "lan0.20", "by": "switch"}}, "vlan_switches": []}, "add the switch"),
            ({"device_vlans": {TV: {"vlan": "lan0.20"}}, "interfaces": {"wan0": "WAN", "lan0": "LAN", "lan0.20": "WAN"}}, "put lan0.20 in LAN"),
            ({"vlan_switches": [{"name": "a", "address": "10.1.0.5"}, {"name": "b", "address": "10.1.0.5"}]}, "already"),
            ({"vlan_others": "maybe"}, "maybe"),
        ):
            with self.subTest(text), self.assertRaisesRegex(ConfigError, text):
                config(**more)

    def test_the_secret_is_not_in_the_settings(self):
        text = vlanserver.render(config())[vlanserver.VLANS_FILE]
        self.assertNotIn(vlanserver.secret("key", "10.1.0.5"), text)
        self.assertNotEqual(vlanserver.secret("key", "10.1.0.5"), vlanserver.secret("key", "10.1.0.6"))
        self.assertEqual(vlanserver.render(config(vlan_switches=[])), {})


class ServerTest(unittest.TestCase):
    """The service, with this machine as the switch."""

    def start(self, others="main", unsigned=False):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)  # the server thread may still write in it
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        made = config(vlan_switches=[{"name": "here", "address": "10.1.0.5", "unsigned": unsigned}], vlan_others=others,
                      device_vlans={TV: {"vlan": "lan0.20", "by": "switch"}, CAMERA: {"vlan": "lan0.20"}})
        (self.folder / "vlans.json").write_text(vlanserver.render(made)[vlanserver.VLANS_FILE].replace("10.1.0.5", "127.0.0.1"))
        (self.folder / "key").write_text("secret of this test\n")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.secret = vlanserver.secret("secret of this test", "127.0.0.1")
        threading.Thread(target=vlanserver.serve, args=(str(self.folder / "vlans.json"), str(self.folder / "key"), str(self.folder / "asked.json"), self.port), daemon=True).start()
        time.sleep(0.2)

    def ask(self, *attributes, secret=None, kind="auth"):
        done = subprocess.run(["radclient", "-x", "-r", "1", "-t", "1", f"127.0.0.1:{self.port}", kind, secret or self.secret], input="\n".join(attributes) + "\n", text=True, capture_output=True, timeout=20)
        return done.stdout.partition("Received ")[2]

    def asked(self):
        time.sleep(1.3)
        return json.loads((self.folder / "asked.json").read_text())

    @unittest.skipUnless(shutil.which("radclient"), "needs radclient")
    def test_a_switch_learns_the_vlan(self):
        self.start()
        for name in ("020000000001", "02-00-00-00-00-01", "0200.0000.0001", "02:00:00:00:00:01"):
            found = self.ask(f'User-Name = "{name}"', f'User-Password = "{name}"', 'Calling-Station-Id = "02-00-00-00-00-01"', 'Proxy-State = 0x0102', "Message-Authenticator = 0x00")
            self.assertTrue(found.startswith("Access-Accept"), found)
            for line in ("Tunnel-Type:0 = VLAN", "Tunnel-Medium-Type:0 = IEEE-802", 'Tunnel-Private-Group-Id:0 = "20"', "Proxy-State = 0x0102"):
                self.assertIn(line, found)
        self.assertIn("Access-Accept", self.ask('User-Name = "020000000001"', 'CHAP-Password = "020000000001"', "Message-Authenticator = 0x00"))
        # This firewall moves the camera itself, and nobody chose anything for the phone.
        for mac in (CAMERA, PHONE):
            found = self.ask(f'User-Name = "{mac}"', f'User-Password = "{mac}"', "Message-Authenticator = 0x00")
            self.assertTrue(found.startswith("Access-Accept"), found)
            self.assertNotIn("Tunnel", found)
        self.assertIn("Access-Accept", self.ask("Message-Authenticator = 0x00", kind="status"))
        found = self.asked()
        self.assertEqual({mac: item["decided"] for mac, item in found["devices"].items()}, {TV: "vlan 20", CAMERA: "main", PHONE: "main"})
        self.assertEqual(found["switches"]["127.0.0.1"]["problem"], "")

    @unittest.skipUnless(shutil.which("radclient"), "needs radclient")
    def test_who_gets_no_vlan(self):
        self.start(others="refuse")
        signed = "Message-Authenticator = 0x00"
        self.assertIn("Access-Reject", self.ask(f'User-Name = "{PHONE}"', f'User-Password = "{PHONE}"', signed))
        self.assertIn("Access-Accept", self.ask(f'User-Name = "{CAMERA}"', f'User-Password = "{CAMERA}"', signed))
        self.assertIn("Access-Reject", self.ask('User-Name = "darshana"', 'User-Password = "x"', signed))
        self.assertIn("Access-Reject", self.ask(f'User-Name = "{TV}"', 'User-Password = "x"', signed))
        # The name is of the TV, but the switch sees the phone.
        self.assertIn("Access-Reject", self.ask(f'User-Name = "{TV}"', f'User-Password = "{TV}"', f'Calling-Station-Id = "{PHONE}"', signed))
        self.assertEqual(self.ask(f'User-Name = "{TV}"', f'User-Password = "{TV}"', signed, secret="wrong"), "")
        self.assertIn("shared secret", self.asked()["switches"]["127.0.0.1"]["problem"])

    @unittest.skipUnless(shutil.which("eapol_test"), "needs eapol_test")
    def test_a_switch_that_asks_with_eap(self):
        self.start()
        for mac, calling, vlan in ((TV, TV, True), (TV, PHONE, None), (PHONE, PHONE, False)):
            (self.folder / "device.conf").write_text(f'network={{\n key_mgmt=IEEE8021X\n eap=MD5\n identity="{mac}"\n password="{mac}"\n}}\n')
            done = subprocess.run(["eapol_test", "-c", str(self.folder / "device.conf"), "-a", "127.0.0.1", "-p", str(self.port), "-s", self.secret, "-M", calling, "-n", "-t", "5"], text=True, capture_output=True, timeout=20)
            self.assertEqual("CTRL-EVENT-EAP-SUCCESS" in done.stdout, vlan is not None, done.stdout[-1500:])
            self.assertEqual("Tunnel-Private-Group-Id" in done.stdout, bool(vlan), done.stdout[-1500:])
            self.assertNotIn("Incorrect RADIUS", done.stdout)

    def test_unsigned_and_broken_questions(self):
        for unsigned in (False, True):
            self.start(unsigned=unsigned)
            key, authenticator, name = self.secret.encode(), bytes(range(16)), b"020000000001"
            stream = vlanserver._password(name.ljust(16, b"\0"), authenticator, key).ljust(16, b"\0")  # hiding is the same as reading
            question = lambda hidden: (lambda body: bytes([1, 7]) + (20 + len(body)).to_bytes(2, "big") + authenticator + body)(bytes([1, 14]) + name + bytes([2, 18]) + hidden)  # noqa: E731, B023
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                s.connect(("127.0.0.1", self.port))
                for text in (b"", b"\x01" * 19, bytes([1, 1, 255, 255]) + bytes(16), bytes([1, 1, 0, 22]) + bytes(16) + b"\x01\x00", bytes([1, 1, 0, 22]) + bytes(16) + b"\x01\x09", question(b"\0" * 16)):
                    s.send(text)
                    self.assertRaises(TimeoutError, s.recv, 4096)
                s.send(question(stream))
                if unsigned:
                    self.assertEqual(s.recv(4096)[:2], bytes([2, 7]))
                else:
                    self.assertRaises(TimeoutError, s.recv, 4096)


if __name__ == "__main__":
    unittest.main()
