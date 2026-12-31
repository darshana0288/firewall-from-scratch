"""Signing in at a port (802.1X): what is kept, and the settings of wpa_supplicant. The real sign-in is in tests/netns/networkd_lab.py."""
import json
import tempfile
import unittest

from fwcore import openvpn, portlogin
from fwcore.engine import ApplyError, Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

SECRET = "s" + "0" * 24
LOGIN = {"method": "peap", "user": 'dana "x"\n'.strip(), "secret": SECRET}


class PortLoginTest(unittest.TestCase):
    def test_what_is_refused(self):
        for port, change, message in (("wan0", {"method": "leap"}, "method"), ("wan0", {"user": " "}, "enter the user name"), ("wan0", {"user": "a\nb"}, "one line"), ("wan0", {"secret": None}, "enter the user name"), ("wan0", {"secret": "../x"}, "type the password again"), ("wan0.7", {}, "real network port"), ("vpn0", {}, "real network port"),
                                      ("lag-x", {}, "real network port")):
            with self.subTest(port=port, change=change), self.assertRaisesRegex(ConfigError, message):
                parse(lab(port_logins={port: {**LOGIN, **change}}))
        with self.assertRaisesRegex(ConfigError, "belongs to pair"):
            parse(lab(port_logins={"e8": LOGIN}, port_groups=[{"name": "pair", "kind": "lacp", "ports": ["e8", "e9"]}]))

    def test_the_files(self):
        files = portlogin.render(parse(lab(port_logins={"wan0": LOGIN}, interface_addresses={"wan0": {"mode": "dhcp"}})))
        login = json.loads(files["port-logins.json"])["wan0"]
        self.assertEqual(login["renew"], ["wan0"])
        text = portlogin.settings("wan0", login, {"password": 'p"\n}w', "ca": "CA"}, portlogin.RUN)
        self.assertIn(f"identity={LOGIN['user'].encode().hex()}\n", text["wan0.conf"])
        self.assertIn("password=70220a7d77\n", text["wan0.conf"])
        self.assertIn('ca_cert="/run/fwcore-port-login/wan0.ca"', text["wan0.conf"])
        self.assertEqual(portlogin.render(parse(lab())), {})

    def test_what_is_kept(self):
        key, cert, _ = openvpn.certificate("us", False)
        _, other, _ = openvpn.certificate("them", True)
        kept = portlogin.read_login("tls", "", other + key + cert)
        self.assertEqual((kept["cert"].strip(), kept["ca"].strip()), (cert.strip(), other.strip()))
        self.assertEqual(portlogin.read_login("peap", "pw", ""), {"password": "pw"})
        for method, password, files, message in (("tls", "", cert, "exactly one"), ("tls", "", key + other, "belongs to this"), ("tls", "", "hello", "no certificate"), ("peap", "", "", "enter the password"), ("peap", "x", key + cert, "no private key"), ("md5", "x", other, "MD5"),
                                                 ("tls", "", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "damaged"), ("wep", "x", "", "choose how"), ("peap", "x", None, "cannot be read")):
            with self.subTest(message), self.assertRaisesRegex(portlogin.LoginError, message):
                portlogin.read_login(method, password, files)

    def test_what_wpa_supplicant_says(self):
        good = "Supplicant PAE state=AUTHENTICATED\nsuppPortStatus=Authorized\nEAP state=SUCCESS\n"
        self.assertTrue(portlogin.state(good)["open"])
        self.assertIn("not asked", portlogin.state(good.replace("SUCCESS", "IDLE"))["problem"])  # nobody there
        self.assertEqual(portlogin.state("")["problem"], "Starting")
        self.assertIn("did not accept", portlogin.state("Supplicant PAE state=HELD\nEAP state=FAILURE\n")["problem"])

    def test_the_engine(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = Engine(Store(folder), FakeKernel())
            self.assertRegex(engine.save_port_login("peap", "pw", "", {"user": "t"})["secret"], "^s")
            with self.assertRaisesRegex(ApplyError, "enter the password"):
                engine.save_port_login("peap", "", "", {"user": "t"})


if __name__ == "__main__":
    unittest.main()
