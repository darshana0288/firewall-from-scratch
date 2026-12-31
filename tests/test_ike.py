"""The VPN that is built into devices: the settings, the rules, the keys, the profiles and who is there."""
import base64
import json
import plistlib
import unittest

from fwcore import addresses, ike, ipsec, vpn
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_openvpn import settings as common

KEY, CERT, KEPT = ike.device("m0123456789abcdef.vpn")
PHONE = {"name": "anna-phone", "user": "anna", "address": "10.11.0.2", "networks": ["10.1.0.0/24", "10.11.0.0/24"], **KEPT}


def settings(**changes):
    return common(**{"openvpn": None, "ike": {"address": "10.11.0.1/24"}, "vpn_devices": [PHONE], **changes})


class IkeTest(unittest.TestCase):
    def test_rules_and_interface(self):
        config = parse(settings(dns_filter={"lists": ["ads"], "networks": ["lan0", "vpn0"]}, network_services={"lan0": {}}))
        text = compile_config(config)
        for line in ('iifname { "vpn0", "ike0" } ip saddr { 10.11.0.2 }', 'udp dport { 500, 4500 } counter accept comment "ipsec"', 'oifname "ike0" tcp flags syn tcp option maxseg size set rt mtu'):
            self.assertIn(line, text)
        self.assertEqual(set(config.dns_filter.networks), {"lan0", "vpn0", "ike0"})
        self.assertEqual(config.vpn.devices, ())
        files = addresses.render(config)
        self.assertIn("InterfaceId=43", files["05-fwcore-ike0.netdev"])
        self.assertIn("Address=10.11.0.1/24", files["05-fwcore-ike0.network"])
        for off in (settings(ike={"address": "10.11.0.1/24", "enabled": False}), settings(vpn={"address": "10.8.0.1/24", "endpoint": "198.51.100.1", "enabled": False}, vpn_groups=[], vpn_users=[{"name": "anna"}])):
            self.assertNotIn("ike0", compile_config(parse(off)))
            self.assertEqual(ipsec.render(parse(off)), {})
        self.assertEqual(parse(settings(vpn_users=[{"name": "anna", "groups": [], "enabled": False}])).ike.devices, ())

    def test_refusals(self):
        other = KEPT["certificate"][:-8] + "AAAAAAA="
        for words, changes in {"set that up first": {"ike": None}, "overlaps the network of lan0": {"ike": {"address": "10.1.0.9/16"}}, "overlaps the network of the VPN": {"ike": {"address": "10.8.0.1/24"}},
                               "4500 is forwarded": {"port_forwards": [{"name": "x", "protocol": "udp", "port": 4500, "to_zone": "DMZ", "to_address": "10.2.0.9"}]},
                               "address of the firewall": {"vpn_devices": [{**PHONE, "address": "10.11.0.1"}]}, "already has the same": {"vpn_devices": [PHONE, {**PHONE, "name": "two"}]},
                               "not a key that the firewall made": {"vpn_devices": [{**PHONE, "ike": "a\"} b"}]}, "does not belong": {"vpn_devices": [{**PHONE, "certificate": other}]},
                               "is not a network": {"vpn_devices": [{**PHONE, "networks": ["10.1.0.0/24, 0.0.0.0/0"]}]}, "1 to 100": {"vpn_devices": [{**PHONE, "networks": []}]}}.items():
            with self.subTest(words), self.assertRaisesRegex(ConfigError, words):
                parse(settings(**changes))

    def test_settings_of_strongswan(self):
        chosen = json.loads(ipsec.render(parse(settings()))["ipsec.json"])
        text = ipsec.connections(chosen["sites"], None, chosen["phones"])
        for line in ("addrs = 10.11.0.2/32", "dns = 10.11.0.1", 'id = "m0123456789abcdef.vpn"', "certs = fwcore-0.pem", "local_ts = 10.1.0.0/24,10.11.0.0/24", "if_id_in = 43"):
            self.assertIn(line, text)
        self.assertEqual(text.count("{"), text.count("}"))

    def test_what_a_device_gets(self):
        config, stored = parse(settings()), json.loads(ike.authority())
        trust = base64.b64decode(stored["certificate"])
        file = plistlib.loads(ike.apple("198.51.100.1", config.ike.address, "anna-phone", KEY, CERT, trust, ["10.1.0.0/24"]))
        root, mine, tunnel = file["PayloadContent"]
        self.assertEqual((root["PayloadContent"], tunnel["IKEv2"]["LocalIdentifier"], tunnel["IKEv2"]["PayloadCertificateUUID"]), (trust, "m0123456789abcdef.vpn", mine["PayloadUUID"]))
        self.assertEqual((tunnel["DNS"]["ServerAddresses"], tunnel["IPv4"]["OverridePrimary"]), (["10.11.0.1"], 0))
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import pkcs12
        self.assertEqual(pkcs12.load_key_and_certificates(mine["PayloadContent"], mine["Password"].encode())[1], CERT)
        text, password = ike.android("vpn.home.net", "anna-phone", KEY, CERT, trust)
        profile = json.loads(text)
        self.assertEqual(pkcs12.load_key_and_certificates(base64.b64decode(profile["local"]["p12"]), password.encode())[1], CERT)
        self.assertNotIn(stored["key"].splitlines()[1], text.decode())
        for name in ("198.51.100.1", "vpn.home.net"):
            _, raw = ike.server(stored, name)
            made = x509.load_der_x509_certificate(raw)
            made.verify_directly_issued_by(x509.load_der_x509_certificate(trust))
            self.assertIn(name, str(made.extensions.get_extension_for_class(x509.SubjectAlternativeName).value))
        self.assertEqual(vpn.device_networks(config, config.ike.devices[0], [])[-1], "10.11.0.0/24")

    def test_who_is_there(self):
        chosen = json.loads(ipsec.render(parse(settings()))["ipsec.json"])["phones"]
        raw = "list-sa event {phone-0 {uniqueid=1 version=2 state=ESTABLISHED local-host=198.51.100.1 local-port=4500 remote-host=203.0.113.5 remote-port=4511 child-sas {net-1 {name=net state=INSTALLED bytes-in=100 bytes-out=70}}}}\n"
        self.assertEqual(ike.there(raw, chosen), {"m0123456789abcdef.vpn": {"from": "203.0.113.5:4511", "received": 100, "sent": 70}})
        self.assertEqual(ike.there(raw.replace("ESTABLISHED", "CONNECTING"), chosen), {})


if __name__ == "__main__":
    unittest.main()
