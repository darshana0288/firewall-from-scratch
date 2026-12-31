"""OpenVPN: the settings, the rules, the certificates, the profile and who is there."""
import json
import unittest

from fwcore import openvpn, vpn
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

PORTS = {"wan0": {"mode": "static", "address": "198.51.100.1/24", "gateway": "198.51.100.10"}, "lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}}
KEY = "B" * 42 + "A="
LAPTOP = {"name": "anna-laptop", "user": "anna", "address": "10.9.0.2", "public_key": KEY, "openvpn": "k0123456789abcdef"}


def settings(**changes):
    return lab(**{"interface_addresses": PORTS, "rules": [], "vpn": {"address": "10.8.0.1/24", "endpoint": "198.51.100.1"}, "openvpn": {"address": "10.9.0.1/24"},
                  "vpn_users": [{"name": "anna", "groups": ["family"]}], "vpn_groups": [{"name": "family", "networks": ["lan0"], "internet": True}], "vpn_devices": [LAPTOP], **changes})


class OpenVpnTest(unittest.TestCase):
    def test_rules(self):
        text = compile_config(parse(settings()))
        self.assertIn('iifname { "vpn0", "ovpn0" } ip saddr { 10.9.0.2 }', text)
        self.assertIn('udp dport 1194 redirect to :5384 comment "openvpn"', text)
        self.assertIn('ct status dnat udp dport 5384 counter accept comment "openvpn"', text)
        for off in (settings(openvpn={"address": "10.9.0.1/24", "enabled": False}), settings(vpn={"address": "10.8.0.1/24", "endpoint": "198.51.100.1", "enabled": False}, vpn_groups=[], vpn_users=[{"name": "anna"}])):
            self.assertNotIn("ovpn0", compile_config(parse(off)))
            self.assertEqual(openvpn.render(parse(off)), {})

    def test_wireguard_does_not_know_its_keys(self):
        config = parse(settings())
        self.assertEqual(config.vpn.devices, ())
        self.assertEqual([device.name for device in config.openvpn.devices], ["anna-laptop"])
        self.assertEqual(parse(settings(vpn_users=[{"name": "anna", "groups": [], "enabled": False}])).openvpn.devices, ())  # a user who is off

    def test_a_network_choice_for_the_vpn_counts_for_both(self):
        config = parse(settings(dns_filter={"lists": ["ads"], "networks": ["lan0", "vpn0"]}, activity={"networks": ["vpn0"]}, network_services={"lan0": {}}))
        self.assertEqual(set(config.dns_filter.networks), {"lan0", "vpn0", "ovpn0"})
        self.assertEqual(set(config.activity.networks), {"vpn0", "ovpn0"})

    def test_refusals(self):
        site = [{"name": "cloud", "host": "cloud.duckdns.org", "to_address": "10.2.0.9"}]
        for words, changes in {"set up OpenVPN first": {"openvpn": None}, "overlaps the network of lan0": {"openvpn": {"address": "10.1.0.9/16"}}, "overlaps the network of the VPN": {"openvpn": {"address": "10.8.0.1/24"}},
                               "belongs to WireGuard": {"openvpn": {"address": "10.9.0.1/24", "port": 51820}}, "protocol": {"openvpn": {"address": "10.9.0.1/24", "protocol": "sctp"}},
                               "address of the firewall": {"vpn_devices": [{**LAPTOP, "address": "10.9.0.1"}]}, "already has the same": {"vpn_devices": [LAPTOP, {**LAPTOP, "name": "two"}]},
                               "not a key for OpenVPN": {"vpn_devices": [{**LAPTOP, "openvpn": "../../etc"}]}, "already used by 'OpenVPN'": {"openvpn": {"address": "10.9.0.1/24", "protocol": "tcp", "port": 443}, "websites": site, "port_forwards": []}}.items():
            with self.subTest(words), self.assertRaisesRegex(ConfigError, words):
                parse(settings(**changes))

    def test_profile(self):
        config, server = parse(settings()), json.loads(openvpn.server_keys())
        key, cert, mark = openvpn.certificate("k0123456789abcdef", False)
        self.assertEqual(len(mark), 44)
        networks = vpn.device_networks(config, config.openvpn.devices[0], [])
        text = openvpn.device_file(config, key, cert, server, networks, False)
        self.assertIn("remote 198.51.100.1 1194\n", text)
        self.assertIn("route 10.1.0.0 255.255.255.0\n", text)
        self.assertNotIn("redirect-gateway", text)
        self.assertNotIn(server["key"].splitlines()[1], text)
        self.assertIn("redirect-gateway def1\nblock-ipv6\n", openvpn.device_file(config, key, cert, server, networks, True))

    def test_it_waits_for_the_first_key(self):
        import os
        import signal
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / "run").mkdir()
        (folder / "key").write_text(openvpn.server_keys())
        (folder / "openvpn.json").write_text(openvpn.render(parse(settings(vpn_devices=[])))[openvpn.OPENVPN_FILE])
        code = "import logging, sys; logging.basicConfig(level=20); from pathlib import Path; from fwcore import openvpn as o; f = Path(sys.argv[1]); o.RUN, o.KEY = f / 'run', f / 'key'; o.serve(str(f / 'openvpn.json'))"
        process = subprocess.Popen([sys.executable, "-c", code, str(folder)], env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")}, stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.kill)
        self.assertIn("waits for the first key", process.stderr.readline())
        self.assertIsNone(process.poll())
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(10), 0)

    def test_who_is_there(self):
        line = "CLIENT_LIST\tk0123456789abcdef\tudp4:203.0.113.5:4000\t10.9.0.2\t\t900\t1200\t2026-12-31 10:00:00\t1798700000\tUNDEF\t0\t0\tAES-256-GCM"
        there = openvpn.clients(f"TITLE\tx\n{line}\nEND\n")
        self.assertEqual(there, {"k0123456789abcdef": {"from": "203.0.113.5:4000", "received": 900, "sent": 1200}})
        known = openvpn.follow({}, there, 1000.5)
        self.assertEqual((known["k0123456789abcdef"]["seen"], known["k0123456789abcdef"]["online"]), (1000, True))
        gone = openvpn.follow(known, {}, 2000)["k0123456789abcdef"]
        self.assertEqual((gone["seen"], gone["online"], gone["sent"]), (1000, False, 1200))
