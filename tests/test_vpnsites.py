"""Other sites: whole networks behind another router, connected through WireGuard."""
import base64
import json
import tempfile
import unittest

from fwcore import addresses, vpn
from fwcore.compiler import compile_config
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab, rule

KEYS = [base64.b64encode(bytes([n] * 32)).decode() for n in range(1, 5)]
PORTS = {"wan0": {"mode": "dhcp"}, "lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}}


def office(**changes):
    return {"name": "office", "networks": ["192.168.70.0/24"], "public_key": KEYS[0], "ours": ["lan0"], **changes}


def config(*sites, **more):
    return parse(lab(**{"interface_addresses": PORTS, "vpn": {"address": "10.8.0.1/24", "endpoint": "vpn.home.net"}, "vpn_sites": list(sites), "rules": [rule(name="stop", action="deny", src_zone="VPN", dst_zone="LAN")], **more}))


class SitesTest(unittest.TestCase):
    def test_who_reaches_what(self):
        ways = {"here": 'iifname { "lan0" } oifname "vpn0" ip daddr { 192.168.70.0/24 } counter accept comment "vpn site office"',
                "there": 'iifname "vpn0" ip saddr { 192.168.70.0/24 } oifname { "lan0" } counter accept comment "vpn site office"'}
        for start in ("both", "here", "there"):
            script = compile_config(config(office(start=start)))
            self.assertEqual([way in script for way in ways.values()], [start != "there", start != "here"])
        self.assertLess(script.index("rule stop"), script.index("vpn site"))  # a rule can still block
        web = compile_config(config(office(services=["web"]), services=[{"name": "web", "protocol": "tcp", "ports": [80]}], port_forwards=[]))
        self.assertIn('ip saddr { 192.168.70.0/24 } oifname { "lan0" } tcp dport { 80 } counter accept', web)
        self.assertIn(ways["here"], web)
        for nothing in (config(office(ours=[])), config(office(enabled=False)), config(office(), vpn={"address": "10.8.0.1/24", "endpoint": "vpn.home.net", "enabled": False})):
            self.assertNotIn("vpn site", compile_config(nothing))
        self.assertIn("192.168.70.0/24", compile_config(config(office(ours=[]), wan_guard={"spoofed": True})))

    def test_files(self):
        files = addresses.render(config(office(endpoint="office.home.net:51821", address="10.8.0.5"), office(name="cabin", networks=["192.168.80.0/24", "192.168.81.0/24"], public_key=KEYS[1])))
        self.assertIn(f"PublicKey={KEYS[0]}\nAllowedIPs=192.168.70.0/24,10.8.0.5/32\nEndpoint=office.home.net:51821\nPersistentKeepalive=25\n", files[addresses.VPN_FILE])
        self.assertTrue(files[addresses.VPN_FILE].endswith(f"PublicKey={KEYS[1]}\nAllowedIPs=192.168.80.0/24,192.168.81.0/24\n"))
        self.assertEqual(files["05-fwcore-vpn0.network"].count("[Route]"), 3)

    def test_what_is_refused(self):
        for site, message in ((office(networks=["10.1.0.0/16"]), "overlaps the network of lan0"), (office(networks=["10.8.0.0/24"]), "overlaps the network of the VPN"), (office(networks=["192.168.70.5"]), "with its size"),
                              (office(networks=["0.0.0.0/0"]), "with its size"), (office(networks=[]), "at least one network"), (office(endpoint="203.0.113.7"), "with its port"), (office(endpoint="a b:1"), "with its port"),
                              (office(ours=["wan0"]), "not one of your networks"), (office(start="x"), "start"), (office(public_key="x"), "public key"), (office(address="10.9.0.1"), "10.9.0.1")):
            with self.subTest(site), self.assertRaisesRegex(ConfigError, message):
                config(site)
        with self.assertRaisesRegex(ConfigError, "overlaps a network of 'office'"):
            config(office(), office(name="b", public_key=KEYS[1], networks=["192.168.70.128/25"]))
        with self.assertRaisesRegex(ConfigError, "same address or key"):
            config(office(), office(name="b", networks=["192.168.71.0/24"]))
        with self.assertRaisesRegex(ConfigError, "overlaps the static route"):
            config(office(), routes=[{"name": "r", "destination": "192.168.0.0/16", "gateway": "10.1.0.2"}])
        with self.assertRaisesRegex(ConfigError, "set up the VPN first"):
            config(office(), vpn=None)

    def test_the_file_for_the_other_router(self):
        used = config(office(address="10.8.0.5", endpoint="203.0.113.9:4000", ours=["lan0", "mgmt0"]))
        text = vpn.site_file(used, used.vpn.sites[0], "private", "public", [{"name": "mgmt0", "addresses": ["10.3.0.1/24"]}, {"name": "lan0", "addresses": ["9.9.9.9/24"]}])
        for line in ("PrivateKey = private", "Address = 10.8.0.5/32", "ListenPort = 4000", "PublicKey = public", "Endpoint = vpn.home.net:51820", "AllowedIPs = 10.1.0.0/24, 10.3.0.0/24, 10.8.0.0/24"):
            self.assertIn(line + "\n", text)
        plain = vpn.site_file(config(office()), config(office()).vpn.sites[0], "", "public", [])
        self.assertIn("AllowedIPs = 10.1.0.0/24\n", plain)
        self.assertNotIn("Address", plain)


class FollowTest(unittest.TestCase):
    def test_a_site_that_does_not_answer_is_looked_up_again(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.kernel = FakeKernel()
        self.engine = Engine(Store(folder.name), self.kernel, lambda: 100.0)
        self.kernel.ports |= {name: [] for name in PORTS}
        self.assertIsNone(self.engine.follow_sites())
        sites = [office(endpoint="office.home.net:51820"), office(name="b", public_key=KEYS[1], networks=["192.168.71.0/24"], endpoint="203.0.113.9:1")]
        self.engine.apply(json.dumps(lab(interface_addresses=PORTS, vpn={"address": "10.8.0.1/24", "endpoint": "vpn.home.net"}, vpn_sites=sites)), 600)
        self.kernel.peers = [{"public_key": key, "seen": self.engine._wall() - ago, "received": 0} for key, ago in ((KEYS[0], 60), (KEYS[1], 9000))]
        self.assertEqual((self.engine.follow_sites(), getattr(self.kernel, "called", [])), (60, []))
        self.kernel.peers[0]["seen"] = 0
        self.engine.follow_sites()
        self.assertEqual(self.kernel.called, [(KEYS[0], "office.home.net:51820")])


if __name__ == "__main__":
    unittest.main()
