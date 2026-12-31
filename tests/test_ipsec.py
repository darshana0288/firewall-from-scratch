"""Sites with IPsec: the settings, the rules, and what strongSwan says."""
import json
import unittest

from fwcore import addresses, ipsec
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

KEY = "s" + "a" * 24
SITE = {"name": "office", "networks": ["192.168.70.0/24", "192.168.71.0/24"], "ours": ["lan0", "dmz0"], "endpoint": "vpn.office.net", "secret": KEY}
PORTS = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}}


def with_site(**more):
    return lab(interface_addresses=PORTS, ipsec_sites=[{**SITE, **more}])


class IpsecTest(unittest.TestCase):
    def test_what_is_refused(self):
        for change, message in (({"networks": ["10.1.0.0/25"]}, "overlaps the network of lan0"), ({"networks": []}, "at least one network"), ({"ours": []}, "at least one of your"), ({"ours": ["mgmt0"]}, "needs a fixed address"),
                                ({"ours": ["wan0"]}, "not one of your networks"), ({"endpoint": "a:500"}, "internet address"), ({"endpoint": "1.2.3"}, "internet address"), ({"endpoint": 5}, "internet address"), ({"secret": None}, "shared key"),
                                ({"secret": "text"}, "type the password again"), ({"endpoint": None}, "knows who calls"), ({"version": 3}, "version"), ({"version": True}, "version"), ({"our_id": 'x"\n}'}, "our name"), ({"their_id": "a b"}, "name of the other side")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, message):
                parse(with_site(**change))
        with self.assertRaisesRegex(ConfigError, "another site uses the same name"):
            parse(lab(interface_addresses=PORTS, ipsec_sites=[{**SITE, "endpoint": None, "their_id": "a"}, {**SITE, "name": "b", "networks": ["192.168.80.0/24"], "endpoint": None, "their_id": "a"}]))
        self.assertEqual(parse(with_site(enabled=False)).ipsec_sites, ())

    def test_the_rules_and_the_interface(self):
        config = parse(with_site(start="here"))
        script = compile_config(config)
        for line in ('udp dport { 500, 4500 } counter accept comment "ipsec"', "ip protocol esp counter accept", 'oifname "ipsec0" ip daddr { 192.168.70.0/24, 192.168.71.0/24 }', 'oifname "ipsec0" tcp flags syn tcp option maxseg size set rt mtu'):
            self.assertIn(line, script)
        self.assertNotIn('iifname "ipsec0" ip saddr', script)
        self.assertIn('iifname "ipsec0" ip saddr', compile_config(parse(with_site())))
        files = addresses.render(config)
        self.assertIn("InterfaceId=42", files["05-fwcore-ipsec0.netdev"])
        self.assertIn("Destination=192.168.71.0/24", files["05-fwcore-ipsec0.network"])
        self.assertNotIn("ipsec", compile_config(parse(lab())))

    def test_the_settings_of_strongswan(self):
        sites = json.loads(ipsec.render(parse(with_site(our_id="home")))["ipsec.json"])["sites"]
        text = ipsec.connections(sites, {KEY: 'a "key"'}.get)
        for part in ("remote_addrs = vpn.office.net", 'id = "home"', 'id = "vpn.office.net"', "local_ts = 10.2.0.0/24", "remote_ts = 192.168.71.0/24", "secret = 0x" + b'a "key"'.hex(), "start_action = trap|start"):
            self.assertIn(part, text)
        self.assertEqual((text.count("local_ts"), text.count("{"), "a \"key\"" in text), (4, text.count("}"), False))
        self.assertIn("remote_addrs = %any", ipsec.connections([{**sites[0], "endpoint": None, "their_id": "x"}], lambda _: "k"))
        self.assertEqual(ipsec.render(parse(lab())), {})

    def test_the_state(self):
        sites = [{"name": "office"}, {"name": "cabin"}, {"name": "shop"}]
        raw = ("list-sa event {site-0 {uniqueid=1 version=2 state=ESTABLISHED local-host=1.2.3.4 established=60 rekey-time=1 child-sas {net-0-0-1 {name=net-0-0 state=INSTALLED bytes-in=100 packets-in=1 bytes-out=50} net-0-1-2 {state=INSTALLED bytes-in=5 bytes-out=5}}}}\n"
               "list-sa event {site-1 {uniqueid=2 state=CONNECTING tasks-active=[IKE_VENDOR] child-sas {}}}\nlist-sa event {site-9 {state=ESTABLISHED child-sas {}}}\nlist-sas reply {}\n")
        self.assertEqual(ipsec.states(raw, sites), {"office": {"connected": True, "since": 60, "received": 105, "sent": 55}, "cabin": {"connected": False, "since": None, "received": 0, "sent": 0}, "shop": {"connected": False, "since": None, "received": 0, "sent": 0}})
        log = "05[IKE] <site-1|2> received AUTHENTICATION_FAILED notify error\n06[IKE] <site-2|3> giving up after 3 retransmits\n07[IKE] <4> no proposal found\n"
        found = ipsec.problems(log, sites)
        self.assertIn("do not match", found["cabin"])
        self.assertIn("No answer", found["shop"])
        self.assertNotIn("office", found)
        self.assertIn("another encryption", ipsec.problems("07[IKE] <4> no proposal found\n", sites[:1])["office"])


if __name__ == "__main__":
    unittest.main()
