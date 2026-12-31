"""PPPoE: an internet provider that asks for a user name. The real connection is in tests/netns/networkd_lab.py."""
import json
import tempfile
import types
import unittest

from fwcore import addresses, pppoe
from fwcore.compiler import compile_config
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

LOGIN = {"mode": "pppoe", "user": 'dana@isp "x"', "secret": "s" + "0" * 24}


def config(login=LOGIN, **more):
    return lab(**{"interface_addresses": {"wan0": login}, **more})


class PppoeTest(unittest.TestCase):
    def test_the_connection_is_the_internet_for_every_rule(self):
        used = parse(config(line_speeds={"wan0": {"down": 100, "up": 20}}))
        script = compile_config(used)
        self.assertIn('oifname { "pppoe0", "wan0" } ', script)
        self.assertIn('oifname "pppoe0" tcp flags syn tcp option maxseg size set rt mtu', script)
        self.assertEqual(used.line_speeds, (("pppoe0", 100, 20),))
        self.assertNotIn("maxseg", compile_config(parse(lab())))
        port = addresses.render(used)["05-fwcore-wan0.network"]
        self.assertIn("RequiredForOnline=carrier", port)
        self.assertNotIn("DHCP=ipv4", port)

    def test_what_is_refused(self):
        for change, message in (({"user": ""}, "enter the user name"), ({"user": "a\nb"}, "enter the user name"), ({"secret": None}, "enter the password"), ({"secret": "../x"}, "type the password again"), ({"address": "1.2.3.4/24"}, "gives the address"),
                                ({"mode": "dhcp"}, "only PPPoE")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, message):
                parse(config({**LOGIN, **change}))
        with self.assertRaisesRegex(ConfigError, "only for an internet port"):
            parse(lab(interface_addresses={"lan0": LOGIN}))
        with self.assertRaisesRegex(ConfigError, "IPv6 does not work together with PPPoE"):
            parse(config(ipv6={"port": "wan0"}))
        with self.assertRaisesRegex(ConfigError, "cannot"):
            parse(lab(interfaces={**lab()["interfaces"], "pppoe0": "WAN"}))

    def test_settings_of_pppd(self):
        chosen = json.loads(pppoe.render(parse(config({**LOGIN, "service": "fast"})))["pppoe.json"])
        self.assertNotIn("password", chosen)
        text = pppoe.options(chosen, 'se"cr\\et')
        for line in ("nic-wan0", 'user "dana@isp \\"x\\""', 'password "se\\"cr\\\\et"', 'pppoe-service "fast"', "ifname pppoe0", "nodefaultroute"):
            self.assertIn(line + "\n", text)
        self.assertEqual(pppoe.render(parse(lab())), {})

    def test_it_follows_the_connection(self):
        done, saved = [], []
        session = pppoe.Session(run=lambda command, **_: done.append(" ".join(command)) or types.SimpleNamespace(returncode=0), wall=lambda: 50, write=saved.append)
        state = lambda: {**json.loads(saved[-1])}
        session.hears("Unable to complete PPPoE Discovery")
        self.assertIn("cable", state()["problem"])
        session.hears("PAP authentication failed")
        self.assertIn("password", state()["problem"])
        for line in ("local  IP address 203.0.113.50", "remote IP address 203.0.113.1", "primary   DNS address 9.9.9.9", "secondary DNS address 1.1.1.1"):
            session.hears(line)
        self.assertEqual(state(), {"state": "connected", "address": "203.0.113.50", "since": 50, "problem": None})
        self.assertEqual(done[0], "ip route replace default dev pppoe0 metric 100")
        self.assertEqual(done[-2], "resolvectl dns pppoe0 9.9.9.9 1.1.1.1")
        session.hears("No response to 3 echo-requests")
        self.assertEqual((state()["state"], state()["problem"]), ("connecting", "The provider stopped answering"))

    def test_the_page_shows_it_at_its_port(self):
        with tempfile.TemporaryDirectory() as folder:
            kernel = FakeKernel()
            kernel.ports |= {"wan0": []}
            engine = Engine(Store(folder), kernel, lambda: 1.0)
            engine.apply(json.dumps(config()), 600)
            kernel.ports |= {"pppoe0": ["203.0.113.50/32"], "wan0": []}
            shown = {item["name"]: item for item in engine.overview()["interfaces"]}
            self.assertNotIn("pppoe0", shown)
            self.assertEqual((shown["wan0"]["addresses"], shown["wan0"]["pppoe"]["state"]), (["203.0.113.50/32"], "connected"))


if __name__ == "__main__":
    unittest.main()
