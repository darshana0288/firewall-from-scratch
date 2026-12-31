"""The sign-in page for guests: who gets in, for how long, and what the rules say."""
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fwcore import portal
from fwcore.compiler import compile_config
from fwcore.engine import ApplyError, Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

DEVICE, OTHER = ("lan0", "02:00:00:00:00:01"), ("lan0", "02:00:00:00:00:02")
CODE = {"name": "family", "code": "Blue-Sky-7"}
NET = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}


def with_portal(**more):
    return lab(**NET, guest_portal={"networks": ["lan0"], **more})


class PortalTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now = Path(folder.name), 1_800_000_000.0

    def guests(self, **more):
        chosen = json.loads(portal.render(parse(with_portal(**more)))["portal.json"])
        return portal.Guests(chosen, self.folder / "sessions.json", self.folder / "ended.json", lambda: self.now)

    def test_what_is_refused(self):
        for change, message in (({"networks": []}, "at least one"), ({"networks": ["wan0"]}, "does not use DHCP or DNS"), ({"hours": 0}, "hours"), ({"hours": True}, "hours"), ({"text": "a\x00"}, "text"), ({"title": "a\nb"}, "title"),
                                ({"codes": [{**CODE, "code": "short"}]}, "6 to 40"), ({"codes": [CODE, {"name": "b", "code": "blue-sky-7"}]}, "the same code"), ({"codes": [{**CODE, "devices": 0}]}, "devices"),
                                ({"codes": [{**CODE, "until": "soon"}]}, "not a date"), ({"exempt": ["nobody"]}, "nobody")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, message):
                parse(with_portal(**change))

    def test_the_rules(self):
        self.assertNotIn("signed_in", compile_config(parse(lab())))
        script = compile_config(parse(with_portal(exempt=["10.1.0.9", "02:00:00:00:00:09"])))
        for line in ("type ifname . ether_addr", "iifname . ether saddr @signed_in return", "ip saddr { 10.1.0.9 } return", "ether saddr { 02:00:00:00:00:09 } return", 'iifname { "lan0" } ct direction original jump not_signed_in',
                     'iifname { "lan0" } meta nfproto ipv4 tcp dport 80 jump sign_in_page', "redirect to :5390"):
            self.assertIn(line, script)
        forward = script.split("chain forward")[1]
        self.assertLess(forward.index("not_signed_in"), forward.index("established"))

    def test_with_a_button(self):
        guests = self.guests(hours=2)
        self.assertIsNone(guests.until(DEVICE))
        self.assertIsNone(guests.sign_in(DEVICE, "10.1.0.5", ""))
        self.assertEqual(guests.until(DEVICE), self.now + 7200)
        self.assertEqual(self.guests(hours=2).until(DEVICE), self.now + 7200)  # after a restart
        self.assertIn("no sign-in", guests.sign_in(("dmz0", DEVICE[1]), "10.2.0.5", ""))
        self.now += 7200
        self.assertIsNone(guests.until(DEVICE))

    def test_with_a_code(self):
        guests = self.guests(codes=[{**CODE, "hours": 5, "devices": 1}, {"name": "old", "code": "old-code", "until": "2020-01-01"}])
        self.assertIn("not right", guests.sign_in(DEVICE, "10.1.0.5", ""))
        self.assertIn("any more", guests.sign_in(DEVICE, "10.1.0.5", "old-code"))
        self.assertIsNone(guests.sign_in(DEVICE, "10.1.0.5", " BLUE-sky-7 "))
        self.assertIsNone(guests.sign_in(DEVICE, "10.1.0.5", "blue-sky-7"))  # the same device again
        self.assertIn("as many devices", guests.sign_in(OTHER, "10.1.0.6", "blue-sky-7"))
        (self.folder / "ended.json").write_text(json.dumps({" ".join(DEVICE): self.now}))
        self.assertIsNone(guests.until(DEVICE))  # an admin signed it out
        self.now += 1
        self.assertIsNone(guests.sign_in(OTHER, "10.1.0.6", "blue-sky-7"))

    def test_guessing_codes_ends(self):
        guests = self.guests(codes=[CODE])
        for n in range(portal.WRONG):
            self.assertIn("not right", guests.sign_in(DEVICE, "10.1.0.5", f"guess-{n}"))
        self.assertIn("Too many", guests.sign_in(DEVICE, "10.1.0.5", CODE["code"]))
        self.assertIsNone(guests.sign_in(OTHER, "10.1.0.6", CODE["code"]))
        self.now += portal.WRONG_SECONDS
        self.assertIsNone(guests.sign_in(DEVICE, "10.1.0.5", CODE["code"]))

    def test_a_code_ends_with_its_last_day(self):
        day = time.strftime("%Y-%m-%d", time.localtime(self.now))
        guests = self.guests(codes=[{**CODE, "hours": 8760, "until": day}])
        self.assertIsNone(guests.sign_in(DEVICE, "10.1.0.5", CODE["code"]))
        self.assertLessEqual(guests.until(DEVICE), self.now + 86400)

    def test_the_page(self):
        guests = self.guests(title="Café <b>", text="Be nice.\n<script>", codes=[CODE])
        server = portal.Portal(guests._chosen, guests, ("127.0.0.1", 0), lambda address: DEVICE)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        here = "127.0.0.1:%d" % server.server_address[1]

        def ask(method="GET", body=None, **headers):
            connection = http.client.HTTPConnection(here, timeout=5)
            connection.request(method, "/", body, {"Host": here, **headers})
            answer = connection.getresponse()
            return answer.status, answer.read().decode(), answer
        status, _, answer = ask(Host="captive.apple.com")
        self.assertEqual((status, answer.headers["Location"]), (302, f"http://{here}/"))
        status, text, answer = ask()
        self.assertEqual(status, 200)
        self.assertIn("Café &lt;b&gt;", text)
        self.assertIn("Be nice.\n&lt;script&gt;", text)
        self.assertEqual(ask("POST", "code=Blue-Sky-7", Origin="http://evil.net")[0], 400)
        self.assertEqual(ask("POST", "code=" + "x" * 3000)[0], 400)
        self.assertIn("not right", ask("POST", "code=nothing")[1])
        self.assertIn("connected until", ask("POST", "code=Blue-Sky-7", Origin=f"http://{here}")[1])
        self.assertIn("connected until", ask()[1])

    def test_the_neighbor(self):
        table = self.folder / "arp"
        table.write_text("IP address       HW type     Flags       HW address            Mask     Device\n10.1.0.5  0x1  0x2  02:00:00:00:00:AA  *  lan0\n10.1.0.6  0x1  0x0  00:00:00:00:00:00  *  lan0\n")
        self.assertEqual([portal.neighbor(a, str(table)) for a in ("10.1.0.5", "10.1.0.6", "10.1.0.7")], [("lan0", "02:00:00:00:00:aa"), None, None])

    def test_the_engine_opens_and_closes_the_way(self):
        kernel = FakeKernel()
        engine = Engine(Store(self.folder / "state"), kernel, wall=lambda: self.now)
        self.assertIsNone(engine.follow_guests())
        guest = {"network": "lan0", "mac": DEVICE[1], "address": "10.1.0.5", "code": None, "start": self.now, "until": self.now + 100}
        kernel.signed = [guest, {**guest, "network": "dmz0"}]
        engine.apply(json.dumps(with_portal()), 600)
        self.assertEqual(kernel.signed_in, {DEVICE})  # at once
        self.assertEqual((engine.follow_guests(), engine.guests()), (1, [guest]))
        engine.end_guest(*DEVICE, {"user": "ana", "source": "x"})
        engine.follow_guests()
        self.assertEqual((kernel.signed_in, engine.guests()), (set(), []))
        with self.assertRaises(ApplyError):
            engine.end_guest(*DEVICE, {"user": "ana", "source": "x"})
        kernel.guests_ended = {}
        engine.follow_guests()
        self.assertEqual(kernel.signed_in, {DEVICE})
        self.now += 100
        engine.follow_guests()
        self.assertEqual(kernel.signed_in, set())


if __name__ == "__main__":
    unittest.main()
