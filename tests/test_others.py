"""Several firewalls on one page: one asks, the other one answers with a few numbers."""
import json
import subprocess
import tempfile
import threading
import time
import unittest
from base64 import urlsafe_b64decode
from pathlib import Path
from unittest import mock

from fwcore import helper, others, reporter, web
from fwcore.audit import Audit
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

SECRET, PRINT = "s" + "1" * 24, "a" * 64


class OthersTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def make_key(self, name="cert"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=test", "-keyout", self.folder / "key.pem", "-out", self.folder / f"{name}.pem"], check=True, capture_output=True)

    def test_one_firewall_asks_another(self):
        self.make_key()
        engine = Engine(Store(self.folder / "state"), FakeKernel(), audit=Audit(self.folder / "audit.log"))
        service = helper.listen(engine, str(self.folder / "h"))
        server = web.make_server(self.folder, 0, str(self.folder / "h"), "127.0.0.1")
        for one in (service, server):
            threading.Thread(target=one.serve_forever, daemon=True).start()
            self.addCleanup(one.server_close)
            self.addCleanup(one.shutdown)
        port = server.server_address[1]
        code, keep = others.make_code((self.folder / "cert.pem").read_text(), port)
        found = json.loads(urlsafe_b64decode(code.removeprefix("fw1.") + "=="))
        entry = {"address": "127.0.0.1", "port": found["port"], "certificate": found["certificate"]}
        with self.assertRaisesRegex(others.OtherError, "does not count"):
            others.ask(entry, found["token"])  # nobody was let in yet
        config = lab(management={"zones": ["MGMT"], "tcp_ports": [port]}, watched_by=keep)
        token = engine.apply(json.dumps(config), 60, who={"user": "a", "source": "b"})["token"]
        self.assertTrue(others.ask(entry, found["token"])["pending"])
        time.sleep(0.01)
        engine.confirm(token, time.monotonic(), {"user": "a", "source": "b"})
        live = {"speeds": [[1, 2], [3000, 400]], "sites": {"one": None, "two": 12.5}}
        with mock.patch.object(web.Reader, "live", lambda _: live):
            answer = others.ask(entry, found["token"])
        self.assertEqual((answer["down"], answer["up"], answer["latency"], answer["internet"], answer["pending"], answer["devices"]), (3000, 400, 12.5, True, False, answer["devices"]))
        self.assertIn("version", answer)
        self.assertNotIn(keep, str(answer))
        with self.assertRaisesRegex(others.OtherError, "does not count"):
            others.ask(entry, "x" * 43)
        with mock.patch("http.client.HTTPSConnection.request") as request, self.assertRaisesRegex(others.OtherError, "another certificate"):
            others.ask({**entry, "certificate": PRINT}, found["token"])
        request.assert_not_called()  # the token never goes to somebody else
        # Its settings, only after somebody chose what to give.
        with self.assertRaisesRegex(others.OtherError, "gives no settings"):
            others.ask_settings(entry, found["token"])
        config = {**config, "settings_given": ["filter", "names"], "dns_names": [{"name": "nas", "address": "10.10.10.60"}]}
        self.assertTrue(engine.apply(json.dumps(config), 60, who={"user": "a", "source": "b"}, keep_harmless=True)["keeps"])
        time.sleep(1.6)
        engine.tick()
        self.assertEqual(others.ask_settings(entry, found["token"]), {"filter": None, "names": config["dns_names"]})
        with self.assertRaisesRegex(others.OtherError, "does not count"):
            others.ask_settings(entry, "x" * 43)
        server.shutdown()
        server.server_close()
        with self.assertRaisesRegex(others.OtherError, "nothing answers"):
            others.ask(entry, found["token"])

    def test_only_what_we_know_is_kept(self):
        self.assertEqual(others.clean({"name": "x" * 99, "devices": 5, "down": -1, "up": True, "heat": 1e99, "internet": 1, "pending": False, "more": "<b>"}), {"name": "x" * 60, "devices": 5, "pending": False})
        with self.assertRaises(others.OtherError):
            others.clean([])

    def test_who_does_not_answer_is_told_once(self):
        there = [True]

        def ask(entry, token):
            if not there[0]:
                raise others.OtherError("no answer")
            return {"devices": 4, "token": token}
        entries = [{"name": "office", "secret": "s"}]
        watch = others.Others(entries, self.folder, lambda name: name, ask)
        self.assertEqual((watch.once(100), watch.status["office"]["seen"]), ([], 100))
        there[0] = False
        self.assertEqual([watch.once(100 + n) for n in range(1, 6)], [[], [], [], ["There is a problem with the firewall office: no answer."], []])
        self.assertEqual(watch.status["office"], {"ok": False, "problem": "no answer", "seen": 100, "found": {"devices": 4, "token": "s"}})
        watch = others.Others(entries, self.folder, lambda name: name, ask)  # after a restart
        self.assertEqual([watch.once(n) for n in range(5)], [[]] * 5)
        there[0] = True
        self.assertEqual((watch.once(200), watch.once(201)), (["The firewall office answers again."], []))

    def test_the_settings(self):
        good = {"name": "office", "address": "192.168.70.1", "certificate": PRINT, "secret": SECRET}
        written = json.loads(reporter.render(parse(lab(other_firewalls=[good])))[reporter.REPORT_FILE])
        self.assertEqual(written["others"], [{**good, "port": 443}])
        for change, words in (({"certificate": "x"}, "code"), ({"secret": None}, "code"), ({"address": "a b"}, "address"), ({"port": 0}, "port")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, words):
                parse(lab(other_firewalls=[{**good, **change}]))
        with self.assertRaisesRegex(ConfigError, "make a new one"):
            parse(lab(watched_by="x"))
        with self.assertRaisesRegex(ConfigError, "add this firewall first"):
            parse(lab(settings_from={"firewall": "office", "parts": ["dns"]}))
        with self.assertRaisesRegex(ConfigError, "choose what"):
            parse(lab(other_firewalls=[good], settings_from={"firewall": "office", "parts": []}))
        chosen = json.loads(reporter.render(parse(lab(other_firewalls=[good], settings_from={"firewall": "office", "parts": ["dns"]})))[reporter.REPORT_FILE])
        self.assertEqual(chosen["settings_from"], "office")

    def test_settings_of_another_firewall(self):
        kernel, clock = FakeKernel(), [1000.0]
        engine = Engine(Store(self.folder / "state"), kernel, clock=lambda: clock[0], audit=Audit(self.folder / "audit.log"))
        office = {"name": "office", "address": "192.168.70.1", "certificate": PRINT, "secret": SECRET}
        service = {"lan0": {}}
        config = lab(interface_addresses={"lan0": {"mode": "static", "address": "192.168.50.1/24"}}, network_services=service, dns_servers=["1.1.1.1"], other_firewalls=[office],
                     dns_filter={"networks": ["lan0"], "block": ["old.simpleit.nyc"], "allow_for": []}, settings_from={"firewall": "office", "parts": ["filter", "names", "page"]})
        kernel.ports["lan0"] = ["192.168.50.1/24"]
        who = {"user": "a", "source": "b"}
        token = engine.apply(json.dumps(config), 60, who=who)["token"]
        kernel.other_firewalls = lambda: {"office": {"ok": True}}

        def later():
            clock[0] += 10
            engine.tick()
            engine.follow_settings()
            clock[0] += 10
            engine.tick()
            engine.follow_settings()
            state = engine._store.state()
            self.assertIsNone(state.pending)
            return state.confirmed, json.loads(engine._store.read(state.confirmed)), engine.others()["office"].get("settings", {}).get("problem")
        engine.follow_settings()  # nothing while a change waits
        clock[0] += 5
        engine.tick()
        clock[0] += 1
        engine.confirm(token, clock[0], who)
        self.assertEqual(later()[0], 1)  # nothing came yet
        theirs = {"lists": ["ads"], "allow": [], "block": ["games.simpleit.nyc"], "apps": [], "safe": [], "networks": ["eth9"], "skip": ["kids"]}
        given = {"filter": theirs, "names": [{"name": "nas", "address": "10.10.10.60"}], "page": "Ask Ana", "rules": [], "dns": "quad9"}
        kernel.given = {"firewall": "office", "problem": None, "given": given}
        version, now, problem = later()
        self.assertEqual((version, now["dns_filter"]["block"], now["dns_filter"]["networks"], now["dns_names"]), (2, ["games.simpleit.nyc"], ["lan0"], given["names"]))
        self.assertEqual({key: now.get(key) for key in config if key not in ("dns_filter",)}, {key: config[key] for key in config if key != "dns_filter"})  # nothing else, whatever it sends
        self.assertNotIn("skip", now["dns_filter"])
        self.assertNotIn("secure_dns", now)  # nobody chose it here
        self.assertIn("off here", problem)
        self.assertEqual(later()[0], 2)  # and that is all
        # Nonsense changes nothing, and is not tried again and again.
        for bad in ({"names": [5, {"x": 1}]}, {"names": [{"name": "a b", "address": "x"}]}, {"names": "x"}, {"filter": {"block": [{}]}}, {"filter": {"lists": 5}}, {"names": {"a": 1}}):
            with self.subTest(bad):
                kernel.given = {**kernel.given, "given": {**given, **bad}}
                version, _, problem = later()
                self.assertEqual(version, 2)
                self.assertTrue(problem)
        kernel.given = {"firewall": "office", "problem": "it gives no settings", "given": None}
        self.assertEqual(later()[::2], (2, "it gives no settings"))
        kernel.given = {"firewall": "cabin", "problem": None, "given": {"names": []}}  # from the settings before
        self.assertEqual(later()[0], 2)
        kernel.given = {"firewall": "office", "problem": None, "given": {**given, "names": []}}
        self.assertEqual((later()[0], later()[1]["dns_names"]), (3, []))
        self.assertIn("firewall office", str([entry["user"] for entry in engine.audit_read(20)]))


if __name__ == "__main__":
    unittest.main()
