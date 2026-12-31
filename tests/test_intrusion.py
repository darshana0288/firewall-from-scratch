"""Intrusion protection: the settings, the rules it uses, and what it writes down."""
import io
import json
import os
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from fwcore import intrusion, reporter
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

EVIL = 'alert http $HOME_NET any -> any any (msg:"Evil"; http.uri; content:"evil"; sid:100; metadata: signature_severity Major;)'
MILD = 'alert dns $HOME_NET any -> any any (msg:"Mild"; dns.query; content:"mild"; sid:200; metadata: signature_severity Informational;)'


def archive(**files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo(f"rules/{name.replace('__', '-')}.rules")
            info.size = len(text)
            tar.addfile(info, io.BytesIO(text.encode()))
    return data.getvalue()


def seen(sid=100, source="10.1.0.5", target="9.9.9.9", action="allowed", when="2026-12-31T08:00:00.000000-0500", severity=1):
    return json.dumps({"timestamp": when, "event_type": "alert", "src_ip": source, "src_port": 5000, "dest_ip": target, "dest_port": 80, "proto": "TCP", "alert": {"action": action, "signature_id": sid, "signature": "Evil", "category": "Malware", "severity": severity}})


class IntrusionTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_what_is_refused(self):
        for item, message in (({"networks": []}, "at least one network"), ({"networks": ["wan0"]}, "not one of your"), ({"networks": ["lan0"], "groups": []}, "to look for"), ({"networks": ["lan0"], "groups": ["x"]}, "x"),
                              ({"networks": ["lan0"], "block": 1}, "block"), ({"networks": ["lan0"], "ignore": [{"sid": True, "name": "a"}]}, "no number"), ({"networks": ["lan0"], "ignore": [{"sid": 1, "name": "a\nb"}]}, "ignored")):
            with self.subTest(item), self.assertRaisesRegex(ConfigError, message):
                parse(lab(intrusion=item))

    def test_the_way_through_suricata(self):
        script = compile_config(parse(lab(intrusion={"networks": ["lan0"]})))
        for way in ("iifname", "oifname"):
            self.assertIn(f'{way} {{ "lan0" }} ct bytes < 2000000 counter queue flags bypass to 10', script)
        self.assertIn("ct original proto-dst 53 counter queue flags bypass to 10", script)
        self.assertNotIn("queue", compile_config(parse(lab())))
        self.assertEqual(intrusion.render(parse(lab())), {})

    def test_the_rules_that_are_used(self):
        data = archive(emerging__malware=f"# a comment\n{EVIL}\n#{EVIL}\n{MILD}\n", drop='alert ip [1.2.3.0/24] any -> $HOME_NET any (msg:"Drop"; sid:300;)\n', emerging__games=EVIL.replace("100", "400"))
        chosen = {"home": [], "block": False, "groups": ["malware", "addresses"], "ignore": []}
        text, number = intrusion.rules(data, chosen)
        self.assertEqual((number, text.count("alert "), "sid:400" in text), (3, 3, False))
        text, _ = intrusion.rules(data, {**chosen, "block": True, "ignore": [200]})
        self.assertEqual([line.split()[0] for line in text.splitlines()], ["drop", "drop"])
        with self.assertRaisesRegex(ValueError, "no rules"):
            intrusion.rules(archive(other="x"), chosen)

    def test_a_failed_download_keeps_the_old_rules(self):
        clock, answers = [time.time()], [OSError("no internet"), archive(emerging__malware=EVIL), b"<html>", archive(emerging__malware=EVIL + "\n" + MILD)]

        def fetch(_):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        watcher = intrusion.Watcher({"home": [], "block": False, "groups": ["malware"], "ignore": []}, self.folder, self.folder, fetch, lambda: clock[0])

        def later(seconds):
            clock[0] += seconds
            new = watcher.update()
            if (self.folder / "rules.tar.gz").exists() and new:
                os.utime(self.folder / "rules.tar.gz", (clock[0], clock[0]))
            return new, watcher.status["rules"], bool(watcher.status["problem"])
        self.assertEqual(later(0), (False, 0, True))
        self.assertEqual(later(60), (False, 0, True))  # not again right away
        self.assertEqual(later(intrusion.RETRY), (True, 1, False))
        self.assertEqual(later(3600), (False, 1, False))
        self.assertEqual(later(intrusion.EVERY + 10), (False, 1, True))
        self.assertEqual(later(intrusion.RETRY + 10), (True, 2, False))
        self.assertEqual(answers, [])

    def test_what_was_found(self):
        file = self.folder / "events.json"
        events = intrusion.Events(file, ["10.1.0.0/24"])
        for line in (seen(), seen(), seen(sid=101, source="9.9.9.9", target="10.1.0.6"), seen(action="blocked"), "{}", "x", '{"alert": 1}'):
            events.add(line)
        now = time.time()
        events.save(max(now, 1798722000))
        found = json.loads(file.read_text())
        self.assertEqual([(e["sid"], e["device"], e["other"], e["action"], e["times"], e["outgoing"]) for e in found],
                         [(100, "10.1.0.5", "9.9.9.9", "blocked", 1, True), (101, "10.1.0.6", "9.9.9.9", "seen", 1, False), (100, "10.1.0.5", "9.9.9.9", "seen", 2, True)])
        again = intrusion.Events(file, ["10.1.0.0/24"])
        again.add(seen())
        again.save(max(now, 1798722000))
        self.assertEqual((json.loads(file.read_text())[0]["times"], len(json.loads(file.read_text()))), (3, 3))

    def test_the_log_of_suricata_starts_again_when_it_is_long(self):
        watcher = intrusion.Watcher({"home": ["10.1.0.0/24"], "block": False, "groups": ["malware"], "ignore": []}, self.folder, self.folder)
        log = self.folder / "alerts.json"
        log.write_text(seen() + "\n" + seen()[:20])
        watcher.read()
        with open(log, "a") as file:
            file.write(seen()[20:] + "\n")
        watcher.read()
        watcher.read()
        watcher.events.save(1798722000)
        self.assertEqual(json.loads((self.folder / "events.json").read_text())[0]["times"], 2)

    def test_the_owner_hears_about_it_once(self):
        events = intrusion.Events(self.folder / "events.json", ["10.1.0.0/24"])
        sent, entry = [], {"name": "me", "kind": "email", "secret": "x", "events": ["attack"]}
        notices = reporter.Notices([entry], {}, self.folder, self.folder / "m.db", lambda e, s, text: sent.append(text), "fw", self.folder)
        notices._attack = 0
        events.add(seen())
        events.add(seen(sid=5, severity=3))
        events.save(1798722000)
        notices.once(1798722000)
        notices.once(1798722100)
        self.assertEqual(len(sent), 1)
        self.assertIn("Seen: Evil. Device 10.1.0.5, other side 9.9.9.9.", sent[0])
        self.assertEqual(sent[0].count("\n"), 0)


if __name__ == "__main__":
    unittest.main()
