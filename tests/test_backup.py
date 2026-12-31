"""Locked backups: only the passphrase opens them, and they leave after every change."""
import json
import tempfile
import unittest
from pathlib import Path

from fwcore import backup, reporter
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

PASS, LOGIN = "s" + "1" * 24, "s" + "2" * 24
FOLDER = {"passphrase": PASS, "url": "https://192.168.50.20:5006/backup/", "user": "fw", "secret": LOGIN}
MAIL = {"name": "me", "kind": "email", "to": "dana@gmail.com", "server": "smtp.gmail.com", "user": "dana@gmail.com", "secret": LOGIN}


class BackupTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_only_the_passphrase_opens_it(self):
        text = backup.seal('{"a": "geheim"}', "correct horse", 7, 1000)
        self.assertNotIn("geheim", text)
        self.assertEqual(backup.unseal(text, "correct horse"), '{"a": "geheim"}')
        self.assertNotEqual(backup.seal("x", "correct horse", 7, 1000), backup.seal("x", "correct horse", 7, 1000))
        other = json.loads(text)
        for bad, message in ((text.replace('"version": 7', '"version": 8'), "damaged"), (json.dumps({**other, "salt": "AAAA"}), "not right"), ("{}", "not a locked backup"), ("[1]", "not a locked backup"), (json.dumps({**other, "data": "?"}), "not a locked backup"),
                             (json.dumps({**other, "nonce": ""}), "not a locked backup")):
            with self.subTest(bad[:40]), self.assertRaisesRegex(backup.BackupError, message):
                backup.unseal(bad, "correct horse")
        with self.assertRaisesRegex(backup.BackupError, "passphrase is not right"):
            backup.unseal(text, "wrong horse")

    def test_what_is_refused(self):
        for change, message in (({"passphrase": None}, "choose a passphrase"), ({"passphrase": "x"}, "type the password again"), ({"url": "ftp://a"}, "full address"), ({"notice": "me"}, "not an email notification"), ({"url": ""}, "full address")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, message):
                parse(lab(auto_backup={**FOLDER, **change}))
        with self.assertRaisesRegex(ConfigError, "one way"):
            parse(lab(notices=[MAIL], auto_backup={**FOLDER, "notice": "me"}))

    def test_the_engine_locks_every_version(self):
        kernel, now = FakeKernel(), [100.0]
        engine = Engine(Store(self.folder), kernel, lambda: now[0])
        engine.follow_backup()
        self.assertEqual((kernel.backup, engine.follow_backup()), (None, None))
        token = engine.apply(json.dumps(lab(auto_backup=FOLDER)), 600)["token"]
        engine.follow_backup()
        self.assertIsNone(kernel.backup)  # not confirmed
        now[0] = 200.0
        engine.tick()  # the addresses are set now
        now[0] = 202.0
        engine.confirm(token, 201)
        self.assertEqual(engine.follow_backup(), 5)
        inside = json.loads(backup.unseal(kernel.backup, "correct horse"))
        self.assertEqual((inside["firewall_backup"], inside["config"]["auto_backup"]), (1, FOLDER))
        first = kernel.backup
        engine.follow_backup()
        self.assertEqual(kernel.backup, first)
        token = engine.apply(json.dumps(lab()), 600)["token"]
        now[0] = 300.0
        engine.tick()
        now[0] = 302.0
        engine.confirm(token, 301)
        engine.follow_backup()
        self.assertIsNone(kernel.backup)

    def sender(self, chosen, notices=(), fail=()):
        self.sent, self.status = [], {}
        for name in (LOGIN, PASS):
            (self.folder / name).write_text("pw")

        def upload(entry, secret, name, data):
            if fail:
                raise ValueError(fail.pop())
            self.sent.append((entry["url"], secret, name, data))

        def mail(entry, secret, subject, text, file):
            self.sent.append((entry["to"], secret, *file))
        used = parse(lab(notices=list(notices), auto_backup=chosen))
        written = json.loads(reporter.render(used)["report.json"])
        return reporter.Backups(written["backup"], written["notices"], self.status, self.folder, self.folder, self.folder, upload, mail, "fw 1")

    def test_it_is_sent_once_per_version(self):
        fail = ["no answer"]
        sender = self.sender(FOLDER, fail=fail)
        sender.once(1000)
        self.assertEqual(self.status, {})  # there is none yet
        (self.folder / backup.BACKUP_FILE).write_text(backup.seal("{}", "p", 7, 86400 * 365))
        sender.once(1000)
        self.assertEqual((self.sent, self.status["automatic backup"]["ok"]), ([], False))
        sender.once(1100)  # not again at once
        self.assertEqual(self.sent, [])
        for now in (2000, 2100, 9000):
            sender.once(now)
        self.assertEqual([s[:3] for s in self.sent], [(FOLDER["url"], "pw", "firewall-fw-1-1971-01-01-v7.fwbackup")])
        self.assertTrue(self.status["automatic backup"]["ok"])
        again = self.sender(FOLDER)
        again.once(9100)
        self.assertEqual((self.sent, self.status["automatic backup"]["time"]), ([], 2000))
        again.forget()
        again.once(9200)
        self.assertEqual(len(self.sent), 1)
        (self.folder / backup.BACKUP_FILE).write_text(backup.seal("{}", "p", 8, 86400 * 366))
        again.once(9999999)
        self.assertEqual(len(self.sent), 2)

    def test_by_email(self):
        sender = self.sender({"passphrase": PASS, "notice": "me"}, [MAIL])
        (self.folder / backup.BACKUP_FILE).write_text(backup.seal("{}", "p", 7, 1000))
        sender.once(1000)
        self.assertEqual(self.sent[0][:2], ("dana@gmail.com", "pw"))
        self.assertTrue(self.sent[0][2].endswith("v7.fwbackup"))


if __name__ == "__main__":
    unittest.main()
