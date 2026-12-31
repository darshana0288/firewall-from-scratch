import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore.auth import LOCK_SECONDS, MAX_FROM_ONE, Auth, AuthError, Ignored, Locked, totp

PASSWORD = "correct horse battery"


class AuthTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now = Path(folder.name), 1_800_000_000.0
        self.auth = Auth(self.folder, lambda: self.now)

    def otp(self, drift=0):
        return totp(self.secret, int(self.now // 30) + drift)

    def create(self):
        code = self.auth.new_setup_code()
        self.secret = self.auth.setup(code)["secret"]
        self.auth.finish_setup(code, "ana", PASSWORD, self.otp())
        self.now += 60
        return code

    def test_a_password_that_another_server_knows(self):
        asked, answers = [], {"bob": "his password at work"}

        def elsewhere(user, password):
            asked.append(user)
            if answers is None:
                raise RuntimeError("the server for logins does not answer")
            return answers.get(user) == password
        self.auth = Auth(self.folder, lambda: self.now, elsewhere)
        self.create()
        code = self.auth.invite("ana", "bob", "Operator", None, True)
        self.secret = self.auth.setup(code)["secret"]
        with self.assertRaisesRegex(AuthError, "not your password"):
            self.auth.finish_setup(code, "bob", "wrong", self.otp())
        self.auth.finish_setup(code, "bob", "his password at work", self.otp())
        self.assertNotIn("his password", (self.folder / "users.json").read_text())
        self.now += 60
        asked.clear()
        with self.assertRaisesRegex(AuthError, "Wrong user name"):
            self.auth.login("bob", "his password at work", "000000")
        self.assertEqual(asked, [])  # without the phone code nobody can lock the account there
        with self.assertRaisesRegex(AuthError, "Wrong user name"):
            self.auth.login("bob", "wrong", self.otp())
        self.assertEqual(self.auth.login("bob", "his password at work", self.otp()), "bob")
        self.assertEqual((self.auth.role("bob"), [u["outside"] for u in self.auth.users()]), ("Operator", [False, True]))
        self.now += 60
        answers = None
        with self.assertRaisesRegex(AuthError, "does not answer"):
            self.auth.login("bob", "his password at work", self.otp())
        self.secret = json.loads((self.folder / "users.json").read_text())["users"]["bob"]["secret"]
        code = self.auth.invite("ana", "bob", "Operator")  # a new phone; the password stays there
        self.assertTrue(self.auth.setup(code)["outside"])
        with self.assertRaisesRegex(AuthError, "no server"):
            Auth(self.folder, lambda: self.now).login("bob", "his password at work", self.otp())

    def test_totp_matches_the_standard(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238, appendix B
        for seconds, code in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
            self.assertEqual(totp(secret, seconds // 30), code)

    def test_login(self):
        self.create()
        self.assertEqual(self.auth.login("ana", PASSWORD, self.otp()), "ana")

    def test_every_part_is_needed(self):
        self.create()
        good = self.otp()
        wrong = f"{(int(good) + 1) % 1000000:06d}"
        for user, password, otp in (("bob", PASSWORD, good), ("ana", "wrong", good), ("ana", PASSWORD, wrong), ("ana", PASSWORD, None)):
            with self.subTest(user=user, password=password, otp=otp), self.assertRaisesRegex(AuthError, "Wrong user name"):
                self.auth.login(user, password, otp)

    def test_strange_input_is_only_a_failed_login(self):
        self.create()
        for values in ((None, None, None), (5, [], {}), ("é", "é", "é")):
            with self.subTest(values=values), self.assertRaises(AuthError):
                self.auth.login(*values)

    def test_a_phone_code_works_once_and_not_when_old(self):
        self.create()
        code = self.otp()
        self.auth.login("ana", PASSWORD, code)
        with self.assertRaises(AuthError):
            self.auth.login("ana", PASSWORD, code)
        self.now += 300
        with self.assertRaises(AuthError):
            self.auth.login("ana", PASSWORD, self.otp(-2))
        self.auth.login("ana", PASSWORD, self.otp(-1))

    def lock(self):
        for _ in range(4):
            with self.assertRaises(AuthError):
                self.auth.login("ana", "wrong", "000000")
        with self.assertRaises(Locked):
            self.auth.login("ana", "wrong", "000000")

    def test_lockout_and_its_end(self):
        self.create()
        self.lock()
        with self.assertRaisesRegex(AuthError, "Try again in 15 minutes"):
            Auth(self.folder, lambda: self.now).login("ana", PASSWORD, self.otp())  # also after a restart
        self.now += LOCK_SECONDS
        self.auth.login("ana", PASSWORD, self.otp())

    def test_unlock_from_the_console(self):
        self.assertFalse(self.auth.unlock())
        self.create()
        self.lock()
        self.assertTrue(self.auth.unlock())
        self.auth.login("ana", PASSWORD, self.otp())

    def test_setup_code_works_once_and_expires(self):
        code = self.create()
        for bad in (code, "", None, "x"):
            with self.subTest(bad=bad), self.assertRaisesRegex(AuthError, "not valid"):
                self.auth.setup(bad)
        code = self.auth.new_setup_code()
        self.now += 25 * 3600
        with self.assertRaisesRegex(AuthError, "not valid"):
            self.auth.setup(code)["secret"]

    def test_setup_checks(self):
        code = self.auth.new_setup_code()
        self.secret = self.auth.setup(code)["secret"]
        for user, password, otp, message in (("a b", PASSWORD, self.otp(), "user name"), ("console", PASSWORD, self.otp(), "user name"),
                                             ("ana", "short", self.otp(), "12 to 128"), ("ana", PASSWORD, "", "phone code")):
            with self.subTest(message=message), self.assertRaisesRegex(AuthError, message):
                self.auth.finish_setup(code, user, password, otp)
        self.assertFalse(self.auth.has_account())

    def test_files_hold_no_password_and_are_private(self):
        self.create()
        path = self.folder / "users.json"
        self.assertNotIn(PASSWORD, path.read_text())
        self.assertTrue(json.loads(path.read_text())["users"]["ana"]["password"].startswith("$argon2id$"))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def join(self, user, role):
        code = self.auth.invite("ana", user, role)
        secret = self.auth.setup(code)["secret"]
        self.assertEqual(self.auth.finish_setup(code, "ignored", PASSWORD, totp(secret, int(self.now // 30))), user)
        self.now += 60
        return secret

    def test_the_login_from_before_roles_becomes_an_admin(self):
        self.create()
        account = json.loads((self.folder / "users.json").read_text())["users"]["ana"]
        account.pop("role")
        (self.folder / "users.json").unlink()
        (self.folder / "account.json").write_text(json.dumps({"user": "ana", **account}))
        self.assertTrue(self.auth.has_account())
        self.assertEqual(self.auth.role("ana"), "Admin")
        self.auth.login("ana", PASSWORD, self.otp())
        self.assertFalse((self.folder / "account.json").exists())
        self.assertEqual(self.auth.role("ana"), "Admin")

    def test_inviting_users(self):
        self.create()
        code = self.auth.invite("ana", "bob", "Operator")
        self.assertIsNone(self.auth.role("bob"))  # nothing until the link is used
        self.assertEqual([(u["user"], u["active"], u["invited_until"] > 0) for u in self.auth.users()], [("ana", True, False), ("bob", False, True)])
        newer = self.auth.invite("ana", "bob", "Auditor")
        with self.assertRaisesRegex(AuthError, "not valid"):
            self.auth.setup(code)
        self.auth.set_role("ana", "bob", "Operator")
        self.assertEqual(self.auth.setup(newer)["role"], "Operator")
        secret = self.join("bob", "Auditor")
        self.assertEqual(self.auth.role("bob"), "Auditor")
        self.auth.login("bob", PASSWORD, totp(secret, int(self.now // 30)))
        # A new link gives a new phone code but keeps the role, and the old login works until it is used.
        self.assertEqual(self.auth.setup(self.auth.invite("ana", "bob", "Admin"))["role"], "Auditor")
        self.now += 60
        self.auth.login("bob", PASSWORD, totp(secret, int(self.now // 30)))
        self.assertNotEqual(self.join("bob", None), secret)
        self.now += 25 * 3600
        self.assertEqual([u["user"] for u in self.auth.users()], ["ana", "bob"])
        self.assertNotIn("password", json.dumps(self.auth.users()))

    def test_a_login_can_end_on_a_day(self):
        self.create()
        day = lambda days: time.strftime("%Y-%m-%d", time.localtime(self.now + days * 86400))
        for bad in ("tomorrow", 5, day(-1)):
            with self.assertRaises(AuthError):
                self.auth.invite("ana", "bob", "Operator", bad)
        code = self.auth.invite("ana", "bob", "Operator", day(1))
        secret = self.auth.setup(code)["secret"]
        self.auth.finish_setup(code, None, PASSWORD, totp(secret, int(self.now // 30)))
        self.assertEqual((self.auth.role("bob"), self.auth.users()[1]["until"]), ("Operator", day(1)))
        self.auth.set_role("ana", "bob", "Admin", day(1))
        with self.assertRaisesRegex(AuthError, "Your own login ends"):
            self.auth.set_role("bob", "ana", "Admin", day(1))
        self.now += 2 * 86400
        self.assertIsNone(self.auth.role("bob"))  # open pages stop too
        self.assertTrue(self.auth.users()[1]["over"])
        with self.assertRaisesRegex(AuthError, "access has ended"):
            self.auth.login("bob", PASSWORD, totp(secret, int(self.now // 30)))
        with self.assertRaisesRegex(AuthError, "Only an admin"):
            self.auth.invite("bob", "eve", "Admin")
        self.auth.set_role("ana", "bob", "Auditor")  # without an end again
        self.assertEqual(self.auth.role("bob"), "Auditor")

    def test_only_admins_manage_users_and_one_always_remains(self):
        self.create()
        self.join("bob", "Operator")
        for actor in ("bob", "nobody", None):
            for work in (lambda: self.auth.invite(actor, "eve", "Admin"), lambda: self.auth.set_role(actor, "ana", "Auditor"), lambda: self.auth.remove(actor, "ana")):
                with self.assertRaisesRegex(AuthError, "Only an admin"):
                    work()
        for work in (lambda: self.auth.set_role("ana", "ana", "Auditor"), lambda: self.auth.remove("ana", "ana")):
            with self.assertRaisesRegex(AuthError, "Another admin"):
                work()
        for user, role, message in (("a b", "Admin", "user name"), ("firewall", "Admin", "user name"), ("ANA", "Admin", "other capitals"), ("eve", "Root", "Choose a role"), (None, "Admin", "user name")):
            with self.subTest(user=user), self.assertRaisesRegex(AuthError, message):
                self.auth.invite("ana", user, role)
        for work in (lambda: self.auth.set_role("ana", "eve", "Admin"), lambda: self.auth.remove("ana", "eve"), lambda: self.auth.remove("ana", None)):
            with self.assertRaisesRegex(AuthError, "no such user"):
                work()
        code = self.auth.invite("ana", "bob", None)
        self.auth.remove("ana", "bob")
        self.assertIsNone(self.auth.role("bob"))
        with self.assertRaisesRegex(AuthError, "not valid"):
            self.auth.setup(code)

    def test_too_many_failures_from_one_address(self):
        self.create()
        for n in range(MAX_FROM_ONE):
            with self.assertRaises(Locked if n == MAX_FROM_ONE - 1 else AuthError) as caught:
                self.auth.login(f"guess{n}", "wrong", "000000", "10.1.0.66")
            self.assertNotIsInstance(caught.exception, Ignored)
        with mock.patch.object(self.auth, "_login") as check, self.assertRaisesRegex(Ignored, "from 10.1.0.66. Try again in 15 minutes"):
            self.auth.login("ana", PASSWORD, self.otp(), "10.1.0.66")
        check.assert_not_called()
        self.assertEqual(self.auth.login("ana", PASSWORD, self.otp(), "10.1.0.5"), "ana")
        self.now += LOCK_SECONDS
        self.assertEqual(self.auth.login("ana", PASSWORD, self.otp(), "10.1.0.66"), "ana")
        with mock.patch("fwcore.auth.MAX_SOURCES", 3):
            for n in range(6):
                with self.assertRaises(AuthError):
                    self.auth.login("x", "wrong", "000000", f"10.1.0.{n}")
        self.assertLessEqual(len(self.auth._sources), 3)

    def test_a_lockout_is_per_user_and_does_not_tell_who_exists(self):
        self.create()
        secret = self.join("bob", "Operator")
        answers = []
        for user in ("bob", "nobody"):
            found = []
            for _ in range(7):
                with self.assertRaises(AuthError) as caught:
                    self.auth.login(user, "wrong", "000000")
                found.append(str(caught.exception))
            answers.append(found)
        self.assertEqual(answers[0], answers[1])
        self.auth.login("ana", PASSWORD, self.otp())
        with self.assertRaisesRegex(AuthError, "Too many"):
            self.auth.login("bob", PASSWORD, totp(secret, int(self.now // 30)))
        with mock.patch("fwcore.auth.MAX_STRANGERS", 3):
            for n in range(6):
                self.auth._stranger(str(n))
        self.assertLessEqual(len(self.auth._strangers), 4)


if __name__ == "__main__":
    unittest.main()
