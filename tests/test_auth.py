import json
import tempfile
import unittest
from pathlib import Path

from fwcore.auth import LOCK_SECONDS, Auth, AuthError, Locked, totp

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
        self.secret = self.auth.setup_secret(code)
        self.auth.finish_setup(code, "ana", PASSWORD, self.otp())
        self.now += 60
        return code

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
                self.auth.setup_secret(bad)
        code = self.auth.new_setup_code()
        self.now += 25 * 3600
        with self.assertRaisesRegex(AuthError, "not valid"):
            self.auth.setup_secret(code)

    def test_setup_checks(self):
        code = self.auth.new_setup_code()
        self.secret = self.auth.setup_secret(code)
        for user, password, otp, message in (("a b", PASSWORD, self.otp(), "user name"), ("console", PASSWORD, self.otp(), "user name"),
                                             ("ana", "short", self.otp(), "12 to 128"), ("ana", PASSWORD, "", "phone code")):
            with self.subTest(message=message), self.assertRaisesRegex(AuthError, message):
                self.auth.finish_setup(code, user, password, otp)
        self.assertFalse(self.auth.has_account())

    def test_files_hold_no_password_and_are_private(self):
        self.create()
        path = self.folder / "account.json"
        self.assertNotIn(PASSWORD, path.read_text())
        self.assertTrue(json.loads(path.read_text())["password"].startswith("$argon2id$"))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
