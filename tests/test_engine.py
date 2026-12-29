import json
import tempfile
import unittest

from fwcore.engine import ApplyError, Engine
from fwcore.helper import answer
from fwcore.kernel import EMERGENCY, KernelError
from fwcore.model import ConfigError
from fwcore.store import KEEP, State, Store
from tests.test_model import lab

A, B, C = (json.dumps(lab(management={"tcp_ports": [port]})) for port in (1001, 1002, 1003))


class FakeKernel:
    def __init__(self):
        self.script, self.forwarding, self.ended, self.refuse = None, None, 0, ()

    def check(self, script):
        if "check" in self.refuse:
            raise KernelError("refused")

    def load(self, script):
        if any(text in script for text in self.refuse):
            raise KernelError("refused")
        self.script = script

    def remove(self):
        self.script = None

    def set_forwarding(self, on):
        self.forwarding = on

    def end_connections(self):
        self.ended += 1

    def warnings(self, interfaces):
        return []

    def running(self, port):
        return self.script is not None and f"dport {{ {port} }}" in self.script


class EngineTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store, self.kernel, self.now = Store(folder.name), FakeKernel(), 100.0
        self.engine = self.restarted()

    def restarted(self):
        return Engine(self.store, self.kernel, lambda: self.now)

    def keep(self, text):
        token = self.engine.apply(text)["token"]
        self.now += 5
        return self.engine.confirm(token, self.now - 1)["version"]

    def test_confirmed_version_stays(self):
        self.keep(A)
        self.now += 1000
        self.assertIsNone(self.engine.tick())
        self.assertTrue(self.kernel.running(1001) and self.kernel.forwarding)

    def test_no_confirm_brings_the_old_version_back(self):
        self.keep(A)
        ended = self.kernel.ended
        self.engine.apply(B)
        self.now += 89
        self.assertEqual(self.engine.tick(), 1)
        self.assertTrue(self.kernel.running(1002))
        self.now += 1
        self.engine.tick()
        self.assertTrue(self.kernel.running(1001))
        self.assertEqual((self.kernel.ended, self.engine.status()["pending"]), (ended + 1, None))

    def test_first_apply_rolls_back_to_no_rules(self):
        self.engine.apply(A)
        self.now += 90
        self.engine.tick()
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (None, False))

    def test_confirm_over_an_old_connection_is_refused(self):
        token = self.engine.apply(A)["token"]
        self.now += 5
        for opened_at in (99.0, 100.0, 9999.0, float("nan"), float("inf")):
            with self.subTest(opened_at=opened_at), self.assertRaisesRegex(ApplyError, "new connection"):
                self.engine.confirm(token, opened_at)
        self.assertEqual(self.engine.confirm(token, 100.1), {"version": 1})

    def test_wrong_late_and_repeated_tokens_are_refused(self):
        token = self.engine.apply(A)["token"]
        self.now += 5
        for bad in ("", "x", "é", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ApplyError):
                self.engine.confirm(bad, 104)
        self.now += 100
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, 104)
        self.assertIsNone(self.kernel.script)
        token = self.engine.apply(A)["token"]
        self.now += 5
        self.engine.confirm(token, self.now)
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, self.now)

    def test_restart_while_pending_rolls_back(self):
        self.keep(A)
        self.engine.apply(B)
        self.restarted().start()
        self.assertTrue(self.kernel.running(1001))
        self.assertIsNone(self.store.state().pending)

    def test_stop_while_pending_rolls_back(self):
        self.engine.apply(A)
        self.engine.stop()
        self.assertIsNone(self.kernel.script)

    def test_boot_loads_only_the_confirmed_version(self):
        self.keep(A)
        self.engine.apply(B)
        self.kernel = FakeKernel()
        self.restarted().boot()
        self.assertTrue(self.kernel.running(1001) and self.kernel.forwarding)
        self.assertIsNone(self.store.state().pending)

    def test_boot_blocks_everything_when_the_version_does_not_load(self):
        self.keep(A)
        path = self.store.directory
        for name, text in [("1.json", "{broken"), ("1.json", b"\xff"), ("state.json", "[]")]:
            with self.subTest(name=name, text=text):
                (path / name).write_bytes(text if isinstance(text, bytes) else text.encode())
                self.kernel = FakeKernel()
                with self.assertLogs("fwcore", "ERROR"), self.assertRaises(Exception):
                    self.restarted().boot()
                self.assertEqual((self.kernel.script, self.kernel.forwarding), (EMERGENCY, False))

    def test_refused_rules_change_nothing(self):
        self.keep(A)
        ended = self.kernel.ended
        self.kernel.refuse = ("check",)
        with self.assertRaises(KernelError):
            self.engine.apply(B)
        with self.assertRaises(ConfigError):
            self.engine.apply("{}")
        self.assertEqual(self.store.state(), State(confirmed=1))
        self.assertEqual((self.kernel.ended, self.store.versions()), (ended, [1]))

    def test_rules_that_pass_the_check_but_do_not_load_are_undone(self):
        self.keep(A)
        self.kernel.refuse = ("1002",)
        with self.assertRaises(KernelError):
            self.engine.apply(B)
        self.assertTrue(self.kernel.running(1001))
        self.assertIsNone(self.store.state().pending)

    def test_failed_rollback_blocks_everything(self):
        self.keep(A)
        self.engine.apply(B)
        self.kernel.refuse = ("1001",)
        with self.assertLogs("fwcore", "ERROR"):
            self.engine.cancel()
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (EMERGENCY, False))

    def test_only_one_change_at_a_time(self):
        self.engine.apply(A)
        with self.assertRaisesRegex(ApplyError, "still waiting"):
            self.engine.apply(B)

    def test_restore_goes_through_safe_apply(self):
        with self.assertRaisesRegex(ApplyError, "no previous"):
            self.engine.restore(None)
        self.keep(A)
        self.keep(B)
        self.assertEqual(self.engine.restore(None)["version"], 3)
        self.assertTrue(self.kernel.running(1001))
        self.now += 90
        self.engine.tick()
        self.assertTrue(self.kernel.running(1002))
        with self.assertRaisesRegex(ApplyError, "does not exist"):
            self.engine.restore(99)

    def test_recovery_beside_a_running_service(self):
        self.keep(A)
        token = self.engine.apply(B)["token"]
        self.now += 5
        self.assertEqual(self.restarted().recover(), {"version": 1})
        self.assertTrue(self.kernel.running(1001))
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, self.now)
        self.restarted().recover(disable=True)
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (None, False))
        self.assertEqual(self.store.state(), State(previous=1))

    def test_disable_works_with_a_damaged_state_file(self):
        self.keep(A)
        (self.store.directory / "state.json").write_text("{broken")
        self.engine.recover(disable=True)
        self.assertIsNone(self.kernel.script)

    def test_time_limit(self):
        for seconds in (0, 9, 601, True, 10.5, "90", None):
            with self.subTest(seconds=seconds), self.assertRaises(ApplyError):
                self.engine.apply(A, seconds)

    def test_old_versions_are_removed_but_never_the_active_one(self):
        self.keep(A)
        for _ in range(KEEP + 5):
            self.engine.apply(B)
            self.engine.cancel()
        self.assertEqual(len(self.store.versions()), KEEP + 1)
        self.assertIn(1, self.store.versions())

    def test_web_app_may_only_read_status_and_confirm(self):
        def ask(uid, **request):
            return answer(self.engine, uid, json.dumps(request).encode())

        for action in ("apply", "cancel", "restore"):
            self.assertEqual(ask(33, do=action), {"error": "not allowed"})
        self.assertNotIn("token", str(ask(33, do="status")))
        self.assertIn("ok", ask(0, do="apply", text=A))
        self.assertIn("does not belong", ask(33, do="confirm", token="x", opened_at=1)["error"])
        for action in ("start", "stop", "recover", "boot", "_roll_back", "nope"):
            self.assertEqual(ask(0, do=action), {"error": "unknown request"})
        for line in (b"", b"{", b"[]", b"\xff", b'{"do": 5}', b'{"do": "apply"}'):
            self.assertIn("error", answer(self.engine, 0, line))


if __name__ == "__main__":
    unittest.main()
