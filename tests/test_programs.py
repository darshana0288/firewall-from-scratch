"""Older versions of the firewall itself: which ones there are, and the way back to one of them."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from fwcore import __version__, programs
from fwcore.engine import Engine
from fwcore.store import State, Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

WHO = {"user": "anna", "source": "10.0.0.2"}


class ProgramsTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.kept = self.folder / "programs"
        self.kept.mkdir()
        self.store = Store(self.folder / "state")
        self.old, self.new = json.dumps(lab()), json.dumps(lab(dns_servers=["9.9.9.9"]))
        self.store.set_state(State(confirmed=self.store.add(self.new), previous=None))
        self.kernel, self.ran, self.notes, self.fails = FakeKernel(), [], [], ()
        self.engine = Engine(self.store, self.kernel)
        for number, version in enumerate(("1.3.0", "1.4.0~rc5", __version__)):
            (self.kept / f"{version}.deb").write_text("package")
            (self.kept / f"{version}.settings").write_text(self.old)
            os.utime(self.kept / f"{version}.deb", (1000 + number, 1000 + number))

    def run_it(self, *command):
        self.ran.append(" ".join(command).replace(str(self.folder), ""))
        if any(word in self.ran[-1] for word in self.fails):
            self.fails = ()
            raise programs.ProgramError("it broke")

    def go_back(self, version="1.4.0~rc5", answers=True):
        programs.go_back(version, WHO, self.engine, self.store, lambda *note: self.notes.append(note), self.kept, self.run_it, lambda: answers)

    def in_use(self):
        return json.loads(self.store.read(self.store.state().confirmed))

    def test_which_ones_there_are(self):
        (self.kept / "-evil.deb").write_text("")
        self.assertEqual([p["version"] for p in programs.kept(self.kept)], ["1.4.0~rc5", "1.3.0"])
        self.assertEqual(programs.kept(self.folder / "nothing"), [])

    def test_it_comes_back_with_its_settings(self):
        self.go_back()
        self.assertEqual(self.in_use(), json.loads(self.old))
        self.assertEqual(self.store.state().previous, 1)
        self.assertEqual(self.ran, [f"/bin/sh {programs.KEEPER} keep {__version__}", "dpkg -i /programs/1.4.0~rc5.deb", "/usr/sbin/fwctl preview /state/2.json", "/usr/sbin/fwctl recover", "/usr/sbin/fwctl status"])
        self.assertIsNotNone(self.kernel.script)  # what only the new program knows is switched off before it goes
        self.assertIsNone(programs.problem(self.kept))
        self.assertEqual(self.notes[-1], ("program", WHO, "1.4.0~rc5 is in use"))

    def test_the_present_one_comes_back_if_the_older_one_fails(self):
        for fails, answers in (("preview", True), ("rc5.deb", True), ("none", False)):
            with self.subTest(fails), self.assertRaisesRegex(programs.ProgramError, "did not work here"):
                self.ran, self.fails = [], (fails,)
                self.go_back(answers=answers)
            self.assertEqual(self.ran[-2:], [f"dpkg -i /programs/{__version__}.deb", "/usr/sbin/fwctl recover"])
            self.assertEqual(self.store.state(), State(confirmed=1))
            self.assertEqual(self.in_use(), json.loads(self.new))
            self.assertEqual(programs.problem(self.kept)["version"], "1.4.0~rc5")

    def test_nothing_happens_without_a_way_back_or_while_a_change_waits(self):
        (self.kept / f"{__version__}.deb").unlink()
        with self.assertRaisesRegex(programs.ProgramError, "no way back"):
            self.go_back()
        self.store.set_state(State(confirmed=1, pending=2))
        with self.assertRaisesRegex(programs.ProgramError, "waiting"):
            self.go_back()
        with self.assertRaisesRegex(programs.ProgramError, "not kept"):
            self.go_back("../../etc/1")
        self.assertFalse([line for line in self.ran if "dpkg -i" in line])

    def test_the_wish_of_the_page_counts_once(self):
        with self.assertRaisesRegex(programs.ProgramError, "not kept"):
            programs.ask_for("9.9.9", WHO, self.kept)
        programs.ask_for("1.3.0", WHO, self.kept)
        self.assertEqual(programs.wanted(self.kept), {"version": "1.3.0", "who": WHO})
        with self.assertRaises(programs.ProgramError):
            programs.wanted(self.kept)
