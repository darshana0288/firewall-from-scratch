"""Updates from the web page: what a file must be, what is installed, and what happens when it does not work."""
import base64
import gzip
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fwcore import __version__, updates
from fwcore.engine import ApplyError, Engine
from fwcore.programs import ProgramError
from fwcore.store import State, Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

WHO = {"user": "anna", "source": "10.0.0.2"}
PACKAGE = b"!<arch>\nthe new one"
LIST = """Reading package lists...
Inst libc6 [2.41-12] (2.41-13 Debian-Security:13/stable-security [amd64]) []
Inst fwcore [1.0] (9.0 somewhere [all])
Inst linux-image-6.12.90 (6.12.90-1 Debian:13.3/stable [amd64])
Inst bash [5.2.1] (5.2.2 Ubuntu:24.04/noble-updates [amd64])
Conf libc6 (2.41-13 Debian-Security:13/stable-security [amd64])
"""


def archive(package=PACKAGE, sums=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in (("fwcore-9/fwcore_9.0_all.deb", package), ("fwcore-9/SHA256SUMS", (sums or hashlib.sha256(package).hexdigest() + "  ./fwcore_9.0_all.deb").encode())):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return gzip.compress(out.getvalue())


class UpdatesTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder, self.kept = self.base / "updates", self.base / "programs"
        self.kept.mkdir()
        self.store, self.notes, self.ran = Store(self.base / "state"), [], []
        self.name, self.version, self.fails, self.lists, self.installed = "fwcore", "9.0", (), [LIST, ""], __version__
        self.store.set_state(State(confirmed=self.store.add(json.dumps(lab())), previous=None))
        self.enterContext(mock.patch.object(updates, "SOURCE", (self.base / "nowhere").as_uri() + "/"))  # never the real one

    def run_it(self, *command, seconds=0):
        line = " ".join(command).replace(str(self.base), "")
        self.ran.append(line)
        for word in self.fails:
            if word in line:
                raise ProgramError("it broke")
        if command[:2] == ("dpkg-deb", "-f"):
            return (self.name if command[3] == "Package" else self.version) + "\n"
        if "--compare-versions" in line and (self.version < "1.4" or command[2] == __version__):
            raise ProgramError("")
        if "programs/" in line and "dpkg -i" in line:
            self.installed = __version__
        if " install " in line:
            self.installed = self.version
        if command[1:] == (updates.programs.KEEPER, "keep", __version__):
            (self.kept / f"{__version__}.deb").write_text("old")
        if command[0] == "dpkg-query":
            return f"{self.installed} installed"
        return self.lists.pop(0) if "-s upgrade" in line else ""

    def take(self, data):
        return updates.take(base64.b64encode(data).decode(), self.folder, self.run_it)

    def work(self, what, sha256=None, answers=True):
        updates.ask_for(what, WHO, sha256, self.folder)
        return updates.work(self.store, lambda *note: self.notes.append(note), self.folder, self.run_it, lambda _: None, self.kept, lambda: answers)

    def state(self):
        return json.loads((self.folder / "state.json").read_text())

    def test_a_file_is_looked_at_and_kept(self):
        for data in (PACKAGE, archive()):
            found = self.take(data)
            self.assertEqual(found, {"version": "9.0", "sha256": hashlib.sha256(PACKAGE).hexdigest(), "size": len(PACKAGE)})
            self.assertEqual((self.folder / "new.deb").read_bytes(), PACKAGE)
        self.assertEqual(self.folder.stat().st_mode & 0o777, 0o700)

    def test_other_files_are_refused(self):
        for data, why in ((b"MZ hello", "not a file of the firewall"), (archive(sums="0" * 64), "checksum is wrong"), (archive()[:60], "damaged"), (gzip.compress(b"x" * 2000), "damaged|no package"),
                          (gzip.compress(bytes(3 * updates.MAX_FILE)), "no package|damaged")):
            with self.subTest(why), self.assertRaisesRegex(ProgramError, why):
                self.take(data)
        with self.assertRaisesRegex(ProgramError, "damaged"):
            updates.take("%%%", self.folder, self.run_it)
        with self.assertRaisesRegex(ProgramError, "too large"):
            updates.take("A" * (updates.MAX_UPLOAD + 1), self.folder, self.run_it)
        for name, version, why in (("bash", "9.0", "not a package of the firewall"), ("fwcore", "9 0;reboot", "not a package"), ("fwcore", __version__, "in use already"), ("fwcore", "1.0.0", "older than")):
            self.name, self.version = name, version
            with self.subTest(why), self.assertRaisesRegex(ProgramError, why):
                self.take(PACKAGE)
            self.assertFalse((self.folder / "new.deb").exists())
            self.assertFalse((self.folder / "staged.json").exists())

    def test_a_new_version_is_installed(self):
        found = self.take(archive())
        self.assertEqual(self.work("firewall", found["sha256"]), "Version 9.0 is in use")
        self.assertTrue(any(line.endswith("install /updates/new.deb") for line in self.ran))
        self.assertIn("/usr/sbin/fwctl preview /state/1.json", self.ran)
        self.assertFalse(any("dpkg -i" in line for line in self.ran))
        self.assertTrue(self.state()["result"]["ok"])
        self.assertIsNone(self.state()["running"])
        self.assertFalse((self.folder / "new.deb").exists())
        self.assertEqual(self.notes[-1], ("update", WHO, "Version 9.0 is in use"))

    def test_the_present_version_comes_back_if_the_new_one_fails(self):
        for fails, answers in ((("preview",), True), ((), False)):
            with self.subTest(fails):
                self.fails, self.ran = (), []
                found = self.take(PACKAGE)
                self.fails = fails
                with self.assertRaisesRegex(ProgramError, f"{__version__} is in use"):
                    self.work("firewall", found["sha256"], answers)
                self.assertEqual(self.ran[-1], f"dpkg -i /programs/{__version__}.deb")
                self.assertFalse(self.state()["result"]["ok"])

    def test_it_works_without_the_servers_of_the_system(self):
        found = self.take(PACKAGE)
        self.fails = ("apt-get update",)
        self.work("firewall", found["sha256"])

    def test_nothing_is_installed_that_nobody_saw(self):
        found = self.take(PACKAGE)
        with self.assertRaisesRegex(ProgramError, "changed meanwhile"):
            updates.ask_for("firewall", WHO, "0" * 64, self.folder)
        updates.ask_for("firewall", WHO, found["sha256"], self.folder)
        (self.folder / "new.deb").write_bytes(b"another")
        with self.assertRaisesRegex(ProgramError, "changed meanwhile"):
            updates.work(self.store, lambda *_: None, self.folder, self.run_it, lambda _: None, self.kept)
        self.store.set_state(State(confirmed=1, pending=2))
        found = self.take(PACKAGE)
        with self.assertRaisesRegex(ProgramError, "waiting"):
            self.work("firewall", found["sha256"])
        self.assertFalse([line for line in self.ran if " install " in line])

    def test_what_the_system_has(self):
        self.work("check")
        self.assertEqual([(p["name"], p["old"], p["security"]) for p in self.state()["packages"]], [("libc6", "2.41-12", True), ("bash", "5.2.1", False), ("linux-image-6.12.90", None, False)])
        self.assertEqual(self.notes, [])
        with self.assertRaisesRegex(ProgramError, "nobody asked"):
            updates.wanted(self.folder)

    def test_the_system_is_updated_and_the_firewall_is_not(self):
        self.assertEqual(self.work("system"), "3 packages were updated")
        hold, upgrade, free = (next(n for n, line in enumerate(self.ran) if word in line) for word in ("mark hold fwcore", "-y", "mark unhold fwcore"))
        self.assertTrue(hold < upgrade < free)
        self.assertEqual(self.state()["packages"], [])
        boot = self.base / "boot_id"
        boot.write_text(updates.BOOT_ID.read_text())
        self.assertTrue(updates.restart_needed(self.folder, self.base / "no", boot, self.base))
        boot.write_text("after the restart\n")
        self.assertFalse(updates.restart_needed(self.folder, self.base / "no", boot, self.base))
        (self.base / "vmlinuz").symlink_to("boot/vmlinuz-99.9")
        self.assertTrue(updates.restart_needed(self.folder, self.base / "no", boot, self.base))

    def test_a_failure_is_said(self):
        self.fails = ("-y",)
        with self.assertRaises(ProgramError):
            self.work("system")
        self.assertEqual((self.state()["result"]["ok"], self.state()["running"]), (False, None))
        self.assertIn("apt-mark unhold fwcore", self.ran)


    def publish(self, **other):
        """What the project offers: a list and a file."""
        source = self.base / "source"
        source.mkdir(exist_ok=True)
        data = archive()
        (source / "fwcore-9.0.tar.gz").write_bytes(data)
        offer = {"version": "9.0", "file": "fwcore-9.0.tar.gz", "sha256": hashlib.sha256(data).hexdigest(), **other}
        (source / "latest.json").write_text(json.dumps(offer))
        self.enterContext(mock.patch.object(updates, "SOURCE", source.as_uri() + "/"))
        return offer

    def test_a_new_version_is_found_and_fetched(self):
        offer = self.publish()
        self.work("check")
        self.assertEqual(self.state()["offer"], offer)
        self.assertEqual(updates.show(self.folder)["offer"], offer)
        self.assertEqual(self.work("firewall", offer["sha256"]), "Version 9.0 is in use")
        self.assertIsNone(self.state()["offer"])

    def test_an_offer_that_is_gone_makes_room_for_the_newer_one(self):
        """What a firewall offered since yesterday was no longer on GitHub, and the page kept offering it."""
        old = self.publish()
        self.work("check")
        (self.base / "source" / "fwcore-9.0.tar.gz").unlink()
        with self.assertRaisesRegex(ProgramError, "could not be downloaded"):
            self.work("firewall", old["sha256"])
        self.assertEqual(self.state()["offer"], old)
        new = {"version": "9.1", "file": "fwcore-9.1.tar.gz", "sha256": "1" * 64}
        (self.base / "source" / "latest.json").write_text(json.dumps(new))
        with self.assertRaisesRegex(ProgramError, "Version 9.1 is there now"):
            self.work("firewall", old["sha256"])
        self.assertEqual(self.state()["offer"], new)
        self.assertFalse([line for line in self.ran if " install " in line])

    def test_an_older_or_strange_offer_is_not_shown(self):
        for other, problem in (({"version": __version__}, None), ({"version": "1.0"}, None), ({"file": "../../etc/passwd"}, "not a list"), ({"version": "9;x"}, "not a list"), ({"sha256": None}, "not a list")):
            with self.subTest(other):
                self.version = other.get("version", "9.0")
                self.lists = [LIST]
                self.publish(**other)
                self.work("check")
                self.assertIsNone(self.state()["offer"])
                (self.assertIsNone if problem is None else self.assertIsNotNone)(self.state()["offer_problem"])

    def test_a_fetched_file_must_be_the_offered_one(self):
        for other, why in (({"sha256": "0" * 64}, "checksum"), ({"version": "9.1"}, "another version")):
            with self.subTest(why):
                self.lists = [LIST]
                offer = self.publish(**other)
                self.work("check")
                with self.assertRaisesRegex(ProgramError, why):
                    self.work("firewall", offer["sha256"])
                self.assertFalse([line for line in self.ran if " install " in line])
                self.assertFalse((self.folder / "new.deb").exists())

    def test_the_system_is_looked_at_without_the_project(self):
        self.work("check")
        self.assertEqual(len(self.state()["packages"]), 3)
        self.assertTrue(self.state()["offer_problem"])

    def test_it_is_known_when_an_update_runs(self):
        """Without systemctl, which does not answer while an update replaces its libraries."""
        self.assertFalse(updates.running(self.folder))
        updates.ask_for("system", WHO, None, self.folder)
        self.assertTrue(updates.running(self.folder))  # its service starts in a moment
        seen = []
        updates.work(self.store, lambda *_: seen.append(updates.running(self.folder)), self.folder, self.run_it, lambda _: None, self.kept)
        self.assertEqual(seen, [True, True])
        self.assertFalse(updates.running(self.folder))
        updates.ask_for("system", WHO, None, self.folder)
        os.utime(self.folder / "wanted.json", (1, 1))
        self.assertFalse(updates.running(self.folder))  # the service never came


class AskingTest(unittest.TestCase):
    def setUp(self):
        self.store, self.kernel = Store(Path(self.enterContext(tempfile.TemporaryDirectory()))), FakeKernel()
        self.engine = Engine(self.store, self.kernel)

    def test_power(self):
        for what in ("reboot", "poweroff"):
            self.engine.power(what, WHO)
            self.assertEqual(self.kernel.asked, what)
        self.kernel.asked = None
        with self.assertRaisesRegex(ApplyError, "unknown"):
            self.engine.power("rescue", WHO)
        self.kernel.refuse = ("updating",)
        with self.assertRaisesRegex(ApplyError, "update is running"):
            self.engine.power("reboot", WHO)
        with self.assertRaisesRegex(ApplyError, "running already"):
            self.engine.update("system", WHO)
        self.kernel.refuse = ()
        self.store.set_state(State(pending=self.store.add(json.dumps(lab()))))
        for action in (lambda: self.engine.power("reboot", WHO), lambda: self.engine.update("system", WHO)):
            with self.assertRaisesRegex(ApplyError, "waiting"):
                action()
        self.assertIsNone(self.kernel.asked)

    def test_a_refused_file_is_said(self):
        with self.assertRaisesRegex(ApplyError, "not a file of the firewall"):
            self.engine.take_update(base64.b64encode(b"hello").decode(), WHO)


if __name__ == "__main__":
    unittest.main()
