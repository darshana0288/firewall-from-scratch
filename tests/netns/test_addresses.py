"""Runs networkd_lab.py in a private network and mount namespace."""
import os
import shutil
import subprocess
import sys
import unittest

from tests.netns.lab import needs_root


@needs_root
@unittest.skipUnless(os.path.exists("/usr/lib/systemd/systemd-networkd") and os.path.exists("/usr/lib/systemd/systemd-udevd") and shutil.which("dbus-daemon"), "needs systemd-networkd, udev and dbus")
class AddressTest(unittest.TestCase):
    def test_with_a_real_networkd(self):
        done = subprocess.run(
            ["unshare", "--net", "--mount", "--propagation", "private", sys.executable, "-m", "unittest", "tests.netns.networkd_lab"],
            env={**os.environ, "FW_NETWORKD_LAB": "1"}, text=True, capture_output=True, timeout=600)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("skipped", done.stderr.replace("skipped 'this machine has no PPPoE'", "").replace("(skipped=1)", ""))
