"""The services start as the package installs them."""
import re
import unittest
from pathlib import Path
from unittest import mock

from fwcore import __main__


class ServicesTest(unittest.TestCase):
    def test_a_service_with_its_own_user_does_not_ask_for_sudo(self):
        found = {}
        for file in (Path(__file__).parent.parent / "packaging").glob("*.service"):
            text = file.read_text()
            command = re.search(r"^ExecStart=/usr/sbin/fwctl ([a-z-]+)", text, re.M)
            if command and re.search(r"^(User=fwcore|DynamicUser=yes)", text, re.M):
                with self.subTest(file.name), mock.patch.object(__main__.os, "geteuid", return_value=1000), mock.patch.object(__main__, "run") as run, mock.patch("sys.argv", ["fwctl", command[1]]):
                    __main__.main()
                    run.assert_called_once()
                found[command[1]] = file
        self.assertIn("secure-dns", found)


if __name__ == "__main__":
    unittest.main()
