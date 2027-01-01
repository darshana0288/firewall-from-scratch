"""The services start as the package installs them."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fwcore import __main__, __version__
from fwcore.model import parse
from fwcore.services import DNS_FILE, render
from tests.test_model import lab


class ServicesTest(unittest.TestCase):
    def test_a_service_with_its_own_user_does_not_ask_for_sudo(self):
        found = {}
        for file in (Path(__file__).parent.parent / "packaging").glob("*.service"):
            text = file.read_text()
            command = re.search(r"^ExecStart=/usr/sbin/fwctl ([a-z0-9-]+)", text, re.M)
            if command and re.search(r"^(User=fwcore|DynamicUser=yes)", text, re.M):
                with self.subTest(file.name), mock.patch.object(__main__.os, "geteuid", return_value=1000), mock.patch.object(__main__, "run") as run, mock.patch("sys.argv", ["fwctl", command[1]]):
                    __main__.main()
                    run.assert_called_once()
                found[command[1]] = file
        self.assertIn("secure-dns", found)

    def test_every_service_gives_up_what_it_does_not_need(self):
        for file in (Path(__file__).parent.parent / "packaging").glob("*.service"):
            if file.name == "fwcore-update.service":
                continue  # apt runs the scripts of every package of the system in it. It has no more limits than apt in a terminal
            for line in ("NoNewPrivileges=yes", "LockPersonality=yes", "RestrictNamespaces=yes", "SystemCallArchitectures=native"):
                with self.subTest(file.name, line=line):
                    self.assertIn(line + "\n", file.read_text())

    def test_the_command_loads_no_code_from_the_folder_it_runs_in(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "json.py").write_text("print('loaded')\n")
            text = (Path(__file__).parent.parent / "packaging" / "fwctl").read_text()
            script = text.replace("/usr/share/fwcore", str(Path(__main__.__file__).parent.parent)).replace("/usr/bin/python3", sys.executable)
            done = subprocess.run(["sh", "-c", script, "fwctl", "--version"], cwd=folder, capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, __version__), done.stderr)

    def test_answers_of_the_internet_do_not_lead_inside(self):
        settings = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}
        for servers, protected in (([], True), (["1.1.1.1"], True), (["1.1.1.1", "10.2.0.9"], False)):
            with self.subTest(servers=servers):
                self.assertEqual("stop-dns-rebind" in render(parse(lab(**settings, dns_servers=servers)))[DNS_FILE], protected)


if __name__ == "__main__":
    unittest.main()
