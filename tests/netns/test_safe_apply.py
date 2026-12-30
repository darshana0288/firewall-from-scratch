"""Safe apply end to end: real services, real crashes, real lockouts."""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import fwcore
from tests.netns.lab import DMZ, LAN, NetLab, inside, needs_root, run
from tests.test_model import LAB, lab

PORT = 8088
NOBODY = 65534
GOOD = lab(management={"zones": ["LAN", "MGMT"], "tcp_ports": [443, PORT]})
LOCKED_OUT = {**GOOD, "management": {"zones": ["MGMT"], "tcp_ports": [PORT]}}
NO_DMZ = {**GOOD, "rules": [r for r in GOOD["rules"] if r["name"] != "lan-to-dmz-web"]}

# Runs in the LAN namespace. Opens a connection, waits for Enter, then
# confirms over that connection.
CONFIRM = """
import http.client, json, ssl, sys
c = http.client.HTTPSConnection("10.1.0.1", %d, timeout=5, context=ssl._create_unverified_context())
c.connect()
print("connected", flush=True)
token = sys.stdin.readline().strip()
c.request("POST", "/api/confirm", json.dumps({"token": token}),
          {"Content-Type": "application/json", "Origin": "https://10.1.0.1:%d"})
r = c.getresponse()
print(r.status, r.read().decode())
""" % (PORT, PORT)


@needs_root
class SafeApplyTest(NetLab):
    def setUp(self):
        super().setUp()
        run(*inside("fw", "sysctl", "-w", "net.ipv4.ip_forward=0"))
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.folder.chmod(0o755)
        # The web app runs as nobody, who may not be able to read the checkout.
        shutil.copytree(Path(fwcore.__file__).parent, self.folder / "lib" / "fwcore")
        # The network namespace does not separate files or services, so this copy must not reach the real ones.
        own = self.folder / "etc"
        own.mkdir()
        with open(self.folder / "lib" / "fwcore" / "kernel.py", "a", encoding="utf-8") as file:
            file.write(f"\n\nNETWORK_FILES = DNS_FILES = Path({str(own)!r})\n\n\ndef _tell(what, *command):\n    raise KernelError('not in a test')\n")
        self.environment = {**os.environ, "PYTHONPATH": str(self.folder / "lib"), "PYTHONDONTWRITEBYTECODE": "1"}
        self.socket = self.folder / "helper.sock"
        web_state = self.folder / "web"
        web_state.mkdir()
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=test",
            "-keyout", str(web_state / "key.pem"), "-out", str(web_state / "cert.pem"))
        for path in (web_state, *web_state.iterdir()):
            os.chown(path, NOBODY, NOBODY)
        self.helper = self.start_helper()
        self.web = self.start_web()

    def command(self, *args):
        return [sys.executable, "-m", "fwcore", "--state", str(self.folder / "state"),
                "--web-state", str(self.folder / "web"), "--socket", str(self.socket), *args]

    def ctl(self, *args, ok=True):
        done = subprocess.run(inside("fw", *self.command(*args)), env=self.environment, text=True, capture_output=True)
        self.assertEqual(done.returncode == 0, ok, done.stdout + done.stderr)
        return done.stdout if ok else done.stderr

    def background(self, *command):
        process = subprocess.Popen(inside("fw", *command), env=self.environment, stderr=subprocess.DEVNULL)

        def stop():
            process.kill()
            process.wait()

        self.addCleanup(stop)
        return process

    def wait_for(self, check, seconds=5.0):
        end = time.monotonic() + seconds
        while not check():
            self.assertLess(time.monotonic(), end, "waited too long")
            time.sleep(0.1)

    def start_helper(self):
        self.socket.unlink(missing_ok=True)
        process = self.background(*self.command("helper", "--group", "nogroup"))
        self.wait_for(lambda: self.socket.exists() and self.socket.stat().st_mode & 0o777 == 0o660)
        self.ctl("status")
        return process

    def as_nobody(self, *command):
        return ["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", *command]

    def start_web(self):
        process = self.background(*self.as_nobody(*self.command("web", "--port", str(PORT))))
        self.wait_for(lambda: self.probe("fw", "127.0.0.1", PORT)[1:] != ["ConnectionRefusedError"], 10)
        return process

    def apply(self, config, *options):
        path = self.folder / "config.json"
        path.write_text(json.dumps(config))
        out = self.ctl("apply", str(path), "--port", str(PORT), *options)
        return out.split("/#confirm=")[1].split()[0]

    def connect(self):
        process = subprocess.Popen(inside("lan", sys.executable, "-c", CONFIRM), text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.assertEqual(process.stdout.readline(), "connected\n")
        return process

    def confirm(self, token, over=None):
        return (over or self.connect()).communicate(token + "\n")[0].split()[0]

    def keep(self, config, *options):
        self.assertEqual(self.confirm(self.apply(config, *options)), "200")

    def rules(self):
        return run(*inside("fw", "nft", "list", "ruleset")).stdout

    def status(self):
        return json.loads(self.ctl("status"))

    def test_lockout_is_undone_even_when_the_web_app_dies(self):
        self.keep(GOOD)
        self.apply(LOCKED_OUT, "--seconds", "10")
        self.assertBlocked("lan", "10.1.0.1", PORT)
        self.web.kill()
        self.wait_for(lambda: self.status()["pending"] is None, 11)
        self.start_web()
        self.assertEqual(self.status()["confirmed"], 1)
        self.connect().communicate("x\n")

    def test_confirm_needs_a_new_connection(self):
        old = self.connect()
        token = self.apply(GOOD)
        self.assertEqual(self.confirm(token, over=old), "409")
        self.assertEqual(self.status()["pending"], 1)
        self.assertEqual(self.confirm(token), "200")
        self.assertEqual(self.status()["confirmed"], 1)

    def test_killed_service_rolls_back_when_it_restarts(self):
        self.keep(GOOD)
        self.apply(LOCKED_OUT)
        self.helper.kill()
        self.helper.wait()
        self.assertBlocked("lan", "10.1.0.1", PORT)
        self.start_helper()
        self.connect().communicate("x\n")
        self.assertIsNone(self.status()["pending"])

    def test_stopping_the_service_rolls_back(self):
        self.keep(GOOD)
        self.apply(LOCKED_OUT)
        self.helper.send_signal(signal.SIGTERM)
        self.assertEqual(self.helper.wait(5), 0)
        self.connect().communicate("x\n")

    def reboot(self):
        """Lose everything a reboot loses: processes, rules and settings."""
        self.helper.kill()
        self.helper.wait()
        run(*inside("fw", "nft", "flush", "ruleset"))
        run(*inside("fw", "sysctl", "-w", "net.ipv4.ip_forward=1"))

    def test_reboot_while_pending_loads_the_confirmed_version(self):
        self.keep(GOOD)
        self.apply(NO_DMZ)
        self.assertBlocked("lan", DMZ, 80)
        self.reboot()
        self.ctl("boot")
        self.assertOpen("lan", DMZ, 80)
        self.assertBlocked("lan", DMZ, 9999)

    def test_nothing_is_forwarded_when_the_saved_version_cannot_load(self):
        self.keep(GOOD)
        self.reboot()
        saved = self.folder / "state" / "1.json"
        text = saved.read_text()
        saved.write_text("damaged")
        subprocess.run(inside("fw", *self.command("boot")), env=self.environment, capture_output=True)
        self.assertBlocked("lan", DMZ, 80)
        self.assertBlocked("lan", "10.1.0.1", PORT)
        saved.write_text(text)
        self.ctl("recover")  # the console tool works with the service down
        self.assertOpen("lan", DMZ, 80)

    def test_end_connections_is_a_choice(self):
        self.keep(GOOD)
        connection = self.hold("lan", DMZ, 80, LAN)
        self.keep(NO_DMZ)
        self.assertEqual(connection(), "open")
        self.assertBlocked("lan", DMZ, 80)
        self.apply({**NO_DMZ, "isolated": []}, "--end-connections")
        self.assertEqual(connection(), "blocked")

    def test_rollback_ends_what_the_undone_version_let_in(self):
        self.keep(NO_DMZ)
        self.apply(GOOD)
        connection = self.hold("lan", DMZ, 80, LAN)
        self.ctl("cancel")
        self.assertEqual(connection(), "blocked")

    def test_disable_removes_only_our_table(self):
        run(*inside("fw", "nft", "add", "table", "inet", "someone_else"))
        self.addCleanup(run, *inside("fw", "nft", "delete", "table", "inet", "someone_else"))
        self.keep(GOOD)
        self.ctl("recover", "--disable")
        self.assertNotIn("fwcore", self.rules())
        self.assertIn("someone_else", self.rules())
        self.assertBlocked("lan", DMZ, 80)

    def test_warns_about_another_firewall_and_a_missing_interface(self):
        run(*inside("fw", "nft", "add table ip other; add chain ip other block { type filter hook forward priority 5; policy drop; }"))
        self.addCleanup(run, *inside("fw", "nft", "delete", "table", "ip", "other"))
        path = self.folder / "config.json"
        path.write_text(json.dumps({**GOOD, "interfaces": {**LAB["interfaces"], "gone0": "LAN"}}))
        out = self.ctl("apply", str(path), "--port", str(PORT))
        self.assertIn("chain block in table ip other", out)
        self.assertIn("interface gone0 does not exist", out)
        self.assertEqual(out.count("warning:"), 2)

    def test_refuses_a_change_that_hides_the_confirm_page(self):
        path = self.folder / "config.json"
        path.write_text(json.dumps(LAB))
        self.assertIn("add 8088 to management.tcp_ports", self.ctl("apply", str(path), "--port", str(PORT), ok=False))

    def test_other_users_cannot_reach_the_service(self):
        self.apply(GOOD)
        self.socket.chmod(0o600)  # nobody shares a group with the socket in this test
        script = f"from fwcore.helper import ask; ask('cancel', {str(self.socket)!r})"
        done = subprocess.run(inside("fw", *self.as_nobody(sys.executable, "-c", script)),
                              env=self.environment, text=True, capture_output=True)
        self.assertIn("Permission denied", done.stderr)
        self.assertEqual(self.status()["pending"], 1)


if __name__ == "__main__":
    unittest.main()
