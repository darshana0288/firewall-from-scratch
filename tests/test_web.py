"""The web app over real HTTPS, with the real service logic and a fake kernel."""
import base64
import hashlib
import http.client
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

from fwcore import backup, helper, monitor, pagecert, web
from fwcore.audit import Audit
from fwcore.auth import MAX_FROM_ONE as MAX_FAILED
from fwcore.auth import totp
from fwcore.engine import Engine
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

PASSWORD = "correct horse battery"


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.certificates = Path(folder.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=test",
                        "-keyout", cls.certificates / "key.pem", "-out", cls.certificates / "cert.pem"], check=True, capture_output=True)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)
        for name in ("key.pem", "cert.pem"):
            (path / name).write_bytes((self.certificates / name).read_bytes())
        self.kernel = FakeKernel()
        engine = Engine(Store(path / "state"), self.kernel, audit=Audit(path / "audit.log"))
        self.service = helper.listen(engine, str(path / "helper.sock"))
        self.server = web.make_server(path, 0, str(path / "helper.sock"), "127.0.0.1")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        for server in (self.service, self.server):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        self.port = self.server.server_address[1]
        self.config = lab(management={"zones": ["MGMT"], "tcp_ports": [self.port]})
        self.cookie, self.csrf, self.now = None, None, time.time()
        self.server.auth._clock = lambda: self.now

    def connect(self):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5, context=ssl._create_unverified_context())
        self.addCleanup(connection.close)
        return connection

    def request(self, method, path, data=None, connection=None, **headers):
        own, connection = connection is None, connection or self.connect()
        base = {"Origin": f"https://127.0.0.1:{self.port}", "Content-Type": "application/json"} if method == "POST" else {}
        if self.cookie:
            base["Cookie"] = self.cookie
        if self.csrf:
            base["X-CSRF-Token"] = self.csrf
        merged = {k.replace("_", "-"): v for k, v in {**base, **headers}.items() if v is not None}
        connection.request(method, path, json.dumps(data) if data is not None else None, merged)
        self.reply = connection.getresponse()
        body = self.reply.read()
        if own:
            connection.close()
        return self.reply.status, json.loads(body) if "json" in self.reply.headers["Content-Type"] else body.decode()

    def post(self, path, data=None, **options):
        return self.request("POST", path, data or {}, **options)

    def otp(self):
        self.now += 30  # a code works only once
        return totp(self.secret, int(self.now // 30))

    def sign_in(self):
        code = self.server.auth.new_setup_code()
        self.secret = self.post("/api/setup/start", {"code": code})[1]["secret"]
        status, data = self.post("/api/setup/finish", {"code": code, "user": "ana", "password": PASSWORD, "otp": self.otp()})
        self.assertEqual(status, 200, data)
        self.remember(data)

    def remember(self, data):
        self.cookie, self.csrf = self.reply.headers["Set-Cookie"].split(";")[0], data["csrf"]

    def events(self):
        return [e["event"] for e in self.request("GET", "/api/audit")[1]]

    def test_failed_logins_from_one_address_do_not_fill_the_record(self):
        self.sign_in()
        for n in range(MAX_FAILED + 5):
            self.assertEqual(self.post("/api/login", {"user": f"guess{n}", "password": "wrong", "otp": "000000"})[0], 403)
        self.assertIn("from 127.0.0.1. Try again", self.post("/api/login", {"user": "ana", "password": PASSWORD, "otp": self.otp()})[1]["error"])
        events = self.events()
        self.assertEqual((events.count("login failed"), events.count("locked")), (MAX_FAILED - 1, 1))

    def test_an_unexpected_error_gets_an_answer_and_a_log_entry(self):
        self.sign_in()
        with mock.patch.object(self.server.auth, "users", side_effect=RuntimeError("broken")), self.assertLogs("fwcore", "ERROR") as logged:
            status, data = self.request("GET", "/api/users")
        self.assertEqual(status, 500)
        self.assertNotIn("broken", data["error"])
        self.assertIn("broken", logged.output[0])

    def test_one_address_cannot_take_every_connection(self):
        def opened(address):
            ours, theirs = socket.socketpair()
            self.addCleanup(ours.close)
            with mock.patch("http.server.ThreadingHTTPServer.process_request"):
                self.server.process_request(theirs, (address, 1))
            self.addCleanup(theirs.close)
            return theirs.fileno() != -1
        self.assertEqual([opened("10.1.0.66") for _ in range(web.MAX_FROM_ONE + 2)].count(True), web.MAX_FROM_ONE)
        self.assertTrue(opened("10.1.0.5"))
        for _ in range(web.MAX_FROM_ONE):
            self.server._leave(("10.1.0.66", 1))
        self.assertTrue(opened("10.1.0.66"))

    def test_a_locked_backup_opens_with_its_passphrase(self):
        self.sign_in()
        locked = json.loads(backup.seal(json.dumps({"firewall_backup": 1, "config": self.config}), "correct horse", 3, 1000))
        self.assertEqual(self.post("/api/backup/open", {"backup": locked, "passphrase": "correct horse"}), (200, {"config": self.config}))
        for passphrase in ("wrong", None, ["x"]):
            self.assertEqual(self.post("/api/backup/open", {"backup": locked, "passphrase": passphrase})[0], 409)

    def test_nothing_works_without_login(self):
        for path in ("/api/overview", "/api/audit", "/api/traffic"):
            self.assertEqual(self.request("GET", path)[0], 401)
        for path in ("/api/apply", "/api/preview", "/api/restore", "/api/cancel", "/api/logout", "/api/backup", "/api/backup/open"):
            self.assertEqual(self.post(path, {"config": self.config})[0], 401)
        self.assertIsNone(self.kernel.script)
        self.assertEqual(self.request("GET", "/api/session")[1], {"has_admin": False, "user": None, "role": None, "csrf": None})

    @unittest.skipUnless(shutil.which("wg"), "needs wireguard-tools")
    def test_vpn_device_gets_its_file_once(self):
        self.assertEqual(self.request("GET", "/api/vpn")[0], 401)
        self.assertEqual(self.post("/api/vpn/device")[0], 401)
        self.sign_in()
        self.config.update(vpn={"address": "10.8.0.1/24", "endpoint": "203.0.113.7"}, vpn_devices=[])
        ask = {"config": self.config, "name": "phone", "address": "10.8.0.2", "public_key": "", "everything": True}
        status, made = self.post("/api/vpn/device", ask)
        self.assertEqual(status, 200, made)
        private = made["file"].split("PrivateKey = ")[1].split("\n")[0]
        self.assertEqual(subprocess.run(["wg", "pubkey"], input=private, text=True, capture_output=True, check=True).stdout.strip(), made["device"]["public_key"])
        self.assertIn("PublicKey = c2VydmVy\n", made["file"])
        self.assertTrue(made["qr"].startswith("data:image/svg+xml"))
        self.assertNotIn(private, json.dumps(made["device"]))
        self.assertNotEqual(self.post("/api/vpn/device", ask)[1]["device"]["public_key"], made["device"]["public_key"])
        # The same for another site.
        site = {"name": "office", "networks": ["192.168.70.0/24"], "ours": [], "public_key": "", "address": "10.8.0.9"}
        status, other = self.post("/api/vpn/site", {"config": {**self.config, "vpn_sites": []}, "site": site})
        self.assertEqual((status, other["made"]), (200, True), other)
        private = other["file"].split("PrivateKey = ")[1].split("\n")[0]
        self.assertEqual(subprocess.run(["wg", "pubkey"], input=private, text=True, capture_output=True, check=True).stdout.strip(), other["site"]["public_key"])
        self.assertNotIn(private, json.dumps(other["site"]))
        self.assertIn("(the private key", self.post("/api/vpn/site", {"config": {**self.config, "vpn_sites": [other["site"]]}, "site": other["site"]})[1]["file"])
        # A device that has a key keeps its private part to itself.
        own = self.post("/api/vpn/device", {**ask, "public_key": made["device"]["public_key"]})[1]
        self.assertEqual((own["qr"], own["device"]), (None, made["device"]))
        users = {**self.config, "vpn_users": [{"name": "ana"}, {"name": "ben", "enabled": False}]}
        self.assertEqual(self.post("/api/vpn/device", {**ask, "config": users, "user": "ana"})[1]["device"]["user"], "ana")
        self.assertIn("Turn the user on first", self.post("/api/vpn/device", {**ask, "config": users, "user": "ben"})[1]["error"])
        for change, message in (({"address": "10.9.0.2"}, "not an address"), ({"name": "a b"}, "not a valid name"), ({"public_key": "x"}, "not a WireGuard public key"),
                                ({"config": lab()}, "Set up the VPN first"), ({"config": None}, "Set up the VPN first"), ({"public_key": 5}, "not a WireGuard public key")):
            status, answer = self.post("/api/vpn/device", {**ask, **change})
            self.assertEqual(status, 409)
            self.assertIn(message, answer["error"])

    def test_a_code_for_another_firewall(self):
        self.assertEqual(self.post("/api/watched/code")[0], 401)
        self.assertEqual(self.request("GET", "/api/watched")[0], 401)
        self.sign_in()
        status, made = self.post("/api/watched/code")
        self.assertEqual((status, len(made["keep"])), (200, 64))
        self.assertNotIn(made["code"], str(self.events()))
        self.assertEqual(self.request("GET", "/api/others"), (200, {}))

    def test_the_certificate_of_the_page(self):
        def shown():
            connection = self.connect()
            connection.connect()
            return hashlib.sha256(connection.sock.getpeercert(True)).hexdigest()
        self.sign_in()
        first = shown()
        status, found = self.request("GET", "/api/certificate")
        self.assertEqual((status, found["print"], found["own"], found["first"]), (200, first, True, True))
        status, made = self.post("/api/certificate", {"way": "make"})
        self.assertEqual((status, made["print"], made["first"]), (200, shown(), False), made)
        self.assertNotEqual(made["print"], first)
        self.assertIn("172.19.0.5", made["names"])
        self.assertGreater(made["days"], 800)
        # One from an authority, with the one above it first and its key.
        key, cert = pagecert.make(["fw.simpleit.nyc"]).split("-----BEGIN PRIVATE KEY-----")[::-1]
        other = pagecert.make(["other.simpleit.nyc"]).split("-----BEGIN PRIVATE KEY-----")[0]
        key = "-----BEGIN PRIVATE KEY-----" + key
        for certificate, private, message in ((other, key, "does not belong"), ("x", key, "not a certificate"), (cert, "x", "not a private key"), (None, None, "choose")):
            status, answer = self.post("/api/certificate", {"way": "bring", "certificate": certificate, "key": private})
            self.assertEqual(status, 400)
            self.assertIn(message, answer["error"])
        self.assertEqual(shown(), made["print"])
        status, brought = self.post("/api/certificate", {"way": "bring", "certificate": other + cert, "key": key})
        self.assertEqual((status, brought["names"], brought["print"]), (200, ["fw.simpleit.nyc"], shown()), brought)
        folder = self.server.folder
        self.assertEqual((folder / "page.pem").stat().st_mode & 0o777, 0o600)
        # A broken file does not lock anyone out.
        (folder / "page.pem").write_text("broken")
        pagecert.use(self.server.tls, folder)
        self.assertEqual((shown(), pagecert.show(folder)["print"]), (first, first))
        self.assertEqual(self.post("/api/certificate", {"way": "first"})[1]["first"], True)
        self.assertEqual(self.events()[0], "certificate of the page")
        # One that ends soon is a warning on the dashboard.
        (folder / "page.pem").write_text(pagecert.make(["fw.simpleit.nyc"], 10))
        self.assertIn("ends in 9 days", str(self.request("GET", "/api/overview")[1]["warnings"]))

    def test_login_and_logout(self):
        self.sign_in()
        self.assertEqual(self.post("/api/logout")[0], 200)
        self.assertEqual(self.request("GET", "/api/overview")[0], 401)  # the old cookie is dead, not just forgotten
        self.cookie = self.csrf = None
        self.assertEqual(self.post("/api/login", {"user": "ana", "password": "wrong", "otp": self.otp()})[0], 403)
        status, data = self.post("/api/login", {"user": "ana", "password": PASSWORD, "otp": self.otp()})
        self.assertEqual(status, 200)
        for part in ("__Host-", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(part, self.reply.headers["Set-Cookie"])
        self.remember(data)
        self.assertEqual(self.events(), ["login", "login failed", "logout", "admin set up"])

    def test_lockout_is_recorded(self):
        self.sign_in()
        for _ in range(5):
            self.post("/api/login", {"user": "ana", "password": "wrong", "otp": "1"})
        status, data = self.post("/api/login", {"user": "ana", "password": PASSWORD, "otp": self.otp()})
        self.assertEqual((status, "Too many" in data["error"]), (403, True))
        self.assertIn("locked", self.events())

    def test_replacing_the_admin_signs_everyone_out(self):
        self.sign_in()
        old = self.cookie, self.csrf
        self.sign_in()
        self.assertEqual(self.request("GET", "/api/overview")[0], 200)
        self.cookie, self.csrf = old
        self.assertEqual(self.request("GET", "/api/overview")[0], 401)

    def as_user(self, user, role):
        """Invite someone, and use the link in a browser of their own."""
        admin = self.cookie, self.csrf
        status, made = self.post("/api/users/invite", {"user": user, "role": role})
        self.assertEqual(status, 200, made)
        self.cookie = self.csrf = None
        setup = self.post("/api/setup/start", made)[1]
        self.assertEqual((setup["user"], setup["role"]), (user, role))
        data = {**made, "user": "ana", "password": PASSWORD, "otp": totp(setup["secret"], int(self.now // 30))}
        status, data = self.post("/api/setup/finish", data)
        self.assertEqual((status, data["user"]), (200, user))
        self.remember(data)
        theirs = self.cookie, self.csrf
        self.cookie, self.csrf = admin
        return theirs

    def test_dashboard_and_activity(self):
        self.sign_in()
        folder = self.server.folder
        self.server.reader = monitor.Reader(folder, folder)
        database = monitor.Database(folder)
        self.addCleanup(database._db.close)
        now = int(time.time())
        database.minute(now // 60 * 60 - 60, 1000, 200, 12.5, 6, 0, 40)
        database.activity([(now // 3600 * 3600, "192.168.60.194", "youtube.com", 900, 100)], now, 7)
        self.assertEqual(self.request("GET", "/api/dashboard/hour")[0], 200)
        found = self.request("GET", "/api/dashboard/day")[1]
        self.assertEqual((found["series"]["month"], found["live"], found["speedtest"], len(found["series"]["rows"])), ([1000, 200], None, None, 1))
        self.assertGreater(found["machine"]["uptime"], 0)
        found = self.post("/api/activity", {"hours": 24, "device": "192.168.60.194"})[1]
        self.assertEqual(found["apps"][0][:3], ["YouTube", 900, 100])
        for wrong in ({"hours": 5}, {"hours": 24, "device": ["x"]}, {}):
            self.assertEqual(self.post("/api/activity", wrong)[0], 400)

    def test_the_speed_test_runs_once_at_a_time(self):
        self.sign_in()
        with mock.patch.object(web.speedtest, "run", return_value={"time": 5, "down": 100, "up": 10}):
            self.assertEqual(self.post("/api/speedtest", {}), (200, {"time": 5, "down": 100, "up": 10}))
            self.assertEqual(self.request("GET", "/api/dashboard/hour")[1]["speedtest"]["down"], 100)
            with self.server.testing:
                self.assertEqual(self.post("/api/speedtest", {})[0], 409)
        with mock.patch.object(web.speedtest, "run", side_effect=OSError("no answer")):
            self.assertEqual(self.post("/api/speedtest", {}), (409, {"error": "no answer"}))

    @unittest.skipUnless(shutil.which("wg"), "needs wireguard-tools")
    def test_key_of_a_vpn_service_goes_only_to_the_helper(self):
        self.sign_in()
        private = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
        public = subprocess.run(["wg", "pubkey"], input=private, capture_output=True, text=True, check=True).stdout.strip()
        file = f"[Interface]\nPrivateKey = {private}\nAddress = 10.2.0.2/32, 2a07:b944::2/128\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.9:51820\n"
        self.config["vpn_services"] = []
        status, answer = self.post("/api/vpn/service", {"config": self.config, "name": "proton", "file": file})
        self.assertEqual((status, answer.get("service")), (200, {"name": "proton", "server": "203.0.113.9", "port": 51820, "public_key": public, "address": "10.2.0.2/32", "key": public, "preshared": False}))
        self.assertEqual(self.kernel.saved, (private, ""))
        self.assertNotIn(private, json.dumps(answer))
        self.assertEqual(self.post("/api/vpn/service", {"config": self.config, "name": "proton", "file": "hello"})[0], 409)

    def test_terminal(self):
        self.sign_in()
        run = lambda text, **more: self.post("/api/terminal", {"text": text, **more})  # noqa: E731
        self.assertIn("ping google.com", run("help")[1]["text"])
        for text in ("bash", "sudo su", "ping 1.1.1.1; reboot", "log $(id)", "cat /etc/shadow", "", "log -f", "ping -f"):
            self.assertEqual(run(text)[0], 409, text)
        with mock.patch("fwcore.terminal._tool", return_value="table inet fwcore") as tool:
            self.assertEqual(run("rules", yes=True), (200, {"needs": "admin"}))
            tool.assert_not_called()
            self.assertEqual(self.post("/api/terminal/unlock", {"password": "wrong", "otp": self.otp()})[0], 403)
            self.assertEqual(run("rules", yes=True), (200, {"needs": "admin"}))
            self.assertEqual(self.post("/api/terminal/unlock", {"password": PASSWORD, "otp": self.otp()}), (200, {"seconds": 300}))
            self.assertEqual(run("rules")[1]["needs"], "yes")
            tool.assert_not_called()
            self.assertEqual(run("rules", yes=True), (200, {"text": "table inet fwcore"}))
            self.assertEqual(self.post("/api/terminal/unlock", {"lock": True})[1], {"seconds": 0})
            self.assertEqual(run("rules", yes=True), (200, {"needs": "admin"}))
        self.assertIn("terminal unlocked", self.events())
        with self.assertRaisesRegex(Exception, "admin"):  # the helper checks it too
            helper.ask("terminal", self.server.helper, text="rules", admin=False, who={"user": "x"})
        self.cookie, self.csrf = self.as_user("olga", "Operator")
        self.assertIn("role Admin", run("reboot", yes=True)[1]["error"])

    def test_updates_and_power(self):
        self.sign_in()
        file = {"file": base64.b64encode(b"hello").decode()}
        self.assertEqual(self.post("/api/updates/file", file), (200, {"needs": "admin"}))  # a new version can do everything
        self.assertEqual(self.post("/api/updates", {"what": "firewall", "sha256": "0" * 64}), (200, {"needs": "admin"}))
        self.assertEqual(self.post("/api/terminal/unlock", {"password": PASSWORD, "otp": self.otp()})[0], 200)
        status, answer = self.post("/api/updates/file", file)
        self.assertEqual((status, "not a file of the firewall" in answer["error"]), (409, True))
        self.assertEqual(self.post("/api/updates/file", {"file": "A" * (2 * 1024 * 1024)})[0], 409)  # larger than other requests may be
        self.assertEqual(self.post("/api/power", {"what": "reboot"}), (200, {}))
        self.assertEqual(self.post("/api/power", {"what": "rm"})[0], 409)
        self.assertIn("power", self.events())
        self.cookie, self.csrf = self.as_user("olga", "Operator")
        for path in ("/api/power", "/api/updates", "/api/updates/file"):
            self.assertEqual(self.post(path, {"what": "reboot"})[0], 403, path)

    def test_each_role_can_do_only_its_part(self):
        self.sign_in()
        admin = self.cookie, self.csrf
        reads = [path for (method, path), (_, role) in web._ROUTES.items() if role == "Auditor" and method == "GET"]
        self.assertEqual(len(reads), 27)
        changes = [(method, path) for (method, path), (_, role) in web._ROUTES.items() if role == "Operator"]
        managing = [(method, path) for (method, path), (_, role) in web._ROUTES.items() if role == "Admin"]
        self.assertEqual((len(changes), len(managing)), (18, 13))
        for role, refused in (("Auditor", changes + managing), ("Operator", managing)):
            self.cookie, self.csrf = admin
            self.cookie, self.csrf = self.as_user(role.lower(), role)
            self.assertEqual(self.request("GET", "/api/session")[1]["role"], role)
            for path in reads:
                self.assertNotIn(self.request("GET", path)[0], (401, 403), path)
            for method, path in refused:
                status, answer = self.request(method, path, {"config": self.config} if method == "POST" else None)
                self.assertEqual((status, f"Your role is {role}" in answer["error"]), (403, True), path)
        self.assertIsNone(self.kernel.script)
        token = self.post("/api/apply", {"config": self.config})[1]["token"]  # the operator
        self.assertEqual(self.post("/api/confirm", {"token": token})[0], 200)

    def test_a_new_role_or_a_deleted_user_counts_at_once(self):
        self.sign_in()
        admin, bob = (self.cookie, self.csrf), self.as_user("bob", "Operator")
        for path, data, status in (("/api/users/role", {"user": "bob", "role": "Auditor"}, 403), ("/api/users/delete", {"user": "bob"}, 401)):
            self.cookie, self.csrf = bob
            self.assertEqual(self.post("/api/preview", {"config": self.config})[0], 200 if status == 403 else 403)
            self.cookie, self.csrf = admin
            self.assertEqual(self.post(path, data)[0], 200)
            self.cookie, self.csrf = bob
            self.assertEqual(self.post("/api/preview", {"config": self.config})[0], status)
        self.cookie, self.csrf = admin
        self.as_user("bob", "Admin")
        self.assertEqual([u["user"] for u in self.request("GET", "/api/users")[1]], ["ana", "bob"])
        self.cookie, self.csrf = bob  # an old session does not come back to life with the name
        self.assertEqual(self.request("GET", "/api/overview")[0], 401)
        self.cookie, self.csrf = admin
        entries = self.request("GET", "/api/audit")[1]
        self.assertEqual([(e["event"], e["user"], e["detail"]) for e in entries], [
            ("login created", "bob", ""), ("login link made", "ana", "for bob, Admin"), ("user deleted", "ana", "bob"), ("role changed", "ana", "bob is now Auditor"),
            ("login created", "bob", ""), ("login link made", "ana", "for bob, Operator"), ("admin set up", "ana", "")])

    def test_idle_and_old_sessions_end(self):
        clock = [0.0]
        sessions = web.Sessions(lambda: clock[0])
        token, _ = sessions.start("ana")
        clock[0] += web.IDLE_SECONDS - 1
        self.assertIsNotNone(sessions.find(token, touch=False))
        clock[0] += 2
        self.assertIsNone(sessions.find(token))
        token, _ = sessions.start("ana")
        for _ in range(web.SESSION_SECONDS // 1000):
            clock[0] += 1000
            self.assertIsNotNone(sessions.find(token))
        clock[0] += 1000
        self.assertIsNone(sessions.find(token))

    def test_other_sites_cannot_send_changes(self):
        self.sign_in()
        body = {"config": self.config}
        self.assertEqual(self.post("/api/apply", body, Origin="https://evil.example")[0], 403)
        self.assertEqual(self.post("/api/apply", body, Origin=None)[0], 403)
        self.assertEqual(self.post("/api/apply", body, X_CSRF_Token="wrong")[0], 403)
        self.assertEqual(self.post("/api/apply", body, Content_Type="text/plain")[0], 415)
        self.assertIsNone(self.kernel.script)

    def test_apply_and_confirm(self):
        self.sign_in()
        old, waiting = self.connect(), self.connect()
        self.request("GET", "/api/session", connection=old)
        self.request("GET", "/api/session", connection=waiting)
        status, result = self.post("/api/apply", {"config": self.config}, connection=old)
        self.assertEqual((status, self.reply.headers["Connection"]), (200, "close"))
        self.assertIsNotNone(self.kernel.script)
        # The other browser connection was closed, so it has to come back anew.
        self.assertEqual(waiting.sock.recv(1), b"")
        overview = self.request("GET", "/api/overview")[1]
        # The addresses may still change, so until the confirm no connection is used twice.
        self.assertEqual(self.reply.headers["Connection"], "close")
        self.assertEqual((overview["pending"], overview["config"]), (1, self.config))
        self.assertNotIn(result["token"], json.dumps(overview))
        self.assertEqual(self.post("/api/confirm", {"token": "wrong"})[0], 409)
        self.assertEqual(self.post("/api/confirm", {"token": result["token"]}), (200, {"version": 1}))
        self.assertEqual(self.events()[:2], ["confirm", "apply"])
        self.assertEqual(self.request("GET", "/api/audit")[1][0]["user"], "ana")

    def test_cancel_and_restore(self):
        self.sign_in()
        self.assertEqual(self.post("/api/restore", {"version": 7})[0], 409)
        for _ in range(2):
            token = self.post("/api/apply", {"config": self.config})[1]["token"]
            self.post("/api/confirm", {"token": token})
        self.assertEqual(self.post("/api/restore", {"version": 1})[1]["version"], 3)
        self.assertEqual(self.post("/api/cancel")[1], {"version": 2})

    def test_versions_and_what_changed(self):
        self.sign_in()
        self.assertEqual(self.request("GET", "/api/versions")[1], [])
        self.assertEqual(self.post("/api/preview", {"config": self.config})[1]["changes"][0]["what"], "added")
        for config in (self.config, {**self.config, "dns_servers": ["1.1.1.1"]}, {**self.config, "rules": []}):
            token = self.post("/api/apply", {"config": config})[1]["token"]
            if config["rules"]:
                self.post("/api/confirm", {"token": token})
        self.assertEqual([c["section"] for c in self.post("/api/preview", {"config": self.config})[1]["changes"]][0], "rules")
        self.post("/api/cancel")
        found = self.request("GET", "/api/versions")[1]
        self.assertEqual([(v["version"], v["user"], v["kept"]) for v in found], [(3, "ana", False), (2, "ana", True), (1, "ana", True)])
        changes = self.post("/api/versions/compare", {"old": 1, "new": 2})[1]
        self.assertEqual([(c["section"], c["what"]) for c in changes], [("dns_servers", "added")])
        self.assertEqual({c["what"] for c in self.post("/api/versions/compare", {"old": None, "new": 1})[1]}, {"added"})
        for old, new in ((1, 9), (9, 1), (1, None), (True, 1), ("1", 2), (1, [])):
            self.assertEqual(self.post("/api/versions/compare", {"old": old, "new": new})[0], 409, (old, new))
        for path in ("/api/traffic/all", "/api/audit/all"):
            self.assertEqual(self.request("GET", path)[0], 200)

    def test_backup_makes_the_same_ruleset_and_holds_no_secrets(self):
        self.sign_in()
        self.assertEqual(self.post("/api/backup")[0], 409)
        self.post("/api/apply", {"config": self.config})
        first = self.kernel.script
        status, backup = self.post("/api/backup")
        self.assertEqual((status, set(backup)), (200, {"firewall_backup", "created", "config"}))
        account = (self.server.auth._folder / "users.json").read_text()
        for secret in (json.loads(account)["users"]["ana"]["password"], self.secret):
            self.assertNotIn(secret, json.dumps(backup))
        self.post("/api/cancel")
        status, opened = self.post("/api/backup/open", {"backup": backup})
        self.assertEqual(status, 200)
        self.post("/api/apply", opened)
        self.assertEqual(self.kernel.script, first)
        for bad in (None, [], {}, {"firewall_backup": 1}, {"firewall_backup": 2, "config": self.config}, {"firewall_backup": 1, "config": {"version": 9}}):
            self.assertEqual(self.post("/api/backup/open", {"backup": bad})[0], 409, bad)
        self.assertEqual([e for e in self.events() if "backup" in e], ["backup opened", "backup"])

    def test_traffic_log(self):
        self.sign_in()
        self.assertEqual(self.request("GET", "/api/traffic"), (200, [{"action": "deny", "rule": "*default"}]))

    def test_bad_configurations_are_explained(self):
        self.sign_in()
        for path in ("/api/preview", "/api/apply"):
            self.assertEqual(self.post(path, {"config": {**self.config, "isolated": ["nobody"]}})[0], 409)
            self.assertEqual(self.post(path, {})[0], 409)
        status, data = self.post("/api/apply", {"config": lab(management={"tcp_ports": [22]})})
        self.assertIn("in the management ports", data["error"])
        self.assertIn("table inet fwcore", self.post("/api/preview", {"config": self.config})[1]["rules"])

    def test_broken_requests(self):
        for body in ("{", "[]", "5", "\ud800", "[" * 100000):
            connection = self.connect()
            connection.request("POST", "/api/login", body.encode("utf-8", "surrogatepass"),
                               {"Origin": f"https://127.0.0.1:{self.port}", "Content-Type": "application/json"})
            self.assertEqual(connection.getresponse().status, 400, body[:9])
        connection = self.connect()
        connection.putrequest("POST", "/api/login")
        connection.putheader("Content-Length", "99999999")
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 413)
        self.assertEqual(self.request("GET", "/../auth.py")[0], 404)
        self.assertEqual(self.request("GET", "/api/session", Cookie="__Host-fwcore=x; =;")[0], 200)

    def test_pages_and_headers(self):
        for path, text in (("/", "<!doctype html>"), ("/app.js", "use strict"), ("/dashboard.js", "use strict"), ("/devices.js", "use strict"), ("/look.js", "use strict"), ("/vpn.js", "use strict"), ("/app.css", ":root")):
            status, body = self.request("GET", path)
            self.assertEqual((status, text in body), (200, True))
            self.assertIn("default-src 'none'", self.reply.headers["Content-Security-Policy"])
            self.assertEqual(self.reply.headers["X-Content-Type-Options"], "nosniff")

    def test_silent_clients_do_not_block_others(self):
        silent = [socket.create_connection(("127.0.0.1", self.port)) for _ in range(10)]
        self.assertEqual(self.request("GET", "/api/session")[0], 200)
        for s in silent:
            s.close()

    def test_old_tls_is_refused(self):
        old = ssl._create_unverified_context()
        old.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection(("127.0.0.1", self.port)) as raw, self.assertRaises((ssl.SSLError, OSError)):
            old.wrap_socket(raw)


if __name__ == "__main__":
    unittest.main()
