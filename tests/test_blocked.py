"""The page for blocked sites, and the records of what was blocked."""
import http.client
import json
import socket
import sqlite3
import ssl
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from fwcore import blocked, page
from fwcore.blocked import Blocked
from fwcore.compiler import compile_config
from fwcore.filter import FILTER_FILE, Lists, page_answer, render, servers, why
from fwcore.model import PAGE_ADDRESS, ConfigError, parse
from fwcore.monitor import Database, Reader
from tests.test_model import LAB, lab

NOW = 1_800_000_000
SERVICES = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}
FILTER = {"networks": ["lan0"], "lists": ["ads", "adult"], "apps": ["TikTok"], "block": ["casino.net"]}


def question(name, kind=1):
    return struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", kind, 1)


class PageTest(unittest.TestCase):
    def setUp(self):
        self.server = page.Server("Sam <sam@home.lan>", ("127.0.0.1", 0))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, host, method="GET"):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        self.addCleanup(connection.close)
        connection.request(method, "/some/path?x=1", headers={"Host": host})
        reply = connection.getresponse()
        return reply, reply.read().decode()

    def test_names_the_site_and_the_contact(self):
        reply, body = self.ask("www.tiktok.com:80")
        self.assertEqual((reply.status, reply.headers["Cache-Control"]), (403, "no-store"))
        self.assertIn("<strong>www.tiktok.com</strong> is blocked by the firewall", body)
        self.assertIn("contact Sam &lt;sam@home.lan&gt;.", body)
        self.assertEqual(self.ask("tiktok.com", "HEAD")[1], "")
        self.assertEqual(self.ask("tiktok.com", "POST")[0].status, 403)

    def test_a_name_cannot_put_code_in_the_page(self):
        reply, body = self.ask("<script>alert(1)</script>")
        self.assertNotIn("<script", body)
        self.assertIn("default-src 'none'", reply.headers["Content-Security-Policy"])

    def test_no_sign_in_window(self):
        with self.assertRaises((http.client.HTTPException, ConnectionError)):
            self.ask("www.msftconnecttest.com")

    def test_dns_answer(self):
        self.assertTrue(page_answer(question("tiktok.com")).endswith(socket.inet_aton(PAGE_ADDRESS)))
        empty = page_answer(question("tiktok.com", 28))
        self.assertEqual((empty[3] & 15, struct.unpack_from("!H", empty, 6)[0]), (0, 0))
        for bad in (b"", b"x" * 12, question("tiktok.com")[:-3], question("tiktok.com")[:12] + b"\x3f"):
            self.assertIsNone(page_answer(bad))

    def test_only_sites_that_people_visit_lead_to_the_page(self):
        text = servers({"ads.net", "adult.net"}, [], ["casino.net"], {"adult.net", "casino.net"})
        self.assertIn("server=/ads.net/\n", text)
        self.assertIn("server=/adult.net/127.0.0.1#5302\n", text)
        settings = json.loads(render(parse(lab(**SERVICES, dns_filter=FILTER, block_page={"contact": ""})))[FILTER_FILE])
        self.assertTrue(settings["page"])
        self.assertNotIn("record", settings)

    def test_rules(self):
        text = compile_config(parse(lab(**SERVICES, block_page={"contact": "Sam"})))
        chain = text[text.index("chain blocked_80"):]
        chain = chain[:chain.index("}\n\n") if "}\n\n" in chain else None]
        self.assertIn("tcp dport 80 counter redirect to :5380", chain)
        self.assertNotIn("5380", compile_config(parse(lab(**SERVICES))))

    def test_bad_settings(self):
        for wrong in ({"block_page": {"contact": "a\nb"}}, {"block_page": {"contact": "x" * 201}}, {"block_page": {"contact": 1}}, {"block_page": {"x": 1}}, {"blocked": {"days": 2}}, {"blocked": {"days": True}}):
            with self.assertRaises(ConfigError, msg=wrong):
                parse(lab(**wrong))


class CertificateTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "work").mkdir()
        self.server = page.Server("Sam", ("127.0.0.1", 0), page.Authority(self.folder, self.folder / "work").tls)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def visit(self, name, trusted=True):
        context = ssl.create_default_context(cafile=self.folder / "ca.pem") if trusted else ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5) as raw, context.wrap_socket(raw, server_hostname=name) as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
            text = b""
            while more := s.recv(4096):
                text += more
            return text.decode()

    def test_a_device_with_the_certificate_sees_the_page(self):
        for name in ("www.youtube.com", "facebook.com", "www.youtube.com"):
            self.assertIn(f"<strong>{name}</strong> is blocked", self.visit(name))

    def test_other_devices_get_an_error(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.visit("www.youtube.com", trusted=False)
        self.assertIn("is blocked", self.visit("www.youtube.com"))  # and the service goes on

    def test_strange_names_make_no_certificate(self):
        for name in ("a,DNS:bank.com", "a\nb.com", "x" * 64 + ".com", "", ".com", "*.com"):
            self.assertIsNone(page._HOST.fullmatch(name), name)

    def test_the_key_stays_private_and_the_authority_stays_the_same(self):
        self.assertEqual((self.folder / "ca.key").stat().st_mode & 0o777, 0o600)
        found = page.certificate(self.folder)
        self.assertNotIn("PRIVATE", found["certificate"])
        self.assertRegex(found["fingerprint"], r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        page.Authority(self.folder, self.folder / "work")
        self.assertEqual(page.certificate(self.folder), found)
        self.assertEqual(page.certificate(self.folder / "none"), {"certificate": None, "fingerprint": None})

    def test_https_is_off_until_it_is_chosen(self):
        self.assertNotIn(":5381", compile_config(parse(lab(**SERVICES, block_page={"contact": ""}))))
        self.assertIn("tcp dport 443 counter redirect to :5381", compile_config(parse(lab(**SERVICES, block_page={"contact": "", "https": True}))))


class BlockedTest(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.blocked = Blocked(lambda: self.now)
        self.blocked.use({"days": 7, "inside": ["lan0"]})

    def line(self, what="reject *default", rest="IN=lan0 OUT=wan0 SRC=10.1.0.10 DST=203.0.113.5 LEN=60 PROTO=TCP SPT=5000 DPT=443"):
        self.blocked.line(f"fwcore {what}: {rest}")

    def test_reads_the_log(self):
        self.blocked.learn("10.1.0.10", "www.bank.com", "203.0.113.5")
        self.line()
        self.line("deny night", "PAGE=1 IN=lan0 OUT= SRC=10.1.0.11 DST=9.9.9.9 PROTO=TCP SPT=1 DPT=80")
        self.line(rest="IN=wan0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP DPT=22")  # noise from the internet
        self.line("allow web")
        self.assertEqual(self.blocked.take(), [
            (NOW, NOW, "10.1.0.10", "www.bank.com", "203.0.113.5", "TCP 443", "default", 1),
            (NOW, NOW, "10.1.0.11", "", "9.9.9.9", "TCP 80", "rule:night", 1)])

    def test_tries_belong_together(self):
        for self.now in (NOW, NOW + 1, NOW + 9, NOW + 30):
            self.blocked.name("10.1.0.10", "tiktok.com", "app:TikTok")
        self.assertEqual([row[-1] for row in self.blocked.take()], [2])
        self.assertEqual(self.blocked.take(), [])
        self.now = NOW + 700
        self.blocked.name("10.1.0.10", "tiktok.com", "app:TikTok")
        self.assertEqual([row[0] for row in self.blocked.take()], [NOW + 700])

    def test_steady_tries_are_counted(self):
        for self.now in range(NOW, NOW + 60, 5):
            self.line()
        self.assertGreaterEqual(self.blocked.take()[0][-1], 5)

    def test_nothing_when_it_is_off(self):
        self.line()
        self.blocked.use(None)
        self.line()
        self.assertEqual(self.blocked.take(), [])

    def test_database(self):
        with tempfile.TemporaryDirectory() as folder:
            database, reader = Database(Path(folder)), Reader(Path(folder), clock=lambda: NOW)
            row = (NOW - 60, NOW - 60, "10.1.0.10", "tiktok.com", "", "DNS", "app:TikTok")
            database.blocked([(*row, 1)], NOW, 7)
            database.blocked([(row[0], NOW, *row[2:], 3)], NOW, 7)
            self.assertEqual(reader.blocked(1), [{"time": NOW - 60, "last": NOW, "device": "10.1.0.10", "name": "tiktok.com", "address": "", "port": "DNS", "why": "app:TikTok", "times": 3}])
            database.blocked([], NOW + 8 * 86400, 7)
            self.assertEqual(reader.blocked(720), [])
            database.blocked([(*row, 1)], NOW, 7)
            database.blocked([], NOW, None)  # turned off
            with sqlite3.connect(Path(folder) / "monitor.db") as db:
                self.assertEqual(db.execute("select count(*) from blocked").fetchone(), (0,))

    def test_why(self):
        with tempfile.TemporaryDirectory() as folder:
            lists = Lists(Path(folder), ["ads", "adult"])
            for name, text in (("ads", "ads.net\ntrack.org\n"), ("adult", "adult.net\n")):
                lists._file(name).write_text(text)
            wanted = {"own": ["casino.net"], "apps": ["TikTok"], "lists": ["ads", "adult"]}
            for name, reason in (("www.casino.net", "own"), ("v16.tiktokcdn.com", "app:TikTok"), ("x.track.org", "list:ads"), ("adult.net", "list:adult"), ("rack.org", None), ("xads.net", None)):
                self.assertEqual(why(name, wanted, lists), reason, name)

    def test_blocks_are_logged_for_the_records(self):
        rules = [{"name": "no-dmz", "action": "deny", "src_zone": "LAN", "dst_zone": "DMZ"}]
        self.assertNotIn("deny no-dmz", compile_config(parse(lab(rules=rules))))
        self.assertIn('"fwcore deny no-dmz: "', compile_config(parse(lab(rules=rules, blocked={"days": 7}))))
        self.assertEqual(blocked.render(parse(lab())), {})
        inside = json.loads(blocked.render(parse(lab(blocked={"days": 1})))["blocked.json"])["inside"]
        self.assertEqual(inside, sorted(name for name, zone in LAB["interfaces"].items() if zone != "WAN"))


if __name__ == "__main__":
    unittest.main()
