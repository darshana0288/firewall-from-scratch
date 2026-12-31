"""Websites by name, records of connections, and logins that another server checks."""
import hashlib
import hmac
import json
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore import flows, signin, websites
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse

SITE = {"name": "cloud", "host": "Cloud.Darshana.net", "to_address": "192.168.50.20", "to_port": 8080}
BASE = {"version": 1, "interfaces": {"eth0": "WAN", "eth2": "LAN"}, "interface_addresses": {"eth0": {"mode": "dhcp"}, "eth2": {"mode": "static", "address": "192.168.50.1/24"}}}
SECRET = "s" + "1" * 24


def config(**more):
    return parse({**BASE, **more})


class WebsitesTest(unittest.TestCase):
    def test_the_two_ports_go_to_caddy(self):
        rules = compile_config(config(websites=[SITE]))
        self.assertIn('iifname { "eth0" } fib daddr type local meta nfproto ipv4 tcp dport 443 redirect to :5383', rules)
        self.assertIn("ip daddr != { 192.168.50.1 } meta nfproto ipv4 tcp dport 80 redirect to :5382", rules)  # the page of the firewall itself stays
        self.assertIn('iifname { "eth0", "eth2" } ct status dnat tcp dport { 5382, 5383 } counter accept', rules)
        self.assertNotIn("websites", compile_config(config()))

    def test_wrong_ones(self):
        forward = [{"name": "old", "protocol": "tcp", "port": 443, "to_zone": "LAN", "to_address": "192.168.50.9"}]
        for more, words in (({"websites": [{**SITE, "host": "nas"}]}, "whole name"), ({"websites": [{**SITE, "host": "192.168.50.20"}]}, "whole name"), ({"websites": [{**SITE, "host": "a.de {\n"}]}, "whole name"),
                            ({"websites": [SITE, {**SITE, "name": "two"}]}, "already"), ({"websites": [SITE], "port_forwards": forward}, "already used"), ({"websites": [{**SITE, "to_address": "192.168.50.0/24"}]}, "address"),
                            ({"websites": [{**SITE, "more": ["192.168.50.20"]}]}, "only once"), ({"websites": [{**SITE, "more": ["nas {"]}]}, "address"), ({"websites": [{**SITE, "spread": "random"}]}, "servers")):
            with self.subTest(words), self.assertRaisesRegex(ConfigError, words):
                config(**more)

    @unittest.skipUnless(shutil.which("caddy"), "this machine has no Caddy")
    def test_caddy_accepts_the_settings(self):
        sites = json.loads(websites.render(config(websites=[SITE, {**SITE, "name": "nas", "host": "nas.darshana.net", "https": True}]))[websites.WEBSITES_FILE])
        self.assertEqual(sites[0], {"host": "cloud.darshana.net", "address": "192.168.50.20", "port": 8080, "https": False, "others": [], "spread": "share"})
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "Caddyfile"
            file.write_text(websites.settings(sites, Path(folder)))
            done = subprocess.run(["caddy", "adapt", "--config", str(file), "--adapter", "caddyfile"], text=True, capture_output=True, env={"HOME": folder, "PATH": "/usr/bin"})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('"insecure_skip_verify":true', done.stdout)

    @unittest.skipUnless(shutil.which("caddy"), "this machine has no Caddy")
    def test_several_servers(self):
        """Real requests, without the certificates: each visitor stays at one server, and one that fails is left out."""
        import http.server
        servers = {}

        def serve(address, port=0):
            class Answer(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(address)))
                    self.end_headers()
                    self.wfile.write(address.encode())

                def log_message(self, *_):
                    pass
            servers[address] = http.server.ThreadingHTTPServer((address, port), Answer)
            threading.Thread(target=servers[address].serve_forever, daemon=True).start()
            return servers[address].server_address[1]

        def stop(address):
            servers[address].shutdown()
            servers[address].server_close()
        port = serve("127.0.0.2")
        serve("127.0.0.3", port)
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for spread, wanted in (("backup", {"127.0.0.2"}), ("share", {"127.0.0.2", "127.0.0.3"})):
            with self.subTest(spread):
                sites = json.loads(websites.render(config(websites=[{**SITE, "to_address": "127.0.0.2", "more": ["127.0.0.3"], "to_port": port, "spread": spread}]))[websites.WEBSITES_FILE])
                with socket.create_server(("127.0.0.1", 0)) as free:
                    ours = free.getsockname()[1]
                (folder / "Caddyfile").write_text(websites.settings(sites, folder).replace("cloud.darshana.net {", f"http://cloud.darshana.net:{ours} {{"))
                process = subprocess.Popen(["caddy", "run", "--config", str(folder / "Caddyfile"), "--adapter", "caddyfile"], env={"HOME": str(folder), "PATH": "/usr/bin"}, stderr=subprocess.DEVNULL)
                self.addCleanup(process.wait)
                self.addCleanup(process.terminate)

                def visit(source, ours=ours):
                    with socket.create_connection(("127.0.0.1", ours), 5, (source, 0)) as s:
                        s.sendall(b"GET / HTTP/1.1\r\nHost: cloud.darshana.net\r\nConnection: close\r\n\r\n")
                        s.settimeout(12)
                        return b"".join(iter(lambda: s.recv(4000), b"")).decode()
                for _ in range(50):
                    try:
                        visit("127.0.0.1")
                        break
                    except OSError:
                        time.sleep(0.1)
                visitors = [f"127.0.1.{number}" for number in range(1, 21)]
                before = [visit(one)[-9:] for one in visitors]
                self.assertEqual(set(before), wanted)
                self.assertEqual(before, [visit(one)[-9:] for one in visitors])
                stop("127.0.0.2")
                self.assertEqual({visit(one)[-9:] for one in visitors}, {"127.0.0.3"})
                serve("127.0.0.2", port)
        for address in servers:
            stop(address)

    def test_what_went_wrong_in_words(self):
        line = json.dumps({"level": "error", "logger": "tls.obtain", "identifier": "cloud.darshana.net", "error": "[cloud.darshana.net] Obtain: urn:ietf:params:acme:error:connection - Timeout"})
        self.assertEqual(websites.problem_of(line)[0], "cloud.darshana.net")
        self.assertIn("Ports 80 and 443", websites.problem_of(line)[1])
        for line in ("no json", "[]", '{"level":"info","logger":"tls"}'):
            self.assertIsNone(websites.problem_of(line))


def parse_packet(data):
    """What a program for NetFlow or IPFIX reads: [{number of the field: value}]."""
    version = struct.unpack_from("!H", data)[0]
    at, fields, found = {9: 20, 10: 16}[version], {}, []
    while at < len(data):
        number, size = struct.unpack_from("!HH", data, at)
        body = data[at + 4:at + size]
        if number in (0, 2):
            template, count = struct.unpack_from("!HH", body)
            fields[template] = [struct.unpack_from("!HH", body, 4 + 4 * n) for n in range(count)]
        else:
            length = sum(size for _, size in fields[number])
            for start in range(0, len(body) - length + 1, length):
                record = {}
                for kind, wide in fields[number]:
                    record[kind], start = int.from_bytes(body[start:start + wide], "big"), start + wide
                found.append(record)
        at += size
    return found


class FlowsTest(unittest.TestCase):
    def test_settings(self):
        chosen = json.loads(flows.render(config(flow_export={"server": "192.168.50.20", "networks": ["eth2"], "kind": "ipfix"}))[flows.FLOWS_FILE])
        self.assertEqual(chosen, {"server": "192.168.50.20", "port": 2055, "kind": "ipfix", "networks": ["192.168.50.0/24"]})
        for wrong in ({"server": "192.168.50.20", "networks": ["eth0"]}, {"server": "192.168.50.20", "networks": []}, {"server": "nas", "networks": ["eth2"]}):
            with self.assertRaises(ConfigError):
                config(flow_export=wrong)

    def test_only_what_is_new_is_counted(self):
        counted, pc, site = flows.Counted(["192.168.50.0/24"]), bytes([192, 168, 50, 9]), bytes([8, 8, 8, 8])
        now = flows.Connection("a", pc, site, 5000, 443, 6, (2, 100), (3, 900), 1000)
        first = counted.records(now, 1010)
        self.assertEqual([(r.source, r.port, r.packets, r.bytes, r.start) for r in first], [(pc, 443, 2, 100, 1000), (site, 5000, 3, 900, 1000)])
        self.assertEqual(counted.records(now, 1070), [])
        (last,) = counted.records(now._replace(down=(4, 1000)), 1100, True)
        self.assertEqual((last.bytes, last.start, last.end), (100, 1070, 1100))
        self.assertEqual(counted.records(now._replace(client=site), 1010), [])  # not one of our networks

    def test_packets(self):
        pc, site = bytes([192, 168, 50, 9]), bytes([8, 8, 8, 8])
        records = [flows.Record(pc, site, 5000 + n, 443, 6, 2, 100, 1000, 1010) for n in range(100)] + [flows.Record(b"\x20" * 16, b"\x21" * 16, 1, 2, 17, 1, 50, 1000, 1010)]
        for kind, start in (("netflow", 22), ("ipfix", 152)):
            with self.subTest(kind):
                packets = list(flows.Packets(kind, 900).make(records, 1020))
                self.assertLessEqual(max(map(len, packets)), 1400)
                found = [record for packet in packets for record in parse_packet(packet)]
                self.assertEqual(len(found), 101)
                self.assertEqual((found[0][8], found[0][7], found[0][1], found[-1][27]), (int.from_bytes(pc, "big"), 5000, 100, int.from_bytes(b"\x20" * 16, "big")))
                self.assertEqual(found[0][start], 100_000 if kind == "netflow" else 1_000_000)


class Server:
    """A small RADIUS server with one user."""

    def __init__(self, key=b"a shared secret", signed=True, silent=0, code=None):
        self.key, self.signed, self.silent, self.code, self.asked = key, signed, silent, code, 0
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                packet, sender = self.socket.recvfrom(4096)
            except OSError:
                return
            self.asked += 1
            if self.asked <= self.silent:
                continue
            fields, at = {}, 20
            while at < len(packet):
                fields[packet[at]] = packet[at + 2:at + packet[at + 1]]
                at += packet[at + 1]
            clear, before = b"", packet[4:20]
            for at in range(0, len(fields[2]), 16):
                part = fields[2][at:at + 16]
                clear += bytes(a ^ b for a, b in zip(part, hashlib.md5(self.key + before).digest()))
                before = part
            good = (fields[1], clear.rstrip(b"\0")) == (b"darshana", "a pass phrase with ü and more".encode())
            code, size = self.code or (2 if good else 3), 38 if self.signed else 20
            start = struct.pack("!BBH", code, packet[1], size)
            blank = start + packet[4:20] + b"\x50\x12" + bytes(16)
            body = b"\x50\x12" + hmac.digest(self.key, blank, "md5") if self.signed else b""
            self.socket.sendto(start + hashlib.md5(start + packet[4:20] + body + self.key).digest() + body, sender)


class SignInTest(unittest.TestCase):
    def ask(self, password="a pass phrase with ü and more", key="a shared secret", **more):
        server = Server(**more)
        self.addCleanup(server.socket.close)
        return signin.check("127.0.0.1", server.port, key, "darshana", password, 0.3)

    def test_yes_and_no(self):
        self.assertTrue(self.ask())
        self.assertTrue(self.ask(silent=2))
        self.assertFalse(self.ask("wrong"))
        self.assertFalse(self.ask(""))

    def test_an_answer_that_cannot_be_trusted_is_no_yes(self):
        for more, words in (({"signed": False}, "sign"), ({"key": "another"}, "another secret"), ({"silent": 9}, "not answer"), ({"code": 11}, "second code")):
            with self.subTest(words), self.assertRaisesRegex(signin.NoAnswer, words):
                self.ask(**more)


class Directory:
    """An LDAP server with one person. It says yes only to exactly their question."""

    def __init__(self, folder, name="dc.office.lan", answer=None):
        key, self.certificate = Path(folder, "key.pem"), Path(folder, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", self.certificate, "-days", "2",
                        "-subj", "/CN=dc", "-addext", f"subjectAltName=DNS:{name},IP:127.0.0.1"], check=True, capture_output=True)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(self.certificate, key)
        self.answer, self.asked, self.socket = answer, [], socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                with self.tls.wrap_socket(self.socket.accept()[0], server_side=True) as s:
                    self.asked.append(s.recv(4096))
                    answer = self.answer or bytes.fromhex("300c02010161070a01" + ("00" if b"darshana@office.lan" in self.asked[-1] and self.asked[-1].endswith(b"\x80\x04good") else "31") + "04000400")
                    s.sendall(answer[:5])
                    time.sleep(0.05)
                    s.sendall(answer[5:])
                    s.recv(100)
            except ssl.SSLError:
                continue
            except OSError:
                return


class LdapTest(unittest.TestCase):
    def ask(self, password="good", user="darshana", server="127.0.0.1", trusted=True, pattern="{user}@office.lan", **more):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.there = Directory(folder, **more)
        self.addCleanup(self.there.socket.close)
        return signin.ldap(server, self.there.port, pattern, self.there.certificate.read_text() if trusted else "", user, password, 2)

    def test_yes_and_no(self):
        self.assertTrue(self.ask())
        self.assertFalse(self.ask("wrong"))
        self.assertFalse(self.ask(""))  # to a server this would be nobody, and a yes
        self.assertEqual(self.there.asked, [])

    def test_nobody_gets_into_the_path(self):
        self.ask(user="a,ou=admins", pattern="uid={user},dc=office,dc=lan")
        self.assertIn(b"uid=a\\,ou\\=admins,dc=office,dc=lan", self.there.asked[0])

    def test_an_answer_that_cannot_be_trusted_is_no_yes(self):
        said = bytes.fromhex
        for more, words in (({"trusted": False}, "certificate"), ({"answer": b"HTTP/1.1 400 Bad"}, "LDAP"), ({"answer": said("300c02010261070a010004000400")}, "ended"),
                            ({"answer": said("300c02010161070a013504000400")}, "refuses"), ({"answer": said("300002010161")}, "LDAP")):
            with self.subTest(words), self.assertRaisesRegex(signin.NoAnswer, words):
                self.ask(**more)
        with mock.patch("socket.create_connection", lambda place, wait, real=socket.create_connection: real(("127.0.0.1", place[1]), wait)), self.assertRaisesRegex(signin.NoAnswer, "another name"):
            self.ask(server="other.office.lan")

    def test_the_settings(self):
        good = {"kind": "ldap", "server": "dc.office.lan", "account": "{user}@office.lan"}
        self.assertEqual((config(sign_in_server=good).sign_in_server.port, config(sign_in_server=good).sign_in_server.kind), (636, "ldap"))
        for change, words in (({"account": "anna"}, "user"), ({"account": "{user}{user}@a"}, "once"), ({"server": "a b"}, "name or address"), ({"certificate": "-----BEGIN PRIVATE KEY-----"}, "certificate"), ({"kind": "x"}, "kind")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, words):
                config(sign_in_server={**good, **change})


class CertificateTest(unittest.TestCase):
    def test_until_when_it_counts(self):
        import tempfile
        import time
        from pathlib import Path

        from fwcore import openvpn
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertIsNone(websites.certificate("cloud.duckdns.org", state))
        path = state / "certificates/acme/cloud.duckdns.org/cloud.duckdns.org.crt"
        path.parent.mkdir(parents=True)
        path.write_text(openvpn.certificate("cloud.duckdns.org", True)[1])
        self.assertAlmostEqual(websites.certificate("cloud.duckdns.org", state), time.time() + 7300 * 86400, delta=60)
