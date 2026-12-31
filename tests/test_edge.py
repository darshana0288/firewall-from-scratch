"""Address lists, own DNS names, time, mDNS, dynamic DNS and notices: everything that needs no network."""
import json
import sqlite3
import struct
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest import mock

from fwcore import diff, lists, local, monitor, reporter, services, terminal
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

SECRET = "s" + "0" * 24
LAN = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "wan0": {"mode": "dhcp"}}, "network_services": {"lan0": {}}}


class EdgeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def rejects(self, message, **changes):
        with self.assertRaisesRegex(ConfigError, message):
            parse(lab(**{**LAN, **changes}))

    def test_wrong_settings_are_refused(self):
        one = {"name": "a", "port": "wan0", "public": "203.0.113.5", "address": "10.2.0.10"}
        self.rejects("not an internet port", one_to_one=[{**one, "port": "lan0"}])
        self.rejects("one of your own networks", one_to_one=[{**one, "public": "10.1.0.77"}])
        self.rejects("firewall itself", one_to_one=[{**one, "address": "10.1.0.1"}])
        self.rejects("another entry", one_to_one=[one, {**one, "name": "b"}])
        self.rejects("page Network first", one_to_one=[one], interface_addresses={"lan0": LAN["interface_addresses"]["lan0"]})
        self.rejects("full address", address_lists=[{"name": "a", "url": "file:///etc/passwd"}])
        self.rejects("has this name already", address_lists=[{"name": lab()["addresses"][0]["name"], "url": "https://a.org/"}])
        self.rejects("0.1 to 100000", line_speeds={"wan0": {"down": 0, "up": 5}})
        self.rejects("not an internet port", line_speeds={"lan0": {"down": 5, "up": 5}})
        self.rejects("at least one device or service", priorities=[{"name": "a"}])
        self.rejects("is not a name", dns_names=[{"name": "a b", "address": "10.1.0.5"}])
        self.rejects("used twice", dns_names=[{"name": "nas", "address": "10.1.0.5"}, {"name": "NAS", "address": "10.1.0.6"}])
        self.rejects("choose a DNS server", dnssec=True)
        self.rejects("does not use DHCP or DNS", mdns={"networks": ["dmz0"]})
        self.rejects("password or token from DuckDNS", dynamic_dns=[{"name": "a", "provider": "duckdns", "host": "x"}])
        self.rejects("type the password again", dynamic_dns=[{"name": "a", "provider": "duckdns", "host": "x", "secret": "../../shadow"}])
        self.rejects("needs a user name", dynamic_dns=[{"name": "a", "provider": "noip", "host": "x.ddns.net", "secret": SECRET}])
        self.rejects("chat ID", notices=[{"name": "a", "kind": "telegram", "to": "1&x=2", "secret": SECRET}])
        self.rejects("email address that gets", notices=[{"name": "a", "kind": "email", "to": "a@b.c, d@e.f", "server": "smtp.gmail.com"}])
        self.rejects("one line", notices=[{"name": "a", "kind": "email", "to": "a@b.c", "sender": "x@y.z\nBcc: q@q.q", "server": "smtp.gmail.com"}])
        self.rejects("0 to 90", failover={"backup": "wan0", "share": 95})

    def test_differences_have_names(self):
        old, new = lab(**LAN), lab(**LAN, line_speeds={"wan0": {"down": 9, "up": 2}}, one_to_one=[{"name": "a", "port": "wan0", "public": "203.0.113.5", "address": "10.2.0.10"}], nat_reflection=True)
        self.assertEqual({(c["section"], c["name"], c["what"]) for c in diff.compare(old, new)}, {("line_speeds", "wan0", "added"), ("one_to_one", "a", "added"), ("nat_reflection", "", "added")})

    def test_priorities_only_with_a_line_speed(self):
        items = [{"name": "calls", "services": [lab()["services"][0]["name"]], "level": "last"}]
        self.assertNotIn("dscp", compile_config(parse(lab(priorities=items))))
        self.assertIn("ip dscp set cs1", compile_config(parse(lab(priorities=items, line_speeds={"wan0": {"down": 9, "up": 2}}))))

    # --- lists ---

    def test_reads_common_kinds_of_lists(self):
        text = "; Spamhaus\n1.10.16.0/20 ; SBL256894\n# x\n5.5.5.5\n6.0.0.1 - 6.0.0.9,abc\n7.7.7.9/24 # host bits\n2001:db8::/32\n300.1.1.1\n1.2.3.4.5\nhello 9.9.9.9\n"
        self.assertEqual([f"{a:08x}-{b:08x}" for a, b in lists.parse(text)], ["010a1000-010a1fff", "05050505-05050505", "06000001-06000009", "07070700-070707ff"])
        with self.assertRaisesRegex(ValueError, "no addresses"):
            lists.parse("<html>Sign in</html>")

    def test_downloads_once_a_day_and_keeps_the_old_list(self):
        asked, folder, wanted = [], self.folder / "lists", {"bad": "https://a.org/x"}

        def fetch(url, text="1.1.1.1\n"):
            asked.append(url)
            return text

        lists.update(wanted, folder, fetch, 1000)
        lists.update(wanted, folder, fetch, 2000)
        self.assertEqual(len(asked), 1)
        self.assertEqual(len(lists.ranges("bad", "https://a.org/x", folder)), 1)
        self.assertEqual(lists.ranges("bad", "https://other.org/x", folder), ())
        lists.update(wanted, folder, lambda url: fetch(url, "<html>"), 1000 + lists.EVERY)
        self.assertEqual((lists.state(folder)["bad"]["entries"], "no addresses" in lists.state(folder)["bad"]["problem"]), (1, True))
        self.assertEqual(len(lists.ranges("bad", "https://a.org/x", folder)), 1)
        lists.update({}, folder, fetch, 5000)
        self.assertEqual((lists.state(folder), list(folder.glob("*.txt"))), ({}, []))
        self.assertIn('{"bad": "https://a.org/x"}', lists.render(parse(lab(address_lists=[{"name": "bad", "url": "https://a.org/x"}])))["lists.json"].replace("\n", "").replace("  ", ""))

    # --- DNS, time, devices ---

    def test_dns_settings(self):
        text = services.render(parse(lab(**{**LAN, "network_services": {"lan0": {"dhcp": {"from": "10.1.0.50", "to": "10.1.0.99"}}}}, secure_dns="cloudflare", dnssec=True, time_server={"networks": ["lan0"]}, dns_names=[{"name": "nas", "address": "10.1.0.5"}, {"name": "Home.Lan", "address": "10.1.0.6", "everything": True}])))["dnsmasq.conf"]
        for line in ("host-record=nas,nas.lan,10.1.0.5", "address=/home.lan/10.1.0.6", "dnssec", "dhcp-option=tag:lan0,option:ntp-server,0.0.0.0"):
            self.assertIn(line + "\n", text)

    def test_the_time(self):
        question = b"\x23" + bytes(39) + b"ABCDEFGH"
        answer = local.tell_time(question, 1000.5, lambda: 1001.0, True)
        self.assertEqual((answer[0], answer[1], answer[24:32], len(answer)), (0x24, 3, b"ABCDEFGH", 48))
        self.assertEqual(struct.unpack("!II", answer[32:40]), (local._SINCE_1900 + 1000, 1 << 31))
        self.assertEqual(local.tell_time(question, 1, lambda: 1, False)[:2], b"\xe4\x10")  # not to be trusted
        for bad in (b"", bytes(48), b"\x24" + bytes(47)):  # an answer must not get an answer
            self.assertIsNone(local.tell_time(bad, 1, lambda: 1, True))
        self.assertIsInstance(local.clock_is_right(), bool)

    def test_questions_for_everyone(self):
        head = struct.pack("!HHHHHH", 0, 0, 2, 0, 0, 0)
        question = lambda bits: head + b"\x04_ipp\x05local\0\0\x0c" + bits + b"\x01a\xc0\x0c\0\x01" + bits  # noqa: E731
        self.assertEqual(local.for_everyone(question(b"\x80\x01")), question(b"\0\x01"))
        answer = b"\0\0\x84\0" + bytes(20)
        self.assertEqual(local.for_everyone(answer), answer)
        for broken in (b"", question(b"\x80\x01")[:-3], head + b"\x3f"):
            self.assertIsNone(local.for_everyone(broken))

    # --- telling others ---

    def test_dynamic_dns(self):
        (self.folder / "p").write_text("t0ken\n")
        asked, address, status = [], ["1.2.3.4"], {}

        def call(url, data=None, headers=None, method=None):
            asked.append((method, url, headers))
            if "checkip" in url:
                return address[0] + "\n"
            if "cloudflare" in url:
                if "/zones?name=home.my.org" in url:
                    return '{"success": true, "result": []}'
                return json.dumps({"success": True, "result": [{"id": "77"}]})
            return "nochg 1.2.3.4" if "no-ip" in url else "OK"

        entries = [{"name": n, "provider": p, "host": h, "user": "me", "secret": "p"} for n, p, h in (("a", "duckdns", "x.duckdns.org"), ("b", "noip", "x.ddns.net"), ("c", "cloudflare", "home.my.org"))]
        names = reporter.Names(entries, status, self.folder, call, self.folder)
        names.once(1000)
        self.assertEqual({name: (s["ok"], s["text"]) for name, s in status.items()}, dict.fromkeys("abc", (True, "1.2.3.4")))
        urls = [url for _, url, _ in asked]
        self.assertIn("https://www.duckdns.org/update?domains=x&token=t0ken&ip=1.2.3.4", urls)
        self.assertIn({"Authorization": "Basic " + b64encode(b"me:t0ken").decode()}, [h for _, _, h in asked])
        self.assertIn(("PATCH", "https://api.cloudflare.com/client/v4/zones/77/dns_records/77"), [a[:2] for a in asked])
        asked.clear()
        names.once(1300)
        self.assertEqual(len(asked), 1)  # nothing new
        reporter.Names(entries, {}, self.folder, call, self.folder).once(1400)
        self.assertEqual(len(asked), 2)  # nor after a restart
        address[0] = "5.6.7.8"
        names.once(9000)
        self.assertEqual(status["a"]["text"], "5.6.7.8")
        address[0] = "192.168.1.1"
        names.once(9900)
        self.assertIn("not a public address", status["a"]["text"])

    def test_a_password_never_shows_in_the_status(self):
        (self.folder / "p").write_text("https://hooks.example.org/s3cret path\n")
        with self.assertRaises(ValueError) as caught:
            reporter.send({"kind": "webhook", "secret": "p"}, "a", "b", self.folder)
        self.assertNotIn("s3cret", str(caught.exception))
        with self.assertRaisesRegex(ValueError, "type it again"):
            reporter.send({"kind": "webhook", "secret": "gone"}, "a", "b", self.folder)

    def test_notices(self):
        with sqlite3.connect(self.folder / "m.db") as db:
            db.execute("create table events (t integer, kind text, detail text)")
        db.close()

        def happens(*event):
            with sqlite3.connect(self.folder / "m.db") as db:
                db.execute("insert into events values (?, ?, ?)", event)
            db.close()

        sent, broken, status = [], [], {}

        def sender(entry, subject, text):
            if broken:
                raise ValueError("no answer")
            sent.append((entry["name"], subject, text))

        entries = [{"name": "me", "events": ["internet"]}, {"name": "all", "events": ["internet", "device"]}]
        (self.folder / "last-event").write_text("100")
        notices = reporter.Notices(entries, status, self.folder, self.folder / "m.db", sender, "fw")
        happens(50, "internet_gone", "")
        happens(150, "new_device", '["02:00:00:00:00:01", "10.1.0.9", "lan0"]')
        happens(151, "something", "")
        notices.once(200)
        self.assertEqual([(name, "10.1.0.9" in text) for name, _, text in sent], [("all", True)])
        broken.append(1)
        happens(300, "internet_gone", "")
        notices.once(301)
        self.assertEqual((status["me"]["ok"], status["me"]["text"]), (False, "no answer"))
        happens(400, "internet_back", "100")
        broken.clear()
        notices.once(400)  # without internet nothing can be sent, so both arrive later
        self.assertEqual(sent[1][2].count("\n"), 1)
        self.assertIn("after 1 min 40 s", sent[1][2])
        self.assertEqual(len(sent), 3)
        notices.test(500)
        notices.once(500)
        self.assertEqual(len(sent), 5)

    def test_how_busy_the_machine_is(self):
        for name in ("thermal/thermal_zone0", "hwmon/hwmon1"):
            (self.folder / name).mkdir(parents=True)
        (self.folder / "stat").write_text("cpu  100 0 100 800 0 0 0 0 0 0\n")
        (self.folder / "meminfo").write_text("MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable:   250 kB\n")
        (self.folder / "thermal/thermal_zone0/temp").write_text("48000\n")
        (self.folder / "hwmon/hwmon1/temp2_input").write_text("-274000\n")
        machine = monitor.Health(self.folder, self.folder)
        self.assertEqual(machine.take(), (None, 75.0, 48.0))
        (self.folder / "stat").write_text("cpu  175 0 100 825 0 0 0 0 0 0\n")
        self.assertEqual(machine.take()[0], 75.0)
        self.assertEqual([machine.too_hot(heat) for heat in (None, 89, 91, 95, 85, 91, 70, 92)], [None, None, "91 degrees Celsius", None, None, None, None, "92 degrees Celsius"])
        database = monitor.Database(self.folder)
        for n in range(20):
            database.minute(1_800_000_000 + n * 60, 1, 1, 5.0, 1, 0, 1)
            database.health(1_800_000_000 + n * 60, n, 50.0, None)
        rows = monitor.Reader(self.folder, self.folder, lambda: 1_800_001_200).series("hour")["rows"]
        self.assertEqual((len(rows), rows[3][7:]), (20, [3.0, 50.0, None]))
        self.assertEqual(monitor.Health(self.folder / "x", self.folder / "x").take(), (None, None, None))

    def test_commands_for_finding_faults(self):
        flows = [monitor.Flow(1, "10.1.0.5", "1.1.1.1", 443, 5, 9000, 6), monitor.Flow(2, "10.1.0.6", "9.9.9.9", 53, 5, 1, 17)]
        with mock.patch.object(monitor, "open_flows", return_value=flows):
            self.assertRegex(terminal.run("connections"), r"(?s)^2 open.*tcp  10.1.0.5 +1.1.1.1 443 +9,000 down +5 up\nudp")
            self.assertNotIn("9.9.9.9", terminal.run("connections 10.1.0.5"))
        for text in ("capture nowhere", "capture lo -w", "capture lo 99999", "capture lo host", "connections all", "reach google.com 0", "reach -x 1"):
            with self.assertRaises(terminal.TerminalError):
                terminal.run(text)
        self.assertIn("nothing listens", terminal.run("reach 127.0.0.1 1"))
        with mock.patch("subprocess.Popen") as run:
            run.return_value.communicate.return_value, run.return_value.returncode = ("IP a > b", ""), 0
            self.assertEqual(terminal.run("capture lo 10.1.0.5 443 tcp"), "IP a > b")
            self.assertEqual(run.call_args[0][0][-2:], ["lo", "host 10.1.0.5 and port 443 and tcp"])

    def test_lines_for_syslog(self):
        line = reporter.line_of({"__REALTIME_TIMESTAMP": "1700000000123456", "PRIORITY": "4", "MESSAGE": "a\nb", "SYSLOG_IDENTIFIER": "kernel", "_TRANSPORT": "kernel"}, "fw")
        self.assertEqual(line, b"<4>1 2023-11-14T22:13:20.123Z fw kernel - - - a b")
        self.assertTrue(reporter.line_of({"MESSAGE": [104, 105], "PRIORITY": None}, "fw").endswith(b"- - - hi"))

    def test_the_setting_of_the_service(self):
        found = reporter.render(parse(lab(syslog={"server": "10.1.0.5"}, dynamic_dns=[{"name": "a", "provider": "duckdns", "host": "x", "secret": SECRET}])))["report.json"]
        self.assertEqual(json.loads(found)["syslog"], {"server": "10.1.0.5", "port": 514, "protocol": "udp"})
        self.assertEqual(reporter.render(parse(lab())), {})
