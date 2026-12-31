import json
import struct
import tempfile
import time
import unittest
from pathlib import Path

from fwcore import filter, monitor
from fwcore.model import parse
from fwcore.monitor import UNKNOWN, Activity, Database, Flow, Reader, app_of, internet_ports, port_bytes, read_flow, render, site_of, summary
from tests.test_model import lab

NOW = 1_800_000_000 // 3600 * 3600 + 1800
PC, OTHER, SERVER = "10.1.0.10", "10.9.0.5", "151.101.1.1"


def config(**more):
    return parse(lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={"lan0": {}}, **more))


class MachineTest(unittest.TestCase):
    def test_finds_the_internet_port_and_its_bytes(self):
        routes = ("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
                  "eth0 00000000 016013AC 0003 0 0 100 00000000 0 0 0\neth0 006013AC 00000000 0001 0 0 100 00F0FFFF 0 0 0\neth1 000A0A0A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n")
        self.assertEqual((internet_ports(routes), internet_ports("")), ({"eth0"}, set()))
        numbers = "head\nhead\n    lo: 5 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n  eth0:1000 2 0 0 0 0 0 0 300 4 0 0 0 0 0 0\n  eth1: 7 0 0 0 0 0 0 0 7 0 0 0 0 0 0 0\n"
        self.assertEqual((port_bytes(numbers, {"eth0"}), port_bytes(numbers, set())), ((1000, 300), (0, 0)))

    def test_a_site_that_never_answers_does_not_count_as_lost(self):
        self.assertEqual(summary([{"a": 10, "b": None}, {"a": 20, "b": None}]), (15, 2, 0))
        self.assertEqual(summary([{"a": 10}, {"a": None}]), (10, 2, 1))
        self.assertEqual(summary([{"a": None, "b": None}]), (None, 2, 2))
        self.assertEqual(summary([]), (None, 0, 0))

    def test_reads_a_connection_from_the_kernel(self):
        def part(kind, body):
            return struct.pack("=HH", len(body) + 4, kind) + body + bytes(-len(body) % 4)

        def number(value):
            return part(1, struct.pack("!Q", 9)) + part(2, struct.pack("!Q", value))

        ip = part(0x8001, part(1, bytes([10, 1, 0, 10])) + part(2, bytes([151, 101, 1, 1])))
        whole = part(0x8001, ip + part(0x8002, part(1, b"\6") + part(3, struct.pack("!H", 443)))) + part(0x8009, number(500)) + part(0x800A, number(90_000)) + part(12, b"\0\0\0\7")
        flow = read_flow(whole)
        self.assertEqual(flow[1:], (PC, SERVER, 443, 500, 90_000, 6))
        for bad in (b"", b"\0", whole[:20], bytes(40), part(1, b"")):
            self.assertIsNone(read_flow(bad))


class SiteTest(unittest.TestCase):
    def test_groups_servers_by_site_and_app(self):
        for name, site, app in (("www.youtube.com", "youtube.com", "YouTube"), ("rr3---sn-x.googlevideo.com", "googlevideo.com", "YouTube"),
                                ("youtubei.googleapis.com", "youtubei.googleapis.com", "YouTube"), ("fonts.googleapis.com", "googleapis.com", "Gmail and Google"),
                                ("a.b.teams.microsoft.com", "teams.microsoft.com", "Microsoft Teams"), ("www.bbc.co.uk", "bbc.co.uk", None),
                                ("news.ycombinator.com", "ycombinator.com", None), ("t.co", "t.co", None)):
            self.assertEqual((site_of(name), app_of(site_of(name))), (site, app))


class ActivityTest(unittest.TestCase):
    def setUp(self):
        self.activity = Activity(lambda: NOW)
        self.activity.watch(["10.1.0.0/24"])

    def flow(self, up, down, key="a", source=PC, destination=SERVER, port=443):
        return Flow(key, source, destination, port, up, down)

    def test_counts_only_what_is_new(self):
        self.activity.learn(PC, "www.Reddit.com", SERVER)
        self.activity.count([self.flow(100, 1000)])
        self.activity.count([self.flow(150, 1500)])
        self.activity.ended(self.flow(160, 1600))
        self.assertEqual(self.activity.take(), [(NOW - 1800, PC, "reddit.com", 1600, 160)])
        self.assertEqual(self.activity.take(), [])
        self.activity.count([])
        self.activity.ended(self.flow(5, 6, key="short"))  # began and ended between two counts
        self.assertEqual(self.activity.take(), [(NOW - 1800, PC, "reddit.com", 6, 5)])

    def test_the_speed_of_each_device(self):
        self.assertEqual(self.activity.speeds(5), {})
        self.activity.count([self.flow(up=1000, down=5000)])
        self.assertEqual(list(self.activity.speeds(10).values()), [[8000, 1600]])
        self.assertEqual(self.activity.speeds(20), {})

    def test_only_watched_devices_and_the_internet_count(self):
        self.activity.count([self.flow(1, 1, "a", OTHER), self.flow(1, 1, "b", destination="10.2.0.10"), self.flow(1, 1, "c", destination="224.0.0.251"), self.flow(1, 1, "d", destination="9.9.9.9", port=53)])
        self.assertEqual(self.activity.take(), [])
        self.activity.count([self.flow(1, 1, "e")])
        self.assertEqual(self.activity.take()[0][2], UNKNOWN)
        self.activity.watch([])
        self.activity.count([self.flow(9, 9, "e")])
        self.activity.ended(self.flow(9, 9, "f"))
        self.assertEqual(self.activity.take(), [])

    def test_the_name_that_this_device_asked_for_counts(self):
        self.activity.learn("10.1.0.11", "other.example.com", SERVER)
        self.activity.learn(PC, "www.reddit.com", SERVER)
        self.activity.learn("10.1.0.11", "other.example.com", SERVER)
        self.activity.count([self.flow(1, 1)])
        self.assertEqual(self.activity.take()[0][2], "reddit.com")


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.reader = Reader(self.folder, self.folder, lambda: NOW)

    def test_without_a_monitor_there_is_nothing_to_show(self):
        self.assertIsNone(self.reader.live())
        self.assertEqual((self.reader.series("day")["rows"], self.reader.series("day")["month"]), ([], [0, 0]))
        self.assertEqual(self.reader.activity(24)["sites"], [])

    def test_the_connection_over_time(self):
        data = Database(self.folder)
        for n in range(20):
            data.minute(NOW - 1200 + n * 60, 100, 10, 20.0 if n < 10 else None, 6, 0 if n < 10 else 6, n)
        hour = self.reader.series("hour")
        self.assertEqual((len(hour["rows"]), hour["rows"][0], hour["month"]), (20, [NOW - 1200, 100, 10, 20.0, 6, 0, 0, None, None, None], (2000, 200)))
        self.assertEqual(sum(row[1] for row in self.reader.series("week")["rows"]), 2000)
        self.assertEqual(self.reader.series("month")["rows"][-1][6], 19)
        with self.assertRaises(Exception):  # noqa: B017
            self.reader._ask("delete from days") or self.fail("written")

    def test_a_new_device_is_noted_once_and_not_at_the_start(self):
        data = Database(self.folder)
        phone = ("aa:00:00:00:00:02", "10.1.0.6", "lan0")
        data.devices(100, [("aa:00:00:00:00:01", "10.1.0.5", "lan0")])
        self.assertEqual(self.reader.events(), [])
        for t in (200, 300):
            data.devices(t, [phone])
        self.assertEqual([(e["time"], e["kind"], json.loads(e["detail"])) for e in self.reader.events()], [(200, "new_device", list(phone))])
        data.event(200 + 31 * 86400, "internet_gone")
        self.assertEqual([e["kind"] for e in self.reader.events()], ["internet_gone"])

    def test_old_records_go_away(self):
        data = Database(self.folder)
        rows = [(NOW - 1800, PC, "reddit.com", 50, 5), (NOW - 1800 - 3600, PC, "youtube.com", 900, 9), (NOW - 1800 - 3 * 86400, PC, "old.com", 1, 1), (NOW - 1800, "10.1.0.11", "youtube.com", 100, 1)]
        data.activity(rows, NOW, 7)
        found = self.reader.activity(24 * 7)
        self.assertEqual([(s[0], s[1], s[3]) for s in found["sites"]], [("youtube.com", 1000, 2), ("reddit.com", 50, 1), ("old.com", 1, 1)])
        self.assertEqual([a[0] for a in found["apps"]], ["YouTube", "Reddit"])
        self.assertEqual([d[:3] for d in found["devices"]], [[PC, 951, 15], ["10.1.0.11", 100, 1]])
        self.assertEqual([row[1] for row in self.reader.activity(24, PC)["hours"]], ["reddit.com", "youtube.com"])
        data.activity([], NOW, 1)
        self.assertNotIn("old.com", [s[0] for s in self.reader.activity(24 * 30)["sites"]])
        self.assertNotIn(b"old.com", (self.folder / "monitor.db").read_bytes())  # also not in the free space of the file


class RenderTest(unittest.TestCase):
    def test_nothing_is_recorded_unless_a_network_is_chosen(self):
        for off in (config(), config(activity={"networks": []})):
            self.assertEqual((render(off), filter.render(off)), ({}, {}))
        on = config(activity={"networks": ["lan0"], "days": 1})
        self.assertEqual(json.loads(render(on)[monitor.ACTIVITY_FILE]), {"networks": ["10.1.0.0/24"], "days": 1})
        self.assertEqual(json.loads(filter.render(on)[filter.FILTER_FILE]), {"watch": ["lan0"], "watch_addresses": ["10.1.0.0/24"]})

    def test_names_go_to_the_monitor_only_for_watched_devices(self):
        told = []
        names = filter.Names(["10.1.0.0/24"], lambda *found: told.append(found))
        for line in (f"7 {PC}/4000 query[A] www.Reddit.com from {PC}", f"7 {PC}/4000 forwarded www.reddit.com to 127.0.0.1", f"7 {PC}/4000 reply www.reddit.com is <CNAME>",
                     f"7 {PC}/4000 reply reddit.map.fastly.net is {SERVER}", f"8 {OTHER}/4000 query[A] secret.com from {OTHER}", f"8 {OTHER}/4000 cached secret.com is {SERVER}",
                     f"9 {PC}/4001 query[A] ads.com from {PC}", f"9 {PC}/4001 config ads.com is NXDOMAIN"):
            names.line(f"dnsmasq[5]: {line}\n")
        self.assertEqual(told, [(PC, "www.reddit.com", SERVER)])


if __name__ == "__main__":
    time.tzset()
    unittest.main()
