import json
import os
import tempfile
import unittest
from pathlib import Path

from fwcore import filter, safesearch
from fwcore.filter import CANARIES, Counter, Lists, Names, Sites, read_list, servers

BIG = "\n".join(f"ad{n}.example.net" for n in range(200))


class NamesTest(unittest.TestCase):
    def test_only_domains_come_out_of_a_list(self):
        text = "# comment\nAds.Example.com\nads.example.org # why\n\ncom\nserver=/x.com/\na b.com\n1.2.3.4\n../x.com\nx.com/#\n_dmarc.x.com\n"
        self.assertEqual(read_list(text), {"ads.example.com", "ads.example.org", "_dmarc.x.com"})

    def test_an_allowed_name_works_with_everything_under_it(self):
        lines = servers({"ads.shop.com", "shop.com", "tracker.net", "a.tracker.net"}, ["shop.com", "good.tracker.net"], []).splitlines()
        self.assertEqual([x for x in lines if "shop" in x or "tracker" in x],
                         ["server=/a.tracker.net/", "server=/tracker.net/", "server=/good.tracker.net/#", "server=/shop.com/#"])

    def test_an_allowed_name_wins_over_the_same_blocked_name(self):
        lines = servers({"tiktok.com"}, ["tiktok.com", "a.net"], ["a.net", "www.tiktok.com"]).splitlines()
        self.assertEqual([x for x in lines if "tiktok" in x or "a.net" in x], ["server=/www.tiktok.com/", "server=/a.net/#", "server=/tiktok.com/#"])

    def test_own_names_and_canaries_are_always_blocked(self):
        text = servers(set(), [], ["casino.example"])
        for name in ("casino.example", *CANARIES):
            self.assertIn(f"server=/{name}/\n", text)


class SafeSearchTest(unittest.TestCase):
    PACKET = b"\x12\x34\x01\x00\0\1\0\0\0\0\0\0"

    def question(self, name, kind=1):
        return self.PACKET + b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0" + bytes([0, kind, 0, 1])

    def test_a_blocked_site_stays_blocked(self):
        strict = safesearch.names(["search", "youtube"])
        text = servers({"youtube.com"}, [], [], safe=strict)
        self.assertIn("server=/www.google.com/127.0.0.1#5303\n", text)
        self.assertNotIn("www.youtube.com", text)
        for allow in ("youtube.com", "www.youtube.com"):  # allowing it does not turn off the strict one
            self.assertIn("server=/www.youtube.com/127.0.0.1#5303\n", servers({"youtube.com"}, [allow], [], safe=strict))
            self.assertNotIn("server=/www.youtube.com/#", servers({"youtube.com"}, [allow], [], safe=strict))

    def test_answers_with_the_strict_server(self):
        asked, now, works = [], [0], [True]

        def ask(packet):
            name, _, end = safesearch.question_of(packet)
            asked.append(name)
            # An answer with another name in front of the address.
            return packet[:2] + b"\x81\x80\0\1\0\2\0\0\0\0" + packet[12:end] + b"\xc0\x0c\0\5\0\1\0\0\0\1\0\3\1a\0" + b"\1a\0\0\1\0\1\0\0\0\1\0\4\5\6\7\x08" if works[0] else None

        safe = safesearch.Safe(["search"], ask, lambda: now[0])
        for _ in range(2):
            answer = safe.answer(self.question("WWW.Bing.com"))
            self.assertEqual((answer[:2], answer[3], safesearch.addresses_in(answer)), (b"\x12\x34", 0x80, ["5.6.7.8"]))
        self.assertEqual(asked, ["strict.bing.com"])
        self.assertEqual(safesearch.addresses_in(safe.answer(self.question("www.bing.com", 28))), [])
        works[0], now[0] = False, 1000
        self.assertEqual(safesearch.addresses_in(safe.answer(self.question("www.bing.com"))), ["5.6.7.8"])  # the old one
        self.assertEqual(safe.answer(self.question("www.google.com"))[3], 0x82)  # a failure, not the normal server
        safe.answer(self.question("links.duckduckgo.com"))
        self.assertEqual(asked[-1], "links.duckduckgo.com")
        for broken in (b"", b"x" * 12, b"x" * 40, self.question("www.bing.com")[:-3]):
            self.assertIsNone(safe.answer(broken))


class SitesTest(unittest.TestCase):
    def test_the_addresses_of_chosen_sites_are_kept_per_device(self):
        with tempfile.TemporaryDirectory() as folder:
            now, file = [1_800_000_000], Path(folder) / "sites.json"
            sites = Sites(file, ["googlevideo.com"], lambda: now[0])
            line = Names(["0.0.0.0/0"], sites.add).line
            for n, (name, address) in enumerate((("R1.googlevideo.com", "142.250.1.1"), ("google.com", "142.250.1.2"), ("notgooglevideo.com", "142.250.1.3"), ("r2.googlevideo.com", "10.1.0.1"))):
                line(f"dnsmasq[7]: {n} 10.1.0.5/4000 query[A] {name} from 10.1.0.5")
                line(f"dnsmasq[7]: {n} 10.1.0.5/4000 reply {name} is {address}")
            sites.save()
            wanted = {"10.1.0.5": {"googlevideo.com": ["142.250.1.1"]}}
            self.assertEqual(json.loads(file.read_text()), wanted)
            again = Sites(file, ["googlevideo.com"], lambda: now[0])  # the service started again
            again.save()
            self.assertEqual(json.loads(file.read_text()), wanted)
            now[0] += 13 * 3600
            again.save()
            self.assertEqual(json.loads(file.read_text()), {})
            for n in range(Sites.MOST + 5):
                again.add("10.1.0.5", "googlevideo.com", f"142.250.{n // 250}.{n % 250}")
            again.save()
            self.assertEqual(len(json.loads(file.read_text())["10.1.0.5"]["googlevideo.com"]), Sites.MOST)


class CounterTest(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.counter = Counter(lambda: self.now)

    def feed(self, *lines):
        for line in lines:
            self.counter.line(f"dnsmasq[12]: {line}\n")

    def test_counts_what_was_asked_and_blocked(self):
        self.feed("1 10.1.0.10/4000 query[A] ads.example.com from 10.1.0.10", "1 10.1.0.10/4000 config ads.example.com is NXDOMAIN",
                  "2 10.1.0.10/4001 query[AAAA] ads.example.com from 10.1.0.10", "2 10.1.0.10/4001 config ads.example.com is NXDOMAIN",
                  "3 10.1.0.11/4001 query[HTTPS] example.org from 10.1.0.11", "3 10.1.0.11/4001 forwarded example.org to 127.0.0.1",
                  "3 10.1.0.11/4001 reply example.org is NXDOMAIN", "using nameserver 127.0.0.1#53", "")
        shown = self.counter.show()
        self.assertEqual((shown["asked"], shown["blocked"], shown["names"]), (3, 2, [("ads.example.com", 2)]))
        self.assertEqual(shown["devices"], [["10.1.0.10", 2, 2], ["10.1.0.11", 1, 0]])
        self.assertEqual(shown["recent"], [{"time": self.now, "device": "10.1.0.10", "name": "ads.example.com"}])

    def test_a_new_day_starts_at_zero(self):
        self.feed("1 10.1.0.10/4000 query[A] a.example.com from 10.1.0.10")
        self.now += 24 * 3600
        self.assertEqual(self.counter.show()["asked"], 0)

    def test_strange_names_are_not_shown_and_memory_has_a_limit(self):
        self.feed("1 10.1.0.10/4000 config <script>.com is NXDOMAIN")
        self.assertEqual((self.counter.show()["blocked"], self.counter.show()["names"]), (1, []))
        for n in range(filter.MOST_NAMES + 10):
            self.feed(f"1 10.1.{n // 250}.{n % 250}/1 config a{n}.example.com is NXDOMAIN")
        self.assertLessEqual(len(self.counter.names), filter.MOST_NAMES)
        self.assertLessEqual(len(self.counter.devices), filter.MOST_NAMES)


class ListsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now, self.answers, self.asked = Path(folder.name), 1_800_000_000, {}, []

        def fetch(url):
            self.asked.append(url)
            answer = self.answers.get(url, BIG)
            if isinstance(answer, Exception):
                raise answer
            return answer

        self.lists = Lists(self.folder, ["ads"], fetch, lambda: self.now)

    def test_fetches_once_a_day(self):
        self.assertTrue(self.lists.update())
        self.assertEqual(self.asked, [filter.URLS["ads"], filter.URLS["bypass"]])
        self.assertEqual(len(self.lists.names(self.lists.wanted)), 200)
        self.assertFalse(self.lists.update())
        self.now += filter.UPDATE_SECONDS + 1
        self.assertTrue(self.lists.update())
        self.assertEqual(self.lists.show()["ads"], {"updated": self.now, "problem": None})

    def test_a_failed_update_keeps_the_old_list_and_tries_again_later(self):
        self.lists.update()
        for bad in (OSError("no internet"), "<html>Please sign in to this WiFi</html>", ""):
            self.answers = {filter.URLS["ads"]: bad}
            self.now += filter.UPDATE_SECONDS + 1
            with self.assertLogs("fwcore"):
                self.lists.update()
            self.assertEqual(len(self.lists.names(self.lists.wanted)), 200)
            self.assertTrue(self.lists.show()["ads"]["problem"])
            count = len(self.asked)
            self.assertFalse(self.lists.update())
            self.assertEqual(len(self.asked), count)
        self.answers = {}
        self.now += filter.RETRY_SECONDS + 1
        self.assertTrue(self.lists.update())
        self.assertIsNone(self.lists.show()["ads"]["problem"])


class RenderTest(unittest.TestCase):
    def test_the_file_holds_what_the_service_needs(self):
        from fwcore.model import parse
        from tests.test_model import lab

        port = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}
        self.assertEqual(filter.render(parse(lab(**port))), {})
        self.assertEqual(filter.render(parse(lab(**port, dns_filter={"allow": ["a.example.com"]}))), {})  # no network uses it
        text = filter.render(parse(lab(**port, dns_filter={"networks": ["lan0"], "block": ["*.Bad.example."]})))[filter.FILTER_FILE]
        self.assertEqual(json.loads(text), {"networks": ["lan0"], "lists": ["ads"], "allow": [], "block": ["bad.example"], "apps": [], "own": ["bad.example"]})


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
