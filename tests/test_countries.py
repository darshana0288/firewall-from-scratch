import json
import tempfile
import time
import unittest
from pathlib import Path

from fwcore import countries
from fwcore.compiler import compile_config
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab

CODES = [a + b for a in "ABCDEFGH" for b in "ABCDEFGHIJKLMNOPQRSTUVW"]
LIST = "\n".join([f"10.{n}.0.0,10.{n}.0.255,{code}" for n, code in enumerate(CODES)] + ["11.0.0.0,11.0.0.255,AA", "11.0.1.0,11.0.1.255,AA", "0.0.0.0,0.1.1.1,ZZ", "2001:db8::,2001:db8::1,AA"])
JAN = time.mktime((2027, 1, 2, 12, 0, 0, 0, 0, 0))


class CountriesTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name) / "countries"

    def test_reads_the_list(self):
        found = countries.parse(LIST)
        self.assertEqual(len(found), len(CODES))
        self.assertEqual(found["AA"], [(10 << 24, (10 << 24) + 255), (11 << 24, (11 << 24) + 511)])
        for wrong in ("", "<html>", "1.0.0.9,1.0.0.1,AA", LIST + "\n1.2.3,4.5.6.7,AA"):
            with self.assertRaises(ValueError):
                countries.parse(wrong)

    def test_takes_last_month_while_this_one_is_missing_and_keeps_the_old_list(self):
        asked = []

        def fetch(url, there=("2026-12",)):
            asked.append(url[-14:-7])
            if asked[-1] not in there:
                raise OSError("404")
            return LIST

        found = countries.update(self.folder, fetch, JAN)
        self.assertEqual((asked, found["month"], found["problem"]), (["2027-01", "2026-12"], "2026-12", None))
        self.assertEqual(countries.ranges(["AA", "AB", "XX"], self.folder), ((10 << 24, (10 << 24) + 255), ((10 << 24) + (1 << 16), (10 << 24) + (1 << 16) + 255), (11 << 24, (11 << 24) + 511)))
        # A month later nothing can be reached.
        found = countries.update(self.folder, lambda url: fetch(url, ()), JAN + 31 * 86400)
        self.assertEqual((found["month"], found["problem"]), ("2026-12", "404"))
        self.assertEqual(found["updated"], int(JAN))  # so the engine does not load it again
        self.assertTrue(countries.ranges(["AA"], self.folder))
        self.assertEqual(countries.update(self.folder, lambda url: fetch(url, ("2027-02",)), JAN + 31 * 86400)["month"], "2027-02")

    def test_finds_the_country_of_an_address(self):
        found = countries.Lookup(self.folder)
        self.assertEqual(found.countries(["11.0.0.1"]), {})
        countries.update(self.folder, lambda url: LIST, JAN)
        self.assertEqual(found.countries(["11.0.0.1", "11.0.1.255", "11.0.2.0", "10.1.0.7", "192.168.1.1", "0.0.0.0", "fe80::1", ""]), {"11.0.0.1": "AA", "11.0.1.255": "AA", "10.1.0.7": "AB"})

    def test_a_damaged_file_is_harmless(self):
        self.folder.mkdir()
        (self.folder / "AA.txt").write_text("5-1\n1-2; drop\n99999999999-1\n7-9\n4294967295-4294967296\n")
        self.assertEqual(countries.ranges(["AA"], self.folder), ((7, 9),))

    def test_rules(self):
        for item, chains in (({"codes": ["NL"]}, (1, 2)), ({"codes": ["NL"], "incoming": False}, (0, 1)), ({"codes": ["NL"], "outgoing": False}, (1, 1))):
            script = compile_config(parse(lab(countries=item)), None, ((1, 2),))
            inbound, forward = script.split("chain forward")
            self.assertEqual((inbound.count("counter drop comment \"country\""), forward.count("counter drop comment \"country\"")), chains)
            self.assertIn("elements = { 0.0.0.1-0.0.0.2 }", script)
        self.assertIsNone(parse(lab(countries={"codes": []})).countries)
        only_shown = parse(lab(countries={"show": True}))
        self.assertNotIn("countries", compile_config(only_shown))
        self.assertIn(countries.COUNTRIES_FILE, countries.render(only_shown))
        for wrong, message in (({"codes": ["nl"]}, "country code"), ({"codes": ["NL"], "incoming": False, "outgoing": False}, "one direction"), ({"show": 1}, "true or false")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(lab(countries=wrong))

    def test_the_engine_uses_a_new_list(self):
        kernel, now = FakeKernel(), [100.0]
        engine = Engine(Store(self.folder.parent), kernel, lambda: now[0])
        self.assertIsNone(engine.follow_countries())
        engine.apply(json.dumps(lab(countries={"codes": ["AU"]})), 600)
        engine.follow_countries()
        self.assertNotIn("1.0.0.0-1.0.0.255", kernel.script)
        kernel.list_date = 5
        self.assertEqual(engine.follow_countries(), 10)
        self.assertIn("1.0.0.0-1.0.0.255", kernel.script)
        loaded = kernel.script
        engine.follow_countries()
        self.assertIs(kernel.script, loaded)


if __name__ == "__main__":
    unittest.main()
