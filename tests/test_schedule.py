import datetime
import json
import os
import tempfile
import time
import unittest
from unittest import mock
from zoneinfo import ZoneInfo

from fwcore.audit import Audit
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.schedule import DAYS, Schedule, is_on
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import lab, rule

PLACE = "America/New_York"


def at(text: str) -> float:
    return datetime.datetime.fromisoformat(text).replace(tzinfo=ZoneInfo(PLACE)).timestamp()


def night(**changes):
    return {"days": list(DAYS), "from": "21:00", "to": "07:00", **changes}


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        zone = mock.patch.dict(os.environ, {"TZ": PLACE})
        zone.start()
        time.tzset()
        self.addCleanup(time.tzset)
        self.addCleanup(zone.stop)

    def on(self, schedule, *times):
        return [is_on(schedule, time.localtime(at(text))) for text in times]

    def test_start_and_end(self):
        lunch = Schedule(("wed",), 12 * 60, 13 * 60)  # 2026-12-30 is a Wednesday
        self.assertEqual(self.on(lunch, "2026-12-30T11:59", "2026-12-30T12:00", "2026-12-30T12:59", "2026-12-30T13:00", "2026-12-31T12:30"), [False, True, True, False, False])

    def test_over_midnight_the_day_is_the_one_it_starts_on(self):
        late = Schedule(("wed",), 21 * 60, 7 * 60)
        self.assertEqual(self.on(late, "2026-12-30T06:00", "2026-12-30T21:00", "2026-12-31T06:59", "2026-12-31T07:00", "2026-12-31T21:00"), [False, True, True, False, False])
        whole = Schedule(("sun",), 0, 0)  # from midnight to midnight; Sunday night is where the week starts again
        self.assertEqual(self.on(whole, "2027-01-02T23:59", "2027-01-03T00:00", "2027-01-03T23:59", "2027-01-04T00:00"), [False, True, True, False])

    def test_daylight_saving_time(self):
        late = Schedule(DAYS, 21 * 60, 7 * 60)
        # The night of 14 March 2027 is an hour shorter, that of 7 November an hour longer.
        for night, hours in (("2027-03-13", 9), ("2027-11-06", 11), ("2027-06-01", 10)):
            start = at(f"{night}T21:00")
            states = [is_on(late, time.localtime(start + hour * 3600 + minute)) for hour, minute in ((0, -1), (0, 0), (hours, -1), (hours, 0))]
            self.assertEqual(states, [False, True, True, False], night)

    def test_wrong_schedules_are_refused(self):
        for changes, message in (({"days": []}, "at least one day"), ({"days": ["Monday"]}, "not one of"), ({"from": "9:00"}, "hours and minutes"),
                                 ({"to": "24:00"}, "hours and minutes"), ({"to": None}, "hours and minutes"), ({"x": 1}, "unknown field")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(lab(rules=[rule(schedule=night(**changes))]))

    def test_the_engine_follows_the_clock(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        now, kernel, store = [at("2026-12-30T20:59")], FakeKernel(), Store(folder.name)
        audit = Audit(store.directory / "audit.log", lambda: now[0])
        engine = Engine(store, kernel, lambda: now[0], audit, lambda: now[0])
        self.assertIsNone(engine.follow_schedules())
        text = json.dumps(lab(rules=[rule(name="bedtime", action="deny", schedule=night()), rule(name="all")]))
        token = engine.apply(text)["token"]
        now[0] += 10
        engine.confirm(token, now[0] - 1)
        loaded, ended = kernel.script, kernel.ended
        self.assertNotIn("rule bedtime", loaded)
        self.assertEqual(engine.follow_schedules(), 50)
        self.assertIs(kernel.script, loaded)  # nothing to do, so nothing is loaded
        now[0] = at("2026-12-30T21:00")
        engine.follow_schedules()
        self.assertIn("rule bedtime", kernel.script)
        self.assertEqual(kernel.ended, ended + 1)  # an open video stops too
        now[0] = at("2026-12-31T07:00")
        engine.follow_schedules()
        self.assertNotIn("rule bedtime", kernel.script)
        self.assertEqual(kernel.ended, ended + 1)  # nothing has to stop when a block ends
        self.assertEqual([e["detail"] for e in audit.read(10) if e["event"] == "schedule"], ["bedtime is off", "bedtime is on"])
        # After a restart at another time of the day.
        now[0] = at("2026-12-31T22:00")
        Engine(store, kernel, lambda: now[0], audit, lambda: now[0]).follow_schedules()
        self.assertIn("rule bedtime", kernel.script)

    def test_friction_mode_cuts_the_device_off_now_and_then(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        now, kernel, store = [at("2026-12-30T20:00")], FakeKernel(), Store(folder.name)
        engine = Engine(store, kernel, lambda: now[0], None, lambda: now[0])
        slow = [{"name": "tv", "address": "10.1.0.5", "works": 40, "stops": 10}, {"name": "pc", "address": "10.1.0.6", "schedule": night()}]
        engine.apply(json.dumps(lab(friction=slow)), 600)
        self.assertIn("@friction", kernel.script)
        self.assertLess(kernel.script.index("ip saddr @friction"), kernel.script.index("ct state established", kernel.script.index("chain forward")))
        self.assertGreater(engine.follow_friction(), 10)
        self.assertEqual(kernel.held, set())
        off, changes, before = 0, 0, set()
        for _ in range(5000):
            now[0] += .1
            engine.follow_friction()
            off, changes, before = off + bool(kernel.held), changes + (kernel.held != before), kernel.held
            self.assertLessEqual(kernel.held, {"10.1.0.5"})  # the other one starts at 21:00
        self.assertTrue(500 * .08 < off * .1 < 500 * .36, off)
        self.assertGreater(changes, 8)
        now[0] = at("2026-12-30T21:00")
        seen = set()
        for _ in range(1200):
            now[0] += .1
            engine.follow_friction()
            seen |= kernel.held
        self.assertEqual(seen, {"10.1.0.5", "10.1.0.6"})
        while not kernel.held:
            now[0] += .1
            engine.follow_friction()
        engine.cancel()  # back to no version: nothing to hold
        self.assertIsNone(engine.follow_friction())

    def test_wrong_friction_is_refused(self):
        for item, message in (({"works": 1}, "2 to 600"), ({"stops": "9"}, "2 to 600"), ({"address": "10.1.0.0/24"}, "10.1.0.0/24")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(lab(friction=[{"name": "tv", "address": "10.1.0.5", **item}]))
        with self.assertRaisesRegex(ConfigError, "twice"):
            parse(lab(friction=[{"name": n, "address": "10.1.0.5"} for n in ("a", "b")]))


if __name__ == "__main__":
    unittest.main()
