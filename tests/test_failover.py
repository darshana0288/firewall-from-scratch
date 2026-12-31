import json
import tempfile
import unittest

from fwcore import addresses, monitor
from fwcore.engine import Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel
from tests.test_model import LAB, lab

ZONES = {**LAB["interfaces"], "wan1": "WAN"}
PORTS = {"wan0": {"mode": "static", "address": "198.51.100.1/24", "gateway": "198.51.100.10"}, "wan1": {"mode": "dhcp"}}


def two(ports=PORTS, **more):
    return lab(interfaces=ZONES, interface_addresses=ports, **{"failover": {"backup": "wan1"}, **more})


class FailoverTest(unittest.TestCase):
    def test_the_backup_has_the_higher_metric(self):
        files = addresses.render(parse(two()))
        self.assertIn("[Route]\nGateway=198.51.100.10\nMetric=100\n", files["05-fwcore-wan0.network"])
        self.assertIn("RouteMetric=200", files["05-fwcore-wan1.network"])
        both = {**PORTS, "wan1": {"mode": "static", "address": "203.0.113.2/24", "gateway": "203.0.113.1"}}
        self.assertIn("Metric=200", addresses.render(parse(two(both)))["05-fwcore-wan1.network"])
        with self.assertRaisesRegex(ConfigError, "only one port"):
            parse(two(both, failover=None))

    def test_needs_two_ports_with_an_address(self):
        for data, message in ((two(failover={"backup": "lan0"}), "exactly two"), (lab(failover={"backup": "wan0"}), "exactly two"), (two({"wan1": {"mode": "dhcp"}}), "address of wan0"),
                              (two({**PORTS, "wan0": {"mode": "static", "address": "198.51.100.1/24"}}), "with a gateway")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(data)

    def test_three_rounds_decide(self):
        ways = monitor.Ways()
        self.assertEqual([ways.round("a", answer) for answer in (True, False, False, True, False, False, False, False, True, True, True)], [None] * 6 + [False] + [None] * 3 + [True])

    def test_the_port_with_the_lowest_metric_is_in_use(self):
        head = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        self.assertEqual(monitor.port_in_use(head + "a 00000000 01 0003 0 0 100 00000000 0 0 0\nb 00000000 01 0003 0 0 50 00000000 0 0 0\nc 000A 0 1 0 0 0 00FF 0 0 0\n"), "b")
        self.assertIsNone(monitor.port_in_use(head))

    def test_the_engine_moves_over_and_back(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        kernel = FakeKernel()
        kernel.ports["wan1"] = []
        engine = Engine(Store(folder.name), kernel, lambda: 100.0)
        engine.apply(json.dumps(two()), 600)
        ended = kernel.ended
        for first, backup, through in ((True, True, None), (False, False, None), (False, True, "wan1"), (False, False, "wan1"), (True, True, None)):
            kernel.works = {"wan0": first, "wan1": backup}
            self.assertEqual(engine.follow_internet(), 5)
            self.assertEqual(kernel.through, through)
        self.assertEqual(kernel.ended - ended, 2)
        kernel.works = {"wan0": False, "wan1": True}
        engine.follow_internet()
        kernel.works = None
        engine.follow_internet()
        self.assertEqual(kernel.through, "wan1")
        engine.cancel()
        self.assertIsNone(engine.follow_internet())
        self.assertIsNone(kernel.through)

    def test_chosen_traffic_uses_the_other_port(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        kernel = FakeKernel()
        kernel.ports["wan1"] = []
        engine = Engine(Store(folder.name), kernel, lambda: 100.0)
        choice = {"name": "tv", "port": "wan1", "source": ["10.1.0.5", "02:00:00:00:00:07"]}
        engine.apply(json.dumps(two(wan_choices=[choice], port_forwards=[])), 600)
        for match in ("ip saddr { 10.1.0.5 }", "ether saddr { 02:00:00:00:00:07 }"):
            self.assertIn(f'ct state new ct mark 0 {match} counter ct mark set 2 comment "internet choice tv"', kernel.script)
        ended = kernel.ended
        for works, working in ((None, {"wan1"}), ({"wan0": True, "wan1": True}, {"wan1"}), ({"wan0": True, "wan1": False}, set()), (None, set()), ({"wan0": True, "wan1": True}, {"wan1"})):
            kernel.works = works
            engine.follow_internet()
            self.assertEqual(kernel.chosen, ({"wan1": 2}, working))
        self.assertEqual(kernel.ended - ended, 2)
        engine.cancel()
        engine.follow_internet()
        self.assertEqual(kernel.chosen, ({}, set()))
        for data, message in ((two(wan_choices=[{**choice, "port": "lan0"}]), "lan0"), (two(failover=None, wan_choices=[choice]), "two internet ports|only one port"),
                              (two(wan_choices=[{**choice, "destination": ["02:00:00:00:00:07"]}]), "hardware")):
            with self.assertRaisesRegex(ConfigError, message):
                parse(data)


if __name__ == "__main__":
    unittest.main()
