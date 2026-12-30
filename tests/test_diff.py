import unittest

from fwcore.diff import compare
from fwcore.model import SECTIONS, parse
from tests.test_model import lab, rule


class DiffTest(unittest.TestCase):
    def changes(self, old, new):
        for config in (old, new):
            parse(config)
        return [(c["section"], c["name"], c["what"], [(f["key"], f["before"], f["after"]) for f in c["fields"]]) for c in compare(old, new)]

    def test_nothing_changed(self):
        self.assertEqual(self.changes(lab(), lab()), [])
        # A missing section or field means the same as its default.
        self.assertEqual(self.changes(lab(rules=[rule()]), lab(rules=[rule(enabled=True, log=False, source=[])], vpn=None, vlans=[], **{k: SECTIONS[k] for k in ("routes", "dns_servers")})), [])

    def test_items_are_found_by_name(self):
        old = lab(rules=[rule(name="a"), rule(name="b"), rule(name="c")])
        new = lab(rules=[rule(name="c"), rule(name="a", action="deny", enabled=False), rule(name="d")])
        self.assertEqual(self.changes(old, new), [
            ("rules", "a", "changed", [("action", "allow", "deny"), ("enabled", None, "off")]),
            ("rules", "b", "removed", [("src_zone", "LAN", None), ("dst_zone", "WAN", None), ("action", "allow", None)]),
            ("rules", "d", "added", [("src_zone", None, "LAN"), ("dst_zone", None, "WAN"), ("action", None, "allow")]),
            ("rules", "", "order", [("order", ["a", "c"], ["c", "a"])])])

    def test_every_kind_of_section(self):
        static = {"mode": "static", "address": "10.1.0.1/24"}
        old = lab(interface_addresses={"lan0": static})
        new = lab(interfaces={**old["interfaces"], "dmz0": "LAN"}, management={"zones": ["MGMT"], "tcp_ports": [443]}, isolated=[],
                  interface_addresses={"lan0": {**static, "address": "10.1.0.2/24"}}, network_services={"lan0": {}},
                  vpn={"address": "10.8.0.1/24", "endpoint": "203.0.113.7"}, dns_servers=["1.1.1.1"])
        found = {(section, name): (what, fields) for section, name, what, fields in self.changes(old, new)}
        self.assertEqual(found["interfaces", "dmz0"], ("changed", [("zone", "DMZ", "LAN")]))
        self.assertEqual(found["management", ""], ("changed", [("zones", ["MGMT", "LAN"], ["MGMT"])]))
        self.assertEqual(found["interface_addresses", "lan0"], ("changed", [("address", "10.1.0.1/24", "10.1.0.2/24")]))
        self.assertEqual(found["network_services", "lan0"], ("added", []))
        self.assertEqual(found["vpn", ""][0], "added")
        self.assertEqual(found["dns_servers", ""], ("added", [("value", None, ["1.1.1.1"])]))

    def test_the_first_version_is_all_new(self):
        self.assertEqual({c["what"] for c in compare(None, lab())}, {"added"})


if __name__ == "__main__":
    unittest.main()
