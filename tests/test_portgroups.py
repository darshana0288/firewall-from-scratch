import unittest

from fwcore import addresses
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_model import lab

GROUP = {"name": "lan", "kind": "switch", "ports": ["eth3", "eth2"]}


def settings(*groups, **more):
    return lab(**{"interfaces": {"wan0": "WAN", "mgmt0": "MGMT", "sw-lan": "LAN"}, "interface_addresses": {"sw-lan": {"mode": "static", "address": "10.1.0.1/24"}}, "port_groups": list(groups or [GROUP]), "outbound_nat": [], "port_forwards": [], "rules": [], **more})


class PortGroupTest(unittest.TestCase):
    def test_switch(self):
        config = parse(settings(vlans=[{"name": "guests", "port": "sw-lan", "id": 30}]))
        files = addresses.render(config)
        self.assertIn("Kind=bridge", files["05-fwcore-sw-lan.netdev"])
        self.assertIn("Address=10.1.0.1/24", files["05-fwcore-sw-lan.network"])
        self.assertIn("VLAN=sw-lan.30", files["05-fwcore-sw-lan.network"])
        for port in ("eth2", "eth3"):
            self.assertIn("Bridge=sw-lan\n\n[Bridge]\nIsolated=no", files[f"05-fwcore-{port}.network"])
        self.assertIn('"sw-lan"', compile_config(config))
        self.assertIn("Isolated=yes", addresses.render(parse(settings({**GROUP, "apart": True})))["05-fwcore-eth2.network"])

    def test_lines(self):
        for kind, mode in (("lacp", "Mode=802.3ad"), ("backup", "Mode=active-backup")):
            files = addresses.render(parse(settings({**GROUP, "kind": kind}, interfaces={"lag-lan": "WAN"}, interface_addresses={}, management={"zones": ["MGMT"]})))
            self.assertIn(mode, files["05-fwcore-lag-lan.netdev"])
            self.assertIn("Bond=lag-lan", files["05-fwcore-eth2.network"])
            self.assertIn("DHCP=no", files["05-fwcore-lag-lan.network"])

    def test_refusals(self):
        for groups, more, why in (([{**GROUP, "ports": ["eth2"]}], {}, "2 to 16"), ([{**GROUP, "ports": ["eth2", "eth2"]}], {}, "different"), ([{**GROUP, "ports": ["eth2", "wan0"]}], {}, "wan0 still has"), ([{**GROUP, "ports": ["eth2", "vpn0"]}], {}, "not a network port"),
                                  ([GROUP, {**GROUP, "name": "b", "ports": ["eth3", "eth4"]}], {}, "another group already"), ([{**GROUP, "name": "a-very-long"}], {}, "10 characters"), ([{**GROUP, "kind": "lacp", "apart": True}], {}, "only the ports of a switch"),
                                  ([{**GROUP, "kind": "lacp"}, {**GROUP, "kind": "backup", "ports": ["a1", "a2"]}], {}, "twice"), ([{**GROUP, "ports": ["eth2", "sw-lan.30"]}], {"vlans": [{"name": "x", "port": "sw-lan", "id": 30}]}, "not a network port"),
                                  ([GROUP], {"vlans": [{"name": "x", "port": "eth2", "id": 30}]}, "VLAN of its own"),
                                  ([GROUP], {"interfaces": {"sw-lan": "LAN", "sw-lan.30": "LAN"}, "vlans": [{"name": "x", "port": "sw-lan", "id": 30}], "device_vlans": {"02:00:00:00:00:01": {"vlan": "sw-lan.30"}}}, "group of ports")):
            with self.subTest(why), self.assertRaisesRegex(ConfigError, why):
                parse(settings(*groups, **more))


if __name__ == "__main__":
    unittest.main()
