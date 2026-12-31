"""Rules inside a network, by hardware address: three devices at a switch that the firewall makes, and one at a port of its own."""
import json
import os
import subprocess
import unittest

from fwcore.compiler import compile_config
from fwcore.model import parse
from tests.netns.lab import has_vlans, needs_root, run

NAME = f"fwi{os.getpid()}-"
PLACES = ("a", "b", "c", "d")  # d is at lan0
MAC = {place: f"02:00:00:00:00:0{place}" for place in PLACES}


def inside(name, *command):
    return ["ip", "netns", "exec", NAME + name, *command]


@needs_root
class InsideTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in ("fw", *PLACES):
            run("ip", "netns", "add", NAME + name)
            cls.addClassCleanup(subprocess.run, ["ip", "netns", "del", NAME + name], capture_output=True)
        run(*inside("fw", "ip", "link", "add", "sw-box", "type", "bridge"))
        for place in PLACES:
            port = "lan0" if place == "d" else f"p{place}"
            run(*inside("fw", "ip", "link", "add", port, "type", "veth", "peer", "name", "eth0", "address", MAC[place], "netns", NAME + place))
            run(*inside("fw", "ip", "link", "set", port, "up", *([] if place == "d" else ["master", "sw-box"])))
            run(*inside(place, "ip", "link", "set", "eth0", "up"))
            run(*inside(place, "ip", "addr", "add", f"10.7.{int(place == 'd')}.1{PLACES.index(place)}/24", "dev", "eth0"))
        run(*inside("fw", "ip", "link", "set", "sw-box", "up"))
        cls.vlans = has_vlans()
        if cls.vlans:
            for name, port, address in (("fw", "sw-box", "10.7.8.1"), ("a", "eth0", "10.7.8.10"), ("b", "eth0", "10.7.8.11")):
                run(*inside(name, "ip", "link", "add", "link", port, "name", f"{port}.8", "type", "vlan", "id", "8"))
                run(*inside(name, "ip", "addr", "add", f"{address}/24", "dev", f"{port}.8"))
                run(*inside(name, "ip", "link", "set", f"{port}.8", "up"))
        for port, address in (("sw-box", "10.7.0.1/24"), ("lan0", "10.7.1.1/24")):
            run(*inside("fw", "ip", "addr", "add", address, "dev", port))

    def use(self, *rules):
        addresses = {"sw-box": "10.7.0.1/24", "lan0": "10.7.1.1/24", **({"sw-box.8": "10.7.8.1/24"} if self.vlans else {})}
        data = {"version": 1, "interfaces": {"wan0": "WAN", **dict.fromkeys(addresses, "LAN")}, "management": {"zones": ["LAN"], "tcp_ports": [443]},
                "interface_addresses": {name: {"mode": "static", "address": address} for name, address in addresses.items()},
                "port_groups": [{"name": "box", "kind": "switch", "ports": ["pa", "pb", "pc"]}], "vlans": [{"name": "v", "port": "sw-box", "id": 8}] if self.vlans else [],
                "inside_rules": [{"name": f"r{number}", **rule} for number, rule in enumerate(rules)]}
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(json.loads(json.dumps(data)))))
        for name in ("fw", *PLACES):  # nobody remembers whom it may talk to
            subprocess.run(inside(name, "ip", "neigh", "flush", "all"), capture_output=True)

    def reaches(self, place, address):
        return subprocess.run(inside(place, "ping", "-c1", "-W1", address), capture_output=True).returncode == 0

    def test_one_device_does_not_reach_another(self):
        self.use()
        self.assertTrue(self.reaches("a", "10.7.0.11"))
        self.use({"networks": ["sw-box"], "action": "deny", "source": [MAC["a"]], "destination": [MAC["b"]]})
        self.assertFalse(self.reaches("a", "10.7.0.11"))
        self.assertFalse(self.reaches("b", "10.7.0.10"))  # the answer does not come back
        self.assertTrue(self.reaches("a", "10.7.0.12"))
        self.assertTrue(self.reaches("a", "10.7.0.1"))
        if self.vlans:
            self.assertTrue(self.reaches("a", "10.7.8.11"))  # another network, though the same cable
            self.use({"networks": ["sw-box.8"], "action": "deny", "source": [MAC["a"]], "destination": [MAC["b"]], "kind": "ipv4"})
            self.assertFalse(self.reaches("a", "10.7.8.11"))
            self.assertTrue(self.reaches("a", "10.7.8.1"))
            self.assertTrue(self.reaches("a", "10.7.0.11"))

    def test_only_known_devices(self):
        networks = ["sw-box", "lan0"]
        self.use({"networks": networks, "action": "allow", "source": [MAC["a"], MAC["b"]]}, {"networks": networks, "action": "deny"})
        self.assertTrue(self.reaches("a", "10.7.0.11"))
        self.assertTrue(self.reaches("a", "10.7.0.1"))
        for place, address in (("c", "10.7.0.1"), ("c", "10.7.0.10"), ("d", "10.7.1.1")):
            self.assertFalse(self.reaches(place, address), place)
        self.assertNotIn(MAC["c"], run(*inside("fw", "ip", "neigh")).stdout)  # it does not even get an answer to ARP
        self.assertNotIn(MAC["d"], run(*inside("fw", "ip", "neigh")).stdout)
        self.use({"networks": networks, "action": "allow", "source": [MAC[place] for place in PLACES]}, {"networks": networks, "action": "deny"})
        self.assertTrue(self.reaches("d", "10.7.1.1") and self.reaches("c", "10.7.0.10"))

    def test_kinds_of_traffic(self):
        self.use({"networks": ["sw-box", "lan0"], "action": "deny", "kind": "ipv6"}, {"networks": ["sw-box", "lan0"], "action": "deny", "kind": "other"})
        self.assertTrue(self.reaches("a", "10.7.0.11") and self.reaches("d", "10.7.1.1"))
        for kind in ("arp", "ipv4"):
            self.use({"networks": ["sw-box", "lan0"], "action": "deny", "kind": kind})
            self.assertFalse(self.reaches("a", "10.7.0.11") or self.reaches("a", "10.7.0.1") or self.reaches("d", "10.7.1.1"), kind)
        self.use()
        tables = run(*inside("fw", "nft", "list", "tables")).stdout
        self.assertEqual(tables, "table inet fwcore\n")
