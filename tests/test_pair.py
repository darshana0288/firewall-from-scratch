"""Two firewalls as a pair: the settings, the talk between them, and what the second one does with it."""
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fwcore import helper, pair, services
from fwcore.compiler import compile_config
from fwcore.engine import ApplyError, Engine
from fwcore.model import ConfigError, parse
from fwcore.store import Store
from tests.test_engine import FakeKernel

KEY = "s" + "a" * 24
FIRST = {
    "version": 1, "interfaces": {"wan0": "WAN", "lan0": "LAN", "cable0": "MGMT"},
    "interface_addresses": {"wan0": {"mode": "static", "address": "198.51.100.4/24", "gateway": "198.51.100.10"}, "lan0": {"mode": "static", "address": "10.1.0.2/24"}, "cable0": {"mode": "static", "address": "10.9.0.1/30"}},
    "network_services": {"lan0": {"dhcp": {"from": "10.1.0.100", "to": "10.1.0.120"}}}, "time_server": {"networks": ["lan0"]}, "outbound_nat": [{"name": "nat", "src_zone": "LAN"}],
    "pair": {"port": "cable0", "peer": "10.9.0.2", "secret": KEY, "addresses": {"wan0": {"shared": "198.51.100.1", "other": "198.51.100.5"}, "lan0": {"shared": "10.1.0.1", "other": "10.1.0.3"}}},
}


def first(**changes):
    return {**json.loads(json.dumps(FIRST)), **changes}


def with_pair(**changes):
    return first(pair={**json.loads(json.dumps(FIRST["pair"])), **changes})


class PairTest(unittest.TestCase):
    def test_what_is_refused(self):
        lan, wan = FIRST["pair"]["addresses"]["lan0"], FIRST["pair"]["addresses"]["wan0"]
        for settings, message in ((with_pair(port="wan0"), "internet port"), (with_pair(port="x0"), "fixed address"), (with_pair(peer="10.9.0.1"), "another address"), (with_pair(peer="10.8.0.1"), "another address"), (with_pair(secret=None), "type the secret"),
                                  (with_pair(addresses={"lan0": lan}), "wan0 needs a shared address"), (with_pair(addresses={"wan0": wan, "lan0": {**lan, "shared": "10.1.0.2"}}), "another address"), (with_pair(addresses={"wan0": wan, "lan0": {**lan, "other": "10.1.0.1"}}), "must differ"),
                                  (first(ipv6={"port": "wan0", "networks": ["lan0"]}), "IPv6 cannot be used"), (first(routing={"announce": [], "ospf": {"networks": ["lan0"]}}), "dynamic routing cannot")):
            with self.subTest(message), self.assertRaisesRegex(ConfigError, message):
                parse(settings)

    def test_the_settings_for_the_second_one(self):
        second = pair.for_second(FIRST)
        self.assertEqual({name: item["address"] for name, item in second["interface_addresses"].items()}, {"wan0": "198.51.100.5/24", "lan0": "10.1.0.3/24", "cable0": "10.9.0.2/30"})
        self.assertEqual(second["pair"], {"second": True, "port": "cable0", "peer": "10.9.0.1", "secret": KEY, "addresses": {"wan0": {"shared": "198.51.100.1", "other": "198.51.100.4"}, "lan0": {"shared": "10.1.0.1", "other": "10.1.0.2"}}})
        self.assertEqual(second["interface_addresses"]["wan0"]["gateway"], "198.51.100.10")
        self.assertTrue(parse(second).pair.second)
        self.assertEqual(FIRST["interface_addresses"]["lan0"]["address"], "10.1.0.2/24")

    def test_devices_get_the_shared_addresses(self):
        config = parse(first())
        script, dns = compile_config(config), services.render(config)[services.DNS_FILE]
        self.assertIn('oifname { "wan0" } snat ip to 198.51.100.1 comment "nat nat"', script)
        self.assertNotIn("masquerade", script)
        self.assertIn('iifname "cable0" ip saddr 10.9.0.2 ip protocol vrrp counter accept', script)
        self.assertIn("udp dport != @pair_active counter drop", script)
        for option in ("router", "dns-server", "ntp-server"):
            self.assertIn(f"dhcp-option=tag:lan0,option:{option},10.1.0.1", dns)
        self.assertNotIn("pair_active", compile_config(parse(first(pair=None))))

    def talk(self, theirs="a long secret", ours="a long secret", peer="127.0.0.1"):
        heard = []
        listener = socket.create_server(("127.0.0.1", 0))
        listener.settimeout(5)
        self.addCleanup(listener.close)
        side = threading.Thread(target=pair.hear, args=(pair._box(theirs), listener, peer, lambda what, opened: heard.append((what, opened)) or {"same": True}))
        side.start()
        try:
            return pair.tell(pair._box(ours), listener.getsockname(), {"settings": 1}, "127.0.0.1"), heard
        finally:
            side.join()

    def test_the_talk(self):
        answer, heard = self.talk()
        self.assertEqual((answer, heard[0][0]), ({"same": True}, {"settings": 1}))
        self.assertLess(time.monotonic() - heard[0][1], 5)
        with self.assertLogs("fwcore"), self.assertRaisesRegex(OSError, "another secret"):
            self.talk(ours="another secret")
        with self.assertRaises(OSError):
            self.talk(peer="10.9.0.1")

    def test_an_old_question_does_not_work_again(self):
        listener, box, heard = socket.create_server(("127.0.0.1", 0)), pair._box("a long secret"), []
        listener.settimeout(5)
        self.addCleanup(listener.close)
        side = threading.Thread(target=pair.hear, args=(box, listener, "127.0.0.1", lambda what, opened: heard.append(what) or {}))
        side.start()
        with socket.create_connection(listener.getsockname(), 5) as connection:
            connection.recv(100)
            connection.sendall(box.encrypt(json.dumps({"settings": 1, "once": "0" * 32}).encode()) + b"\n")
            self.assertEqual(connection.recv(100), b"")
        side.join()
        self.assertEqual(heard, [])

    def test_the_second_one_takes_the_settings(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        kernel, clock = FakeKernel(), [100.0]
        kernel.ports = {"wan0": [], "lan0": [], "cable0": []}
        engine = Engine(Store(folder.name), kernel, lambda: clock[0])
        wanted = pair.for_second(FIRST)
        with self.assertRaisesRegex(ApplyError, "not set up as the second"):
            engine.pair_take(json.dumps(wanted), {}, clock[0])

        def settle(token):
            clock[0] += 3
            engine.tick()
            clock[0] += 1
            engine.confirm(token, clock[0] - 0.5)
        settle(engine.apply(json.dumps(first(interface_addresses={"cable0": {"mode": "static", "address": "10.9.0.2/30"}}, network_services={}, time_server=None, outbound_nat=[], pair={"second": True, "port": "cable0", "peer": "10.9.0.1", "secret": KEY})))["token"])
        self.assertEqual(engine.pair_give(), {"settings": None, "files": {}})
        self.assertEqual(engine.pair_take(json.dumps(wanted), {}, clock[0]), {"same": False})
        self.assertIsNotNone(engine.status()["pending"])
        self.assertEqual(engine.pair_take(json.dumps(wanted), {}, clock[0] - 1), {"same": False})  # an old connection proves nothing
        clock[0] += 3
        engine.tick()
        clock[0] += 1
        self.assertEqual(engine.pair_take(json.dumps(wanted), {}, clock[0] - 0.5), {"same": True})
        self.assertIsNone(engine.status()["pending"])
        self.assertEqual(engine.pair_take(json.dumps(wanted), {}, clock[0]), {"same": True})
        # Settings that cut the two apart go back, and are not tried again at once.
        other = pair.for_second(first(time_server=None))
        engine.pair_take(json.dumps(other), {}, clock[0])
        clock[0] += 200
        engine.tick()
        self.assertIsNone(engine.status()["pending"])
        with self.assertRaisesRegex(ApplyError, "did not work here"):
            engine.pair_take(json.dumps(other), {}, clock[0])
        clock[0] += 600
        self.assertEqual(engine.pair_take(json.dumps(other), {}, clock[0]), {"same": False})

    def test_only_root_gets_the_passwords(self):
        class Fake:
            def pair_give(self):
                return "all"
        self.assertEqual(helper.answer(Fake(), 1000, b'{"do": "pair_give"}'), {"error": "unknown request"})
        self.assertEqual(helper.answer(Fake(), 0, b'{"do": "pair_give"}'), {"ok": "all"})

    def test_the_addresses_that_dhcp_gave_out(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        leases, calls = Path(folder.name) / "leases", []
        leases.write_text("a long old text\n")
        chosen = {"second": True, "shared": [], "port": "lo", "own": "", "peer": "", "secret": ""}
        both = pair.Pair(chosen, Path(folder.name), str(leases), lambda *command: calls.append(command[-1]) or True)
        both._change(False)
        self.assertTrue((Path(folder.name) / "standby").exists())
        self.assertIsNone(both.leases())
        both.hold("new\n")
        both._change(True)
        self.assertEqual((leases.read_text(), both.leases(), (Path(folder.name) / "standby").exists()), ("new\n", "new\n", False))
        both.hold("of the other one\n")
        both._change(True)
        self.assertEqual(leases.read_text(), "new\n")

    def test_the_program_for_open_connections_starts_again(self):
        folder, calls, now = tempfile.TemporaryDirectory(), [], [1000.0]
        self.addCleanup(folder.cleanup)
        one = pair.Pair({"second": False, "shared": []}, Path(folder.name), "", lambda *command: calls.append(command[-1]) or True, lambda: now[0])

        def problem():
            one.say()
            return json.loads((Path(folder.name) / "status.json").read_text())["problem"]
        one.share_again()
        one.active = True
        one.share_again()
        self.assertEqual((calls, problem()), (["-n", "-R", "-B"], None))  # the one that waits asks, the one that works tells
        now[0] += 60
        one.share_again()
        self.assertIn("again and again", problem())
        now[0] += 200
        self.assertIsNone(problem())


if __name__ == "__main__":
    unittest.main()
