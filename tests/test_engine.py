import json
import stat
import tempfile
import time
import unittest
from unittest import mock

from fwcore import ike
from fwcore.audit import Audit
from fwcore.engine import ApplyError, Engine
from fwcore.helper import answer
from fwcore.kernel import EMERGENCY, KernelError
from fwcore.model import ConfigError
from fwcore.store import KEEP, State, Store
from tests.test_model import LAB, lab, rule

KEY = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
A, B, C = (json.dumps(lab(management={"tcp_ports": [port]})) for port in (1001, 1002, 1003))


class FakeKernel:
    def __init__(self):
        self.script, self.forwarding, self.ended, self.refuse = None, None, 0, ()
        self.given = {}
        self.list_date, self.works, self.through, self.vlan_there = None, None, None, True
        self.sites, self.near, self.answers = {}, [], True
        self.files, self.used, self.bad, self.ports = {}, [], (), {"lan0": [], "wan0": ["172.19.0.5/20"]}

    def secure_dns_works(self):
        return self.answers

    def updating(self):
        return "updating" in self.refuse

    def update(self, *asked):
        self.asked = asked

    def power(self, what):
        self.asked = what

    def check(self, script):
        if "check" in self.refuse:
            raise KernelError("refused")

    def load(self, script):
        if any(text in script for text in self.refuse):
            raise KernelError("refused")
        self.script = script

    def send_single_packets(self, ports):
        self.single = list(ports)
        if "ports" in self.refuse:
            raise KernelError("refused")
        return self.single

    def place_devices(self, devices):
        self.placed = [*getattr(self, "placed", []), list(devices)]
        return self.vlan_there

    def vlan_answers(self, addresses):
        return {"switches": {}, "devices": {}, "secrets": {address: f"secret-{address}" for address in addresses}}

    def internet_works(self):
        return self.works

    def use_backup(self, port):
        self.through = port
        return True

    def use_choices(self, ports, working):
        self.chosen = (ports, working)

    def country_list(self):
        return self.list_date

    def country_ranges(self, codes):
        return ((1 << 24, (1 << 24) + 255),) if self.list_date else ()

    def lists_stamp(self):
        return self.list_date

    def list_ranges(self, entries):
        return {entry.name: ((1 << 25, (1 << 25) + 255),) if self.list_date else () for entry in entries}

    def save_backup(self, text):
        self.backup = text

    def read_secret(self, name):
        return "correct horse"

    def let_in(self, devices):
        self.signed_in = devices

    def guests(self):
        return [guest for guest in getattr(self, "signed", []) if guest["start"] > getattr(self, "guests_ended", {}).get((guest["network"], guest["mac"]), 0)]

    def end_guest(self, network, mac, now):
        self.guests_ended = {(network, mac): now}

    def website_status(self):
        return {}

    def other_firewalls(self):
        return {}

    def given_settings(self):
        return self.given

    def routing_status(self):
        return {"neighbors": [], "routes": [], "problem": None}

    def pair_status(self):
        return {}

    def pair_files(self, text):
        return {}

    def take_pair_files(self, files):
        return False

    def threats(self):
        return {"status": {"state": "off", "rules": 0, "updated": None, "problem": None}, "events": []}

    def ipsec_status(self):
        return {}

    def port_logins(self):
        return {"eth0": {"open": True, "problem": None}}

    def pppoe_status(self):
        return {"state": "connected", "address": "203.0.113.50", "since": 1, "problem": None}

    def call_site(self, key, endpoint):
        self.called = [*getattr(self, "called", []), (key, endpoint)]

    def mark_vlans(self, wanted):
        self.marked = wanted
        return True

    def shape(self, speeds):
        changed, self.shaped = speeds != getattr(self, "shaped", {}), speeds
        return changed

    def dns_works(self, port):
        return self.answers

    def openvpn_sites(self):
        return {}

    def save_secret(self, value, reader="fwcore-report"):
        self.secret = value
        return "s" + "1" * 24

    def report_status(self):
        return {"home": {"ok": True, "text": "ok", "time": 1}}

    def send_test(self):
        return "test" not in self.refuse

    def wake(self, mac, ports):
        self.woken = mac, ports
        return ports

    def hold(self, addresses, macs=frozenset(), sites=frozenset()):
        self.held, self.held_macs, self.held_sites = addresses, macs, sites

    def site_addresses(self):
        return self.sites

    def remove(self):
        self.script = None

    def set_forwarding(self, on, six=False, times=False):
        self.forwarding, self.six, self.times = on, six, times

    def country_ranges6(self, codes):
        return ()

    def list_ranges6(self, entries):
        return {}

    def neighbors(self):
        return getattr(self, "near", [])

    def allow_ipv6(self, devices):
        self.allowed = devices

    def end_connections(self):
        self.ended += 1

    def warnings(self, interfaces):
        return []

    def interfaces(self):
        return [{"name": name, "up": True, "addresses": found} for name, found in self.ports.items()]

    def manages_addresses(self):
        return "networkd" not in self.refuse

    def setting_files(self):
        return dict(self.files)

    def save_settings(self, files):
        self.files = dict(files)

    def devices(self):
        return self.near

    def leases(self):
        return []

    def vpn_public_key(self):
        return "c2VydmVy"

    def vpn_devices(self):
        return [dict(device) for device in getattr(self, "peers", [])]

    def ike_devices(self):
        return []

    def ike_certificate(self):
        return json.loads(ike.authority())["certificate"]

    def openvpn_devices(self):
        return []

    def openvpn_keys(self):
        return {"cert": "server", "shared": "both"}

    def vpn_services(self):
        return []

    def save_vpn_key(self, private, preshared):
        self.saved = private, preshared
        return KEY

    def use_settings(self, changed, expected):
        self.used.append(expected)
        self.changed = changed
        if any(address in self.bad for address in expected.values()):
            raise KernelError("did not get the address")

    def traffic(self, limit, older=False):
        return [{"action": "deny", "rule": "*default"}][:limit]

    def running(self, port):
        return self.script is not None and f"dport {{ {port} }}" in self.script


class EngineTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store, self.kernel, self.now = Store(folder.name), FakeKernel(), 100.0
        self.engine = self.restarted()

    def restarted(self):
        self.audit = Audit(self.store.directory / "audit.log", lambda: self.now)
        return Engine(self.store, self.kernel, lambda: self.now, self.audit)

    def test_priority_of_a_vlan(self):
        def lines(priority):
            return json.dumps(lab(interfaces={**LAB["interfaces"], "lan0.7": "LAN"}, interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, vlans=[{"name": "tv", "port": "lan0", "id": 7, "priority": priority}]))
        self.assertIsNone(self.engine.follow_priorities())
        self.engine.apply(lines(6))
        self.assertEqual((self.engine.follow_priorities(), self.kernel.marked), (10, {"lan0.7": 6}))
        self.engine.cancel()
        self.assertEqual((self.engine.follow_priorities(), self.kernel.marked), (None, {}))

    def keep(self, text):
        token = self.engine.apply(text)["token"]
        self.now += 5
        return self.engine.confirm(token, self.now - 1)["version"]

    def test_connections_carry_times_only_for_records_and_never_in_a_pair(self):
        ports = {"lan0": {"mode": "static", "address": "10.1.0.2/24"}, "dmz0": {"mode": "static", "address": "10.9.0.1/30"}}
        records = {"server": "10.1.0.20", "networks": ["lan0"]}
        both = {"port": "dmz0", "peer": "10.9.0.2", "secret": "s" + "0" * 24, "addresses": {"lan0": {"shared": "10.1.0.1", "other": "10.1.0.3"}}}
        self.kernel.ports["dmz0"] = []
        for more, expected in (({}, False), ({"flow_export": records}, True), ({"flow_export": records, "pair": both}, False)):
            with self.subTest(more):
                self.engine.apply(json.dumps(lab(interface_addresses=ports, **more)))
                self.assertIs(self.kernel.times, expected)
                self.engine.cancel()

    def test_devices_stay_in_their_vlan(self):
        text = lab(interfaces={**lab()["interfaces"], "lan0.20": "LAN"}, vlans=[{"name": "guests", "port": "lan0", "id": 20}], device_vlans={"02:00:00:00:00:01": {"vlan": "lan0.20"}},
                   interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}, "lan0.20": {"mode": "static", "address": "10.5.0.1/24"}})
        self.assertEqual(self.engine.follow_devices(), 30)
        self.assertEqual(self.kernel.placed, [[]])  # what an earlier start left behind
        self.assertIsNone(self.engine.follow_devices())
        self.kernel.vlan_there = False
        self.engine.apply(json.dumps(text), 30)
        self.assertEqual(self.engine.follow_devices(), 1)
        self.kernel.vlan_there = True
        self.now += 1
        self.assertEqual(self.engine.follow_devices(), 30)
        self.assertEqual(self.kernel.placed, [[], *[[("lan0", "lan0.20", "02:00:00:00:00:01")]] * 2])
        self.engine.cancel()
        self.assertEqual(self.engine.follow_devices(), 30)
        self.assertEqual((self.kernel.placed[-1], self.engine.follow_devices()), ([], None))

    def test_a_vpn_device_that_went_quiet_is_gone_after_a_minute(self):
        def online(received, seen=0, after=5):
            self.now += after
            self.kernel.peers = [{"public_key": "a", "seen": time.time() - seen, "received": received}]
            return self.engine.vpn()["devices"][0]["online"]

        self.assertTrue(online(100, 30))  # the first look cannot know better
        self.assertTrue(online(100, 60, 30))
        self.assertTrue(online(132, 65, 25))  # a sign of life
        self.assertTrue(online(132, 120, 55))
        self.assertFalse(online(132, 126))
        self.assertTrue(online(280, 1))  # back again
        self.assertFalse(online(132, 200))  # no proof of the key for too long
        self.kernel.peers = [{"public_key": "b", "seen": 0, "received": 0}]
        self.assertFalse(self.engine.vpn()["devices"][0]["online"])  # was never there
        self.kernel.peers = []
        self.assertEqual(self.engine.vpn()["devices"], [])

    def test_address_lists_are_used_when_they_arrive(self):
        self.assertIsNone(self.engine.follow_lists())
        self.engine.apply(json.dumps(lab(address_lists=[{"name": "bad", "url": "https://a.org/x"}], rules=[rule(destination=["bad"], action="deny")])), 600)
        self.assertIn("ip daddr @list_0", self.kernel.script)
        self.assertNotIn("2.0.0.0", self.kernel.script)
        self.assertEqual(self.engine.follow_lists(), 5)
        self.kernel.list_date = 7
        self.engine.follow_lists()
        self.assertIn("elements = { 2.0.0.0-2.0.0.255 }", self.kernel.script)

    def test_line_speed_is_set_and_taken_away(self):
        self.keep(A)
        self.assertIsNone(self.engine.follow_lines())  # takes away what an earlier start left
        self.assertEqual(self.kernel.shaped, {})
        self.engine.apply(json.dumps(lab(line_speeds={"wan0": {"down": 100, "up": 20.5}})), 30)
        self.assertEqual(self.engine.follow_lines(), 60)
        self.assertEqual(self.kernel.shaped, {"wan0": (100, 20.5)})
        self.engine.cancel()
        self.engine.follow_lines()
        self.assertEqual(self.kernel.shaped, {})

    def test_secrets_tests_and_waking(self):
        who = {"user": "dana", "source": "10.1.0.9"}
        self.assertRegex(self.engine.save_secret("p4ss word", who)["secret"], "^s1{24}$")
        self.assertNotIn("p4ss", (self.store.directory / "audit.log").read_text())
        for bad in ("", "a\nb", " a", 5, "x" * 501):
            with self.assertRaises(ApplyError):
                self.engine.save_secret(bad, who)
        self.assertIn("home", self.engine.reports(True, who))
        self.kernel.refuse = ("test",)
        with self.assertRaisesRegex(ApplyError, "nothing is set up"):
            self.engine.reports(True, who)
        self.keep(A)
        self.engine.wake("02:00:00:00:00:0A", who)
        self.assertEqual(self.kernel.woken[0], "02:00:00:00:00:0a")
        self.assertNotIn("wan0", self.kernel.woken[1])
        with self.assertRaisesRegex(ApplyError, "hardware address"):
            self.engine.wake("nas; reboot", who)

    def test_dnssec_that_does_not_work_goes_back(self):
        self.keep(A)
        text = lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, network_services={"lan0": {}}, secure_dns="cloudflare", dnssec=True)
        self.kernel.answers = False
        self.engine.apply(json.dumps(text), 60)
        self.now += 3
        self.engine.tick()
        self.assertIsNone(self.engine.status()["pending"])

    def test_internet_ports_send_single_packets(self):
        self.assertIsNone(self.engine.follow_ports())  # without a version nobody knows which port that is
        self.keep(A)
        self.assertEqual(self.engine.follow_ports(), 60)
        self.assertEqual(self.kernel.single, ["wan0"])
        self.kernel.refuse = ("ports",)
        self.assertEqual(self.engine.follow_ports(), 60)

    def test_confirmed_version_stays(self):
        self.keep(A)
        self.now += 1000
        self.assertIsNone(self.engine.tick())
        self.assertTrue(self.kernel.running(1001) and self.kernel.forwarding)

    def test_a_harmless_change_stays_without_a_confirm(self):
        self.keep(A)
        more = json.dumps({**json.loads(A), "blocked": {"days": 7}})
        result = self.engine.apply(more, keep_harmless=True)
        self.assertTrue(result["keeps"])
        for self.now in (self.now + 5, self.now + 500):  # the first look also writes its file
            self.engine.tick()
        self.assertEqual((self.engine.status()["confirmed"], self.engine.status()["pending"]), (2, None))
        self.assertFalse(self.engine.apply(more)["keeps"])  # from the command line, it always waits

    def test_a_change_to_the_rules_always_waits(self):
        self.keep(A)
        for text in (B, json.dumps({**json.loads(B), "blocked": {"days": 7}})):
            self.assertFalse(self.engine.apply(text, keep_harmless=True)["keeps"])
            self.now += 1000
            self.engine.tick()
            self.assertEqual(self.engine.status()["confirmed"], 1)

    def test_a_harmless_change_that_does_not_work_goes_back(self):
        self.keep(A)
        self.engine.apply(json.dumps({**json.loads(A), "blocked": {"days": 7}}), keep_harmless=True)
        with mock.patch.object(self.kernel, "use_settings", side_effect=[KernelError("no"), None]):
            self.now += 5
            self.engine.tick()
        self.assertEqual((self.engine.status()["confirmed"], self.engine.status()["pending"]), (1, None))

    def test_encrypted_dns_without_an_answer_goes_back(self):
        base = json.loads(B)
        base |= {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}
        token = self.engine.apply(json.dumps(base))["token"]
        self.now += 5
        self.engine.tick()  # the port gets its address
        self.now += 5
        self.engine.confirm(token, self.now - 1)
        for self.kernel.answers, now in ((False, 1), (True, 3)):
            self.engine.apply(json.dumps({**base, "secure_dns": "quad9"}), keep_harmless=True)
            for self.now in (self.now + 5, self.now + 10):
                self.engine.tick()
            self.assertEqual((self.engine.status()["confirmed"], self.engine.status()["pending"]), (now, None))
            self.assertEqual("secure-dns.json" in self.kernel.files, self.kernel.answers)

    def test_no_confirm_brings_the_old_version_back(self):
        self.keep(A)
        ended = self.kernel.ended
        self.engine.apply(B)
        self.now += 89
        self.assertEqual(self.engine.tick(), 1)
        self.assertTrue(self.kernel.running(1002))
        self.now += 1
        self.engine.tick()
        self.assertTrue(self.kernel.running(1001))
        self.assertEqual((self.kernel.ended, self.engine.status()["pending"]), (ended + 1, None))

    def test_first_apply_rolls_back_to_no_rules(self):
        self.engine.apply(A)
        self.now += 90
        self.engine.tick()
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (None, False))

    def test_confirm_over_an_old_connection_is_refused(self):
        token = self.engine.apply(A)["token"]
        self.now += 5
        for opened_at in (99.0, 100.0, 9999.0, float("nan"), float("inf")):
            with self.subTest(opened_at=opened_at), self.assertRaisesRegex(ApplyError, "new connection"):
                self.engine.confirm(token, opened_at)
        self.assertEqual(self.engine.confirm(token, 100.1), {"version": 1})

    def test_wrong_late_and_repeated_tokens_are_refused(self):
        token = self.engine.apply(A)["token"]
        self.now += 5
        for bad in ("", "x", "é", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ApplyError):
                self.engine.confirm(bad, 104)
        self.now += 100
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, 104)
        self.assertIsNone(self.kernel.script)
        token = self.engine.apply(A)["token"]
        self.now += 5
        self.engine.confirm(token, self.now)
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, self.now)

    def test_restart_while_pending_rolls_back(self):
        self.keep(A)
        self.engine.apply(B)
        self.restarted().start()
        self.assertTrue(self.kernel.running(1001))
        self.assertIsNone(self.store.state().pending)

    def test_stop_while_pending_rolls_back(self):
        self.engine.apply(A)
        self.engine.stop()
        self.assertIsNone(self.kernel.script)

    def test_boot_loads_only_the_confirmed_version(self):
        self.keep(A)
        self.engine.apply(B)
        self.kernel = FakeKernel()
        self.restarted().boot()
        self.assertTrue(self.kernel.running(1001) and self.kernel.forwarding)
        self.assertIsNone(self.store.state().pending)

    def test_boot_blocks_everything_when_the_version_does_not_load(self):
        self.keep(A)
        path = self.store.directory
        for name, text in [("1.json", "{broken"), ("1.json", b"\xff"), ("state.json", "[]")]:
            with self.subTest(name=name, text=text):
                (path / name).write_bytes(text if isinstance(text, bytes) else text.encode())
                self.kernel = FakeKernel()
                with self.assertLogs("fwcore", "ERROR"), self.assertRaises(Exception):
                    self.restarted().boot()
                self.assertEqual((self.kernel.script, self.kernel.forwarding), (EMERGENCY, False))

    def test_refused_rules_change_nothing(self):
        self.keep(A)
        ended = self.kernel.ended
        self.kernel.refuse = ("check",)
        with self.assertRaises(KernelError):
            self.engine.apply(B)
        with self.assertRaises(ConfigError):
            self.engine.apply("{}")
        self.assertEqual(self.store.state(), State(confirmed=1))
        self.assertEqual((self.kernel.ended, self.store.versions()), (ended, [1]))

    def test_rules_that_pass_the_check_but_do_not_load_are_undone(self):
        self.keep(A)
        self.kernel.refuse = ("1002",)
        with self.assertRaises(KernelError):
            self.engine.apply(B)
        self.assertTrue(self.kernel.running(1001))
        self.assertIsNone(self.store.state().pending)

    def test_failed_rollback_blocks_everything(self):
        self.keep(A)
        self.engine.apply(B)
        self.kernel.refuse = ("1001",)
        with self.assertLogs("fwcore", "ERROR"):
            self.engine.cancel()
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (EMERGENCY, False))

    def test_only_one_change_at_a_time(self):
        self.engine.apply(A)
        with self.assertRaisesRegex(ApplyError, "still waiting"):
            self.engine.apply(B)

    def test_restore_goes_through_safe_apply(self):
        with self.assertRaisesRegex(ApplyError, "no previous"):
            self.engine.restore(None)
        self.keep(A)
        self.keep(B)
        self.assertEqual(self.engine.restore(None)["version"], 3)
        self.assertTrue(self.kernel.running(1001))
        self.now += 90
        self.engine.tick()
        self.assertTrue(self.kernel.running(1002))
        with self.assertRaisesRegex(ApplyError, "does not exist"):
            self.engine.restore(99)

    def test_recovery_beside_a_running_service(self):
        self.keep(A)
        token = self.engine.apply(B)["token"]
        self.now += 5
        self.assertEqual(self.restarted().recover(), {"version": 1})
        self.assertTrue(self.kernel.running(1001))
        with self.assertRaisesRegex(ApplyError, "nothing is waiting"):
            self.engine.confirm(token, self.now)
        self.restarted().recover(disable=True)
        self.assertEqual((self.kernel.script, self.kernel.forwarding), (None, False))
        self.assertEqual(self.store.state(), State(previous=1))

    def test_disable_works_with_a_damaged_state_file(self):
        self.keep(A)
        (self.store.directory / "state.json").write_text("{broken")
        self.engine.recover(disable=True)
        self.assertIsNone(self.kernel.script)

    def moved(self, address="10.1.0.1/24"):
        return json.dumps(lab(interface_addresses={"lan0": {"mode": "static", "address": address}}))

    def move(self, address="10.1.0.1/24"):
        """Apply an address and wait until it is changed."""
        token = self.engine.apply(self.moved(address))["token"]
        self.now += 2
        self.engine.tick()
        self.now += 1
        return token

    def test_addresses_change_after_the_answer_and_need_a_newer_connection(self):
        token = self.engine.apply(self.moved())["token"]
        self.assertEqual(self.kernel.used, [])  # the answer still has to reach the browser
        self.assertAlmostEqual(self.engine.tick(), 1.5)
        with self.assertRaisesRegex(ApplyError, "still changing"):
            self.engine.confirm(token, self.now)
        self.now += 2
        before = self.now - 0.1
        self.engine.tick()
        self.assertEqual(self.kernel.used, [{"lan0": "10.1.0.1/24"}])
        self.now += 5
        with self.assertRaisesRegex(ApplyError, "new connection"):
            self.engine.confirm(token, before)
        self.engine.confirm(token, self.now)
        self.assertIn("Address=10.1.0.1/24", self.kernel.files["05-fwcore-lan0.network"])

    def test_addresses_come_back_with_the_rules(self):
        self.move()
        self.engine.cancel()
        self.assertEqual((self.kernel.files, self.kernel.used[-1]), ({}, {}))
        self.engine.confirm(self.move(), self.now)
        self.move("10.9.0.1/24")
        self.restarted().start()  # a crash
        self.assertEqual(self.kernel.used[-1], {"lan0": "10.1.0.1/24"})
        self.assertIn("Address=10.1.0.1/24", self.kernel.files["05-fwcore-lan0.network"])
        used = len(self.kernel.used)
        self.move()
        self.engine.cancel()
        self.assertEqual(len(self.kernel.used), used)  # nothing about the addresses changed

    def test_a_crash_between_writing_and_using_the_files(self):
        self.keep(A)
        self.move()
        self.kernel.files, used = {}, len(self.kernel.used)
        self.restarted().start()
        self.assertEqual(len(self.kernel.used), used + 1)

    def test_boot_after_a_crash_uses_the_confirmed_addresses(self):
        self.keep(A)
        self.move()
        used = len(self.kernel.used)
        self.restarted().boot()
        self.assertEqual((self.kernel.files, len(self.kernel.used)), ({}, used))  # the network starts later

    def test_addresses_that_do_not_work_are_undone_at_once(self):
        self.keep(A)
        self.kernel.bad = ("10.1.0.1/24",)
        with self.assertLogs("fwcore", "WARNING"):
            self.move()
        self.assertEqual((self.store.state(), self.kernel.files), (State(confirmed=1), {}))
        self.assertIn("did not get the address", self.audit.read(1)[0]["detail"])

    def test_rules_load_even_if_the_addresses_cannot_be_set_back(self):
        self.engine.confirm(self.move(), self.now)
        self.move("10.9.0.1/24")
        self.kernel.bad = ("10.1.0.1/24",)
        with self.assertLogs("fwcore", "ERROR"):
            self.engine.cancel()
        self.assertTrue(self.kernel.forwarding)
        self.assertNotEqual(self.kernel.script, EMERGENCY)
        self.assertIn("problem", [e["event"] for e in self.audit.read(2)])

    def test_addresses_that_cannot_work_here_are_refused(self):
        with self.assertRaisesRegex(ApplyError, "already the network of wan0"):
            self.engine.apply(self.moved("172.19.3.1/24"))
        self.kernel.ports.pop("lan0")
        with self.assertRaisesRegex(ApplyError, "lan0 does not exist"):
            self.engine.apply(self.moved())
        self.kernel.refuse = ("networkd",)
        with self.assertRaisesRegex(ApplyError, "systemd-networkd"):
            self.engine.apply(self.moved())
        self.engine.apply(A)  # without addresses, any network manager is fine

    def test_a_new_vlan_need_not_exist_yet(self):
        static = {name: {"mode": "static", "address": a} for name, a in (("lan0", "10.1.0.1/24"), ("lan0.20", "10.5.0.1/24"))}
        zones = {**lab()["interfaces"], "lan0.20": "LAN"}
        config = lab(interfaces=zones, interface_addresses=static, vlans=[{"name": "guests", "port": "lan0", "id": 20}])
        self.engine.apply(json.dumps(config))
        self.now += 2
        self.engine.tick()
        self.now += 1
        self.kernel.ports.update({"lan0": ["10.1.0.1/24"], "lan0.20": ["10.5.0.1/24"]})
        self.engine.confirm(self.engine._pending.token, self.now)
        # Another number for the same network.
        moved = json.loads(json.dumps(config).replace("lan0.20", "lan0.30").replace('"id": 20', '"id": 30'))
        self.engine.apply(json.dumps(moved))
        self.engine.cancel()
        self.kernel.ports.pop("lan0.20")
        with self.assertRaisesRegex(ApplyError, "lan0.20 does not exist"):
            self.engine.apply(json.dumps({**config, "vlans": []}))

    def test_dhcp_and_dns_follow_the_version(self):
        self.engine.confirm(self.move(), self.now)
        static = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}
        self.engine.apply(json.dumps(lab(interface_addresses=static, network_services={"lan0": {}})))
        self.now += 2
        self.engine.tick()
        self.assertEqual(self.kernel.changed, {"dnsmasq.conf"})
        self.engine.cancel()
        self.assertEqual((self.kernel.changed, list(self.kernel.files)), ({"dnsmasq.conf"}, ["05-fwcore-lan0.network"]))

    def test_an_update_renews_the_settings_of_services_only(self):
        static = {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}
        token = self.engine.apply(json.dumps(lab(interface_addresses=static, network_services={"lan0": {}})))["token"]
        self.now += 2
        self.engine.tick()
        self.kernel.ports["lan0"] = ["10.1.0.1/24"]
        self.now += 1
        self.engine.confirm(token, self.now)
        new, script = dict(self.kernel.files), self.kernel.script
        self.kernel.changed = None
        self.restarted().start()
        self.assertIsNone(self.kernel.changed)  # nothing new, nothing interrupted
        old = {name: text + "# older\n" for name, text in new.items()}
        self.kernel.files = dict(old)
        self.restarted().start()
        self.assertEqual((self.kernel.changed, self.kernel.script), ({"dnsmasq.conf"}, script))
        self.assertEqual(self.kernel.files, {**old, "dnsmasq.conf": new["dnsmasq.conf"]})
        self.kernel.files = dict(old)
        with mock.patch.object(self.kernel, "use_settings", side_effect=[KernelError("refused"), None]), self.assertLogs("fwcore", "ERROR"):
            self.restarted().start()
        self.assertEqual(self.kernel.files, old)

    def test_disable_keeps_the_addresses(self):
        self.engine.confirm(self.move(), self.now)
        for _ in range(2):
            self.engine.recover(disable=True)
            self.restarted().boot()
            self.assertIn("05-fwcore-lan0.network", self.kernel.files)
        (self.store.directory / "state.json").write_text("{broken")
        self.engine.recover(disable=True)
        self.assertIn("05-fwcore-lan0.network", self.kernel.files)

    def test_time_limit(self):
        for seconds in (0, 9, 601, True, 10.5, "90", None):
            with self.subTest(seconds=seconds), self.assertRaises(ApplyError):
                self.engine.apply(A, seconds)

    def test_old_versions_are_removed_but_never_the_active_one(self):
        self.keep(A)
        for _ in range(KEEP + 5):
            self.engine.apply(B)
            self.engine.cancel()
        self.assertEqual(len(self.store.versions()), KEEP + 1)
        self.assertIn(1, self.store.versions())

    def test_requests(self):
        def ask(uid, **request):
            return answer(self.engine, uid, json.dumps(request).encode())

        for who in ({}, {"who": {}}, {"who": {"user": "console"}}, {"who": "x"}, {"who": None}):
            self.assertIn("error", ask(33, do="apply", text=A, **who))
        self.assertIsNone(self.kernel.script)
        self.assertIn("ok", ask(33, do="apply", text=A, who={"user": "ana", "source": "10.1.0.9"}))
        self.assertNotIn("token", str(ask(33, do="overview")))
        self.assertIn("does not belong", ask(33, do="confirm", token="x", opened_at=1, who={"user": "ana"})["error"])
        for action in ("start", "stop", "recover", "boot", "_roll_back", "nope"):
            self.assertEqual(ask(0, do=action), {"error": "unknown request"})
        for line in (b"", b"{", b"[]", b"\xff", b'{"do": 5}', b'{"do": "apply"}'):
            self.assertIn("error", answer(self.engine, 0, line))

    def test_audit_names_who_did_what(self):
        ana = {"user": "ana", "source": "10.1.0.9"}
        token = self.engine.apply(A, who=ana)["token"]
        self.now += 5
        self.engine.confirm(token, self.now, who=ana)
        self.engine.apply(B, who=ana)
        self.now += 90
        self.engine.tick()
        self.engine.recover()
        seen = [(e["event"], e["user"], e["source"]) for e in reversed(self.audit.read())]
        self.assertEqual(seen, [("apply", "ana", "10.1.0.9"), ("confirm", "ana", "10.1.0.9"), ("apply", "ana", "10.1.0.9"),
                                ("rollback", "firewall", "local"), ("rollback", "console", "local")])
        self.assertIn("not confirmed in time; now running version 1", self.audit.read()[1]["detail"])

    def test_audit_file(self):
        path = self.store.directory / "small.log"
        audit = Audit(path, lambda: 7, max_bytes=300)
        for number in range(10):
            audit.add("login failed", {"user": "x\n{}" * 99}, f"{number}")
        self.assertEqual(audit.read(1)[0]["detail"], "9")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertLess(path.stat().st_size, 900)
        with path.open("a") as file:
            file.write('{"half')
        self.assertEqual(audit.read(2)[0]["detail"], "9")
        with self.assertRaises(ApplyError):
            self.engine.audit_add("confirm", {"user": "ana"})


if __name__ == "__main__":
    unittest.main()
