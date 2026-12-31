"""Devices without IPv4: the settings, the rules, and the names. Real traffic is in tests/netns."""
import json
import socket
import struct
import subprocess
import unittest

from fwcore import addresses, ipv6, nat64
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from tests.test_ipv6 import FIXED, PC, PORTS, TV, chain
from tests.test_model import lab, rule

PREFIX = nat64.ipaddress.IPv6Network("fd6e:a35b:91c4::/96")


def config(translated=("lan0",), networks=("lan0",), **more):
    return parse(lab(**{"interface_addresses": PORTS, "network_services": {"lan0": {}, "dmz0": {}}, "ipv6": {"port": "wan0", "networks": list(networks), "nat64": list(translated), **FIXED}, "rules": [rule()], "isolated": [], **more}))


def name(text):
    return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"


def question(kind=nat64.AAAA, flags=0x100, long=False, text="www.example.org"):
    return b"\x12\x34" + struct.pack("!5H", flags, 1, 0, 0, int(long)) + name(text) + struct.pack("!2H", kind, 1) + (b"\0" + struct.pack("!2HIH", nat64.OPT, 1232, 0, 0) if long else b"")


def reply(query, *records, code=0):
    """Records are (name as bytes, kind, ttl, data)."""
    end = nat64.read(query)[3]
    body = b"".join(owner + struct.pack("!2HIH", kind, 1, ttl, len(data)) + data for owner, kind, ttl, data in records)
    return query[:2] + struct.pack("!5H", 0x8180 | code, 1, len(records), 0, 0) + query[12:end] + body


class Nat64Test(unittest.TestCase):
    def test_what_is_refused(self):
        for more, message in (({"translated": ["dmz0"]}, "turn on IPv6 for dmz0"), ({"network_services": {}}, "turn on DNS for lan0"), ({"translated": [7]}, "turn on IPv6")):
            with self.subTest(more), self.assertRaisesRegex(ConfigError, message):
                config(**more)
        with self.assertRaisesRegex(ConfigError, "cannot be assigned"):
            config(interfaces={"nat64-0": "LAN"})

    def test_networks_that_cannot_have_it(self):
        tv = {"addresses": [{"name": "tv", "value": "10.1.0.20"}, {"name": "tvmac", "value": TV}, {"name": "all", "value": "10.1.0.0/24"}, {"name": "far", "value": "10.2.0.9"}], "address_groups": []}
        for more in ({"rules": [rule(source=["tv"], action="deny", dst_zone="DMZ")]}, {"isolated": ["tv"]}, {"isolated": ["all"]}, {"limits": [{"name": "slow", "devices": ["tv"], "down": 1}]},
                     {"guest_networks": [{"name": "g", "zone": "LAN", "address": "10.1.0.16/28"}]}, {"limits": [{"name": "slow", "networks": ["lan0"], "down": 1}]}, {"guest_portal": {"networks": ["lan0"]}}):
            with self.subTest(more):
                chosen = config(**{**tv, **more})
                self.assertEqual((ipv6.translated(chosen), list(ipv6.not_translated(chosen)), nat64.render(chosen)), ([], ["lan0"], {}))
                self.assertNotIn("nat64", compile_config(chosen))
        for more in ({}, {"rules": [rule(source=["all"], action="deny")]}, {"rules": [rule(source=["tvmac"], action="deny")]}, {"rules": [rule(source=["tv"])]}, {"isolated": ["far"]}, {"guest_networks": [{"name": "g", "zone": "LAN", "address": "10.1.0.0/24"}]}):
            with self.subTest(more):
                self.assertEqual(ipv6.translated(config(**{**tv, **more})), ["lan0"])

    def test_guests_do_not_get_past_the_sign_in_page(self):
        chosen = config((), guest_portal={"networks": ["lan0"]})
        self.assertEqual(ipv6.waiting(chosen), {"lan0": "it has a sign-in page for guests"})
        self.assertEqual(chain(compile_config(chosen)), "")

    def test_files(self):
        chosen = config(["dmz0", "lan0"], ["lan0", "dmz0"], dns_filter={"networks": ["lan0"], "lists": ["ads"]})
        files = addresses.render(chosen)
        self.assertIn("EmitDNS=yes\nDNS=_link_local\nEmitDomains=no\n\n[IPv6PREF64Prefix]\nPrefix=fd6e:a35b:91c4::1:0:0/96", files["05-fwcore-lan0.network"])
        self.assertIn("Kind=tun", files["05-fwcore-nat64-0.netdev"])
        self.assertIn("Address=198.18.16.2/32\n\n[Route]\nDestination=198.18.16.0/20\nScope=link\n\n[Route]\nDestination=fd6e:a35b:91c4::1:0:0/96", files["05-fwcore-nat64-1.network"])
        dmz, lan = json.loads(nat64.render(chosen)[nat64.NAT64_FILE])
        self.assertEqual((dmz["network"], dmz["ask"], lan["ask"]), ("dmz0", ["10.2.0.1", 53], ["10.1.0.1", 5300]))
        self.assertEqual(nat64.tayga(lan), "tun-device nat64-1\nipv4-addr 198.18.16.1\nprefix fd6e:a35b:91c4::1:0:0/96\ndynamic-pool 198.18.24.0/21\n")
        self.assertNotIn("PREF64", addresses.render(config([]))["05-fwcore-lan0.network"])

    def test_rules(self):
        more = {"addresses": [{"name": "tvmac", "value": TV}, {"name": "pcmac", "value": PC}, {"name": "all", "value": "10.1.0.0/24"}], "address_groups": [], "port_forwards": [],
                "rules": [rule(name="a", source=["tvmac"], action="deny", dst_zone="DMZ"), rule(name="b", source=["pcmac"], action="deny"), rule(name="c", source=["all"], action="deny", dst_zone="DMZ"), rule(name="d", from_networks=["lan0"])]}
        script = compile_config(config(**more))
        six, four = chain(script), chain(script, "forward")
        self.assertNotIn("@ipv6_devices", six)  # nobody needs an IPv4 address here
        self.assertIn(f'iifname "lan0" ether saddr {{ {PC} }} counter reject', six)
        self.assertIn(f'iifname "lan0" oifname "nat64-0" ether saddr {{ {PC}, {TV} }} counter reject', six)
        self.assertLess(six.index("address of somebody else"), six.index("to IPv4\""))
        self.assertLess(six.index("ip6 daddr fd6e:a35b:91c4::/48 counter reject"), six.index("rule d"))
        self.assertIn('iifname { "lan0", "nat64-0" } oifname { "dmz0" } ip saddr { 10.1.0.0/24, 198.18.0.0/20 } counter drop comment "rule c"'.replace("10.1.0.0/24", "10.1.0.0-10.1.0.255").replace("198.18.0.0/20", "198.18.0.0-198.18.15.255"), four)
        self.assertIn('iifname { "lan0", "nat64-0" } oifname { "wan0" } counter accept comment "rule d"', four)
        self.assertIn('iifname { "nat64-0" } oifname { "wan0" } masquerade comment "from IPv6"', script)
        self.assertIn("redirect to :5305", script)

    def test_guests_stay_guests(self):
        four = chain(compile_config(config(guest_networks=[{"name": "g", "zone": "LAN", "address": "10.1.0.0/24"}])), "forward")
        self.assertIn('ip saddr { 198.18.0.0-198.18.15.255 } counter drop comment "guest g"', four)
        self.assertLess(four.index('198.18.15.255 } counter drop comment "guest g"'), four.index("rule r"))

    def test_the_filter_counts(self):
        script = compile_config(config(dns_filter={"networks": ["lan0"], "lists": ["ads"], "skip": ["tvmac"]}, addresses=[{"name": "tvmac", "value": TV}], address_groups=[]))
        four = chain(script, "forward")
        self.assertIn('iifname { "nat64-0" } meta l4proto { tcp, udp } th dport { 53, 853 } counter reject', four)
        self.assertRegex(four, r'iifname \{ "nat64-0" \} ip daddr \{ [^}]*8\.8\.8\.8[^}]*\} meta l4proto \{ tcp, udp \} th dport 443 counter reject')
        self.assertNotRegex(chain(script, "prerouting"), r'"nat64-0"[^\n]*dns filter')

    def test_nft_understands_it(self):
        if subprocess.run(["unshare", "-n", "nft", "list", "ruleset"], capture_output=True).returncode:
            self.skipTest("needs root and nft")
        script = compile_config(config(["lan0", "dmz0"], ["lan0", "dmz0"], dns_filter={"networks": ["lan0"], "lists": ["ads"]}, block_page={}, addresses=[{"name": "tvmac", "value": TV}], address_groups=[], rules=[rule(source=["tvmac"], action="deny"), rule(name="r2")]))
        done = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    # --- names ---

    def answers(self, query, six=(), four=(), codes=(0, 0), **more):
        asked = []

        def ask(sent):
            kind = nat64.read(sent)[2]
            asked.append(kind)
            return reply(sent, *(six if kind == nat64.AAAA else four), code=codes[kind != nat64.AAAA])
        return nat64.answer(query, ask, PREFIX, **more), asked

    def test_a_name_without_ipv6_gets_an_address(self):
        alias = (b"\xc0\x0c", 5, 9, b"\x03cdn\xc0\x10")  # both with shortcuts: cdn.example.org
        said, asked = self.answers(question(long=True), four=[alias, (name("cdn.example.org"), nat64.A, 300, bytes([192, 0, 2, 33]))])
        flags, _, kind, _, records, long = nat64.read(said)
        self.assertEqual((asked, kind, flags & 0x800F, long), ([nat64.AAAA, nat64.A], nat64.AAAA, 0x8000, True))
        self.assertEqual([(r.name, r.kind, r.ttl, r.data) for r in records], [(name("www.example.org"), 5, 9, name("cdn.example.org")), (name("cdn.example.org"), nat64.AAAA, 60, socket.inet_pton(socket.AF_INET6, "fd6e:a35b:91c4::192.0.2.33"))])

    def test_when_nothing_is_changed(self):
        real, four = (b"\xc0\x0c", nat64.AAAA, 300, b"\x20" + b"\1" * 15), [(b"\xc0\x0c", nat64.A, 300, b"\1\1\1\1")]
        for query, more, asked in ((question(), {"six": [real]}, 1), (question(nat64.A), {}, 1), (question(), {"codes": (3, 0)}, 1), (question(flags=0x110), {}, 1), (question(), {"translate": False}, 1),
                                   (question(), {"four": []}, 2), (question(), {"codes": (0, 2)}, 2), (question(), {"four": [(b"\xc0\x0c", nat64.A, 300, bytes(4))]}, 2)):
            with self.subTest(more):
                said, kinds = self.answers(query, **{"four": four, **more})
                self.assertEqual((len(kinds), [r.data for r in nat64.read(said)[4] if r.kind == nat64.AAAA]), (asked, [real[3]] if "six" in more else []))

    def test_damaged_messages(self):
        good = question()
        for bad in (b"", good[:11], good[:20], good[:-1], good[:12] + b"\xc0\x0c" + good[-4:], good[:12] + b"\xc0\x40" + good[-4:], good[:12] + b"\x80a\0" + good[-4:], good[:4] + b"\0\2" + good[6:], good[:12] + b"\x3f" + b"a" * 40,
                    good[:12] + (b"\x3f" + b"a" * 63) * 5 + b"\0" + good[-4:], good[:6] + b"\xff\xff" + good[8:]):
            with self.subTest(bad), self.assertRaises(nat64.BadMessage):
                nat64.read(bad)

    def test_no_answer(self):
        said = nat64.failure(question(long=True))
        self.assertEqual((nat64.read(said)[0], nat64.read(said)[1]), (0x8182, name("www.example.org")))

    def test_long_answers(self):
        query, four = question(), [(b"\xc0\x0c", nat64.A, 300, bytes([10, 0, 0, n])) for n in range(1, 25)]
        said, _ = self.answers(query, four=four)
        short = nat64.fit(query, said)
        self.assertGreater(len(said), 512)
        self.assertEqual((nat64.read(short)[0] & 0x200, len(short)), (0x200, len(query)))
        self.assertEqual(nat64.fit(question(long=True), said), said)

    def test_who_has_ipv4(self):
        now, found = [0.0], [{"dst": "fe80::1", "dev": "lan0", "lladdr": PC, "state": ["REACHABLE"]}, {"dst": "10.1.0.10", "dev": "lan0", "lladdr": PC, "state": ["STALE"], "confirmed": 50}, {"dst": "fe80::2", "dev": "lan0", "lladdr": TV}, {"dst": "10.2.0.9", "dev": "dmz0", "lladdr": TV}, {"dst": "10.1.0.3", "dev": "lan0"}]
        neighbors = nat64.Neighbors(lambda: found, lambda: now[0])
        self.assertEqual([neighbors.has_ipv4(*who) for who in (("lan0", "fe80::1"), ("lan0", "fe80::2"), ("dmz0", "fe80::1"), ("lan0", "fe80::9"))], [True, False, False, False])
        found[1]["confirmed"], now[0] = 9999, 3.0
        self.assertFalse(neighbors.has_ipv4("lan0", "fe80::1"))


if __name__ == "__main__":
    unittest.main()
