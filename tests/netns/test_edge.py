"""1:1 NAT, port forwards from inside, address lists, protection of the internet port, line speed, time and mDNS, with real packets."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from fwcore.compiler import Six, compile_config
from fwcore.model import parse
from tests.netns.lab import DMZ, FW_WAN, HAS_IPV6, LAN, SECOND_PC, WAN, NetLab, inside, needs_root, run
from tests.test_model import lab, rule

PORTS = {"wan0": {"mode": "static", "address": "198.51.100.1/24", "gateway": "198.51.100.10"}, "lan0": {"mode": "static", "address": "10.1.0.1/24"}, "dmz0": {"mode": "static", "address": "10.2.0.1/24"}}
PUBLIC = "198.51.100.7"
SRC = str(Path(__file__).parents[2] / "src")


def in_background(test, ns, code, *args):
    """Run Python in one of the networks until the test ends. It prints a line when it is ready."""
    process = subprocess.Popen(inside(ns, sys.executable, "-c", textwrap.dedent(code), *args), stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": SRC})
    test.addCleanup(process.stdout.close)
    test.addCleanup(process.wait)
    test.addCleanup(process.kill)
    test.assertEqual(process.stdout.readline(), "ready\n")
    return process


@needs_root
class EdgeTest(NetLab):
    def use(self, lists=None, **changes):
        run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(lab(interface_addresses=PORTS, **changes)), lists=lists))

    def test_one_to_one(self):
        subprocess.run(inside("fw", "ip", "addr", "add", f"{PUBLIC}/32", "dev", "wan0"), capture_output=True)
        self.addCleanup(subprocess.run, inside("fw", "ip", "addr", "del", f"{PUBLIC}/32", "dev", "wan0"), capture_output=True)
        entry = [{"name": "server", "port": "wan0", "public": PUBLIC, "address": DMZ}]
        allow = [rule(name="in", src_zone="WAN", dst_zone="DMZ", destination=["srv"], services=["web80"]), rule(name="out", src_zone="DMZ")]
        self.use(one_to_one=entry, rules=allow, addresses=[{"name": "srv", "value": DMZ}], address_groups=[], services=[{"name": "web80", "protocol": "tcp", "ports": [80]}], wan_choices=[], isolated=[], port_forwards=[])
        self.assertOpen("wan", PUBLIC, 80, seen=WAN)
        self.assertBlocked("wan", PUBLIC, 22)  # still needs a rule
        self.assertOpen("dmz", WAN, 80, seen=PUBLIC)  # and it leaves with its own address
        self.assertBlocked("wan", FW_WAN, 80)

    def test_port_forward_from_inside(self):
        more = dict(rules=[rule()], port_forwards=[{"name": "dmzweb", "protocol": "tcp", "port": 8080, "to_zone": "DMZ", "to_address": DMZ, "to_port": 80}, {"name": "lanweb", "protocol": "tcp", "port": 9999, "to_zone": "LAN", "to_address": SECOND_PC, "to_port": 80}])
        self.use(**more)
        self.assertBlocked("lan", FW_WAN, 8080)
        self.use(nat_reflection=True, **more)
        self.assertOpen("lan", FW_WAN, 8080, seen=LAN)
        self.assertOpen("lan", FW_WAN, 9999, seen="10.1.0.1")  # in the same network it must come back through us
        self.assertOpen("wan", FW_WAN, 8080, seen=WAN)
        self.assertBlocked("lan", "10.1.0.1", 8080)  # the inside address of the firewall is not forwarded
        self.assertOpen("lan", WAN, 8080, seen=FW_WAN)  # nor what goes to others

    def test_address_lists(self):
        number = int.from_bytes(socket.inet_aton(WAN), "big")
        url = {"name": "bad", "url": "https://www.spamhaus.org/drop/drop.txt"}
        rules = [rule(name="no", action="reject", destination=["bad"]), rule(name="yes")]
        self.use(address_lists=[url], rules=rules)
        self.assertOpen("lan", WAN, 80)  # not downloaded yet: it blocks nothing
        self.use(address_lists=[url], rules=rules, lists={"bad": ((number, number),)})
        self.assertBlocked("lan", WAN, 80, reason="OSError")
        only = [rule(name="yes", destination=["bad"])]
        self.use(address_lists=[url], rules=only)
        self.assertBlocked("lan", WAN, 80)  # an empty list does not mean everybody
        self.use(address_lists=[url], rules=only, lists={"bad": ((number, number),)})
        self.assertOpen("lan", WAN, 80)

    def test_senders_that_cannot_be_on_the_internet(self):
        forward = [{"name": "web", "protocol": "tcp", "port": 8080, "to_zone": "DMZ", "to_address": DMZ, "to_port": 80}]
        self.use(port_forwards=forward, wan_guard={"spoofed": True})
        self.assertOpen("wan", FW_WAN, 8080)
        self.use(port_forwards=forward, wan_guard={"private": True}, rules=[rule()])
        self.assertBlocked("wan", FW_WAN, 8080)  # the address of this lab is one for examples only
        self.assertOpen("lan", WAN, 80)  # what we ask for comes back

    @unittest.skipUnless(HAS_IPV6, "this kernel has no IPv6")
    def test_ipv6(self):
        ports = {**PORTS, "lan0": {"mode": "static", "address": "10.1.0.1/24"}}
        mac = json.loads(run(*inside("lan", "ip", "-j", "link", "show", "eth0")).stdout)[0]["address"]
        web = [{"name": "web", "protocol": "tcp", "ports": [80]}, {"name": "ping", "protocol": "icmp"}]

        def use(devices, openings=(), **changes):
            data = {"rules": [rule(services=["web", "ping"]), rule(name="r2", dst_zone="DMZ")], "services": web, "port_forwards": [], "wan_choices": [], **changes}
            run(*inside("fw", "nft", "-f", "-"), input=compile_config(parse(lab(interface_addresses=ports, ipv6={"port": "wan0", "networks": ["lan0"], "openings": list(openings)}, **data)), six=Six(frozenset(devices))))

        wan, dmz, lan, refused = "fd00:4::10", "fd00:2::10", "fd00:1::10", "ConnectionRefusedError"
        use({("lan0", mac)})
        for _ in range(5):  # the first packets wait until both sides have found each other
            if self.probe("lan", wan, 80)[0] == "open":
                break
        self.assertOpen("lan", wan, 80, seen=lan)
        self.assertEqual(run(*inside("lan", "ping", "-6", "-c1", "-W2", wan)).returncode, 0)
        self.assertEqual(self.probe("lan", wan, 22)[0], "blocked")
        self.assertEqual(self.probe("lan", dmz, 80)[0], "blocked")  # only to the internet
        self.assertEqual(self.probe("lan", "fd00:1::1", 443)[0], "blocked")  # not to the firewall itself
        self.assertBlocked("wan", lan, 80)
        self.assertBlocked("dmz", lan, 80)
        self.assertBlocked("wan", "fd00:4::1", 443)
        self.assertOpen("lan", WAN, 80)  # and IPv4 as before
        # A connection that is open ends when its device gets settings of its own.
        hold = subprocess.Popen(inside("lan", sys.executable, str(Path(__file__).parent / "probe.py"), "hold", wan, "80"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(hold.stdout.close)
        self.addCleanup(hold.wait)
        self.addCleanup(hold.kill)
        self.addCleanup(hold.stdin.close)
        self.assertIn("open", hold.stdout.readline())
        use(set())
        hold.stdin.write("x\n")
        hold.stdin.flush()
        self.assertIn("blocked", hold.stdout.readline())
        self.assertEqual(self.probe("lan", wan, 80)[0], "blocked")
        self.assertOpen("lan", WAN, 80)
        # One port of one device is open to the internet, whatever the first half of its address is.
        use({("lan0", mac)}, [{"name": "web", "network": "lan0", "device": "2001:db8::10", "protocol": "tcp", "port": 80}])
        self.assertOpen("wan", lan, 80, seen=wan)
        self.assertBlocked("wan", lan, 22)
        self.assertBlocked("dmz", lan, 80)
        use({("lan0", mac)}, [{"name": "web", "network": "lan0", "device": "::11", "protocol": "tcp", "port": 80}])
        self.assertBlocked("wan", lan, 80)
        # Somebody else's address.
        use({("lan0", mac)})
        run(*inside("lan", "ip", "-6", "addr", "add", "fd00:9::9/128", "dev", "lo"))
        self.addCleanup(run, *inside("lan", "ip", "-6", "addr", "del", "fd00:9::9/128", "dev", "lo"))
        self.assertEqual(self.probe("lan", wan, 80, "fd00:9::9")[0], "blocked")

    def test_time(self):
        self.use(network_services={"lan0": {}}, time_server={"networks": ["lan0"]})
        in_background(self, "fw", """
            import threading, time
            from fwcore import local
            local.clock_is_right = lambda: True
            threading.Thread(target=local._serve_time, daemon=True).start()
            time.sleep(0.5); print("ready", flush=True); time.sleep(60)
        """)
        ask = """
            import socket, struct, sys, time
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
            try:
                s.sendto(b"\\x23" + bytes(39) + b"12345678", (sys.argv[1], 123)); data, sender = s.recvfrom(100)
                print(data[0], data[1], data[24:32] == b"12345678", abs(struct.unpack("!I", data[40:44])[0] - 2208988800 - time.time()) < 3, sender[0])
            except OSError: print("nothing")
        """
        self.assertEqual(run(*inside("lan", sys.executable, "-c", textwrap.dedent(ask), "10.1.0.1")).stdout.strip(), "36 3 True True 10.1.0.1")
        self.assertEqual(run(*inside("dmz", sys.executable, "-c", textwrap.dedent(ask), "10.2.0.1")).stdout.strip(), "nothing")

    def test_devices_are_found_in_another_network(self):
        self.use(network_services={"lan0": {}, "dmz0": {}}, mdns={"networks": ["lan0", "dmz0"]})
        in_background(self, "fw", """
            from fwcore.local import Reflector
            r = Reflector(["lan0", "dmz0", "gone0"]); r.look(); print("ready", flush=True)
            while True: r.once(5)
        """)
        listen = """
            import socket, struct, sys
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("224.0.0.251", 5353))
            s.setsockopt(0, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton(sys.argv[1]))
            print("ready", flush=True)
            while True:
                data, sender = s.recvfrom(2000); print(data.hex(), sender[0], sender[1], flush=True)
        """
        printer = in_background(self, "dmz", listen, DMZ)
        question = bytes.fromhex("000000000001000000000000") + b"\x04_ipp\x04_tcp\x05local\0\0\x0c\x80\x01"
        send = """
            import socket, sys
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", 5353)); s.setsockopt(0, socket.IP_MULTICAST_IF, socket.inet_aton(sys.argv[2]))
            s.sendto(bytes.fromhex(sys.argv[1]), ("224.0.0.251", 5353))
        """
        run(*inside("lan", sys.executable, "-c", textwrap.dedent(send), question.hex(), LAN))
        got = printer.stdout.readline().split()
        self.assertEqual(got, [(question[:-2] + b"\0\x01").hex(), "10.2.0.1", "5353"])

    def test_line_speed(self):
        """The queue is on our side, both ways, and goes away again."""
        if subprocess.run(inside("fw", "tc", "qdisc", "add", "dev", "lo", "root", "cake"), capture_output=True).returncode:
            self.skipTest("this kernel has no CAKE")
        run(*inside("fw", "tc", "qdisc", "del", "dev", "lo", "root"))
        self.use(rules=[rule()], line_speeds={"wan0": {"down": 20, "up": 10}})
        code = """
            import sys, json
            from fwcore import kernel
            speeds = json.loads(sys.argv[1])
            print(kernel.shape(speeds), kernel.shape(speeds), [i for i in kernel.interfaces() if i["name"].startswith("fwin")])
        """
        def shape(speeds):
            return run(*inside("fw", sys.executable, "-c", textwrap.dedent(code), json.dumps(speeds)), env={**os.environ, "PYTHONPATH": SRC}).stdout.strip()

        def megabits(way, seconds=2):
            """How fast the LAN sends to, or gets from, a machine on the internet."""
            sink = in_background(self, "wan", """
                import socket, sys, time
                s = socket.create_server(("0.0.0.0", 0 or int(sys.argv[2]))); print("ready", flush=True); c, _ = s.accept(); c.settimeout(1)
                if sys.argv[1] == "down":
                    end = time.monotonic() + 3
                    try:
                        while time.monotonic() < end: c.sendall(bytes(65536))
                    except OSError: pass
                else:
                    total, first = 0, time.monotonic()
                    try:
                        while (n := len(c.recv(65536))): total += n
                    except OSError: pass
                    print(total, flush=True)
            """, way, str(self.port))
            source = """
                import socket, sys, time
                c = socket.create_connection((sys.argv[1], int(sys.argv[3])), 3); c.settimeout(1); total, end = 0, time.monotonic() + 2
                try:
                    while time.monotonic() < end:
                        if sys.argv[2] == "down": total += len(c.recv(65536))
                        else: total += c.send(bytes(65536))
                except OSError: pass
                print(total)
            """
            sent = int(run(*inside("lan", sys.executable, "-c", textwrap.dedent(source), WAN, way, str(self.port))).stdout)
            self.port += 1
            return (sent if way == "down" else int(sink.stdout.readline())) * 8 / 1e6 / seconds

        self.port = 7000
        self.assertGreater(megabits("down"), 50)
        self.assertEqual(shape({"wan0": [20, 10]}), "True False []")
        down, up = megabits("down"), megabits("up")
        self.assertTrue(10 < down < 24, down)
        self.assertTrue(5 < up < 16, up)  # what still waits in the sender arrives later
        self.assertEqual(shape({"wan0": [40, 10]}), "True False []")
        self.assertEqual(shape({}), "True False []")
        self.assertGreater(megabits("up"), 50)
        self.assertNotIn("fwin", run(*inside("fw", "ip", "link")).stdout)

    def test_guests_sign_in_first(self):
        """A device reaches nothing, sees the page, types the code, and is out again when an admin ends it."""
        portal = {"networks": ["lan0"], "title": "Cafe", "codes": [{"name": "family", "code": "blue-sky-7"}]}
        out = [rule(name="out", src_zone="LAN", dst_zone="WAN", action="allow"), rule(name="in", src_zone="DMZ", dst_zone="LAN", action="allow")]
        settings = {"network_services": {"lan0": {}}, "guest_portal": portal, "rules": out}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        chosen, sessions = json.dumps({**portal, "text": "", "hours": 1, "codes": [{"name": "family", "code": "blue-sky-7", "hours": 1, "devices": 1, "until": None}]}), f"{folder.name}/sessions.json"
        in_background(self, "fw", """
            import json, sys
            from pathlib import Path
            from fwcore import portal
            server = portal.Portal(json.loads(sys.argv[1]), portal.Guests(json.loads(sys.argv[1]), Path(sys.argv[2])))
            print("ready", flush=True)
            server.serve_forever()
        """, chosen, sessions)

        def let_in(*devices):
            run(*inside("fw", sys.executable, "-c", "import json, sys; from fwcore import kernel; kernel.let_in({tuple(d) for d in json.loads(sys.argv[1])})", json.dumps(devices)), env={**os.environ, "PYTHONPATH": SRC})

        def visit(url, *more):
            return subprocess.run(inside("lan", "curl", "-sS", "-m", "3", "--noproxy", "*", "--http0.9", *more, url), text=True, capture_output=True).stdout

        self.use(**settings)
        self.assertBlocked("lan", WAN, 443, reason="ConnectionRefusedError")
        self.assertOpen("dmz", LAN, 443)  # others reach it, and get their answer
        self.assertIn("<h1>Cafe</h1>", visit(f"http://{WAN}/generate_204", "-L"))
        self.assertIn("not right", visit("http://10.1.0.1:5390/", "-d", "code=nothing"))
        self.assertIn("connected until", visit("http://10.1.0.1:5390/", "-d", "code=blue-sky-7"))
        found = json.loads(Path(sessions).read_text())
        self.assertEqual([(entry["network"], entry["address"]) for entry in found], [("lan0", LAN)])
        let_in((found[0]["network"], found[0]["mac"]))
        self.assertOpen("lan", WAN, 80, seen=FW_WAN)
        use = self.hold("lan", WAN, 443, LAN)
        self.assertEqual(use(), "open")
        let_in()
        self.assertEqual(use(), "blocked")  # also what was open
        self.use(**{**settings, "guest_portal": {**portal, "exempt": [LAN]}})
        self.assertOpen("lan", WAN, 443)
        self.assertBlocked("lan", WAN, 443, source=SECOND_PC, reason="ConnectionRefusedError")
