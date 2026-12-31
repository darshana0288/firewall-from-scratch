"""Two firewalls as a pair, with real keepalived and conntrackd: one goes away in the middle of a connection."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fwcore import pair
from fwcore.compiler import compile_config
from fwcore.model import parse
from tests.netns.lab import run

NAME = f"fwp{os.getpid()}-"
KEY = "s" + "a" * 24
FIRST = {
    "version": 1, "interfaces": {"wan0": "WAN", "lan0": "LAN", "cable0": "MGMT"},
    "interface_addresses": {"wan0": {"mode": "static", "address": "198.51.100.4/24", "gateway": "198.51.100.10"}, "lan0": {"mode": "static", "address": "10.1.0.2/24"}, "cable0": {"mode": "static", "address": "10.9.0.1/30"}},
    "network_services": {"lan0": {"dhcp": {"from": "10.1.0.100", "to": "10.1.0.120"}}},
    "rules": [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}], "outbound_nat": [{"name": "nat", "src_zone": "LAN"}],
    "pair": {"port": "cable0", "peer": "10.9.0.2", "secret": KEY, "addresses": {"wan0": {"shared": "198.51.100.1", "other": "198.51.100.5"}, "lan0": {"shared": "10.1.0.1", "other": "10.1.0.3"}}},
}
RUN = """
import json, sys
from pathlib import Path
from fwcore import pair
folder, text = Path(sys.argv[1]), Path(sys.argv[2]).read_text()
pair.RUN = pair.SECRETS = folder
pair.Pair.__init__.__defaults__ = (folder, str(folder / "leases"), *pair.Pair.__init__.__defaults__[2:])
def ask(what, **more):
    if what == "pair_give": return {"settings": json.loads(text), "files": {"secrets/x": "y"}}
    (folder / "taken.json").write_text(json.dumps(more)); return {"same": True}
pair.serve(str(folder / "pair.json"), ask)
"""


def inside(name, *command):
    return ["ip", "netns", "exec", NAME + name, *command]


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("keepalived") and shutil.which("conntrackd"), "this machine has no keepalived or conntrackd")
class PairTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for name in ("switch", "a", "b", "pc", "web"):
            run("ip", "netns", "add", NAME + name)
            self.addCleanup(subprocess.run, ["ip", "netns", "del", NAME + name], capture_output=True)
            run(*inside(name, "ip", "link", "set", "lo", "up"))
        for net in ("lan", "wan"):
            run(*inside("switch", "ip", "link", "add", net, "type", "bridge"))
            run(*inside("switch", "ip", "link", "set", net, "up"))
        for place, port, net in (("a", "lan0", "lan"), ("a", "wan0", "wan"), ("b", "lan0", "lan"), ("b", "wan0", "wan"), ("pc", "eth0", "lan"), ("web", "eth0", "wan")):
            run(*inside("switch", "ip", "link", "add", f"{net}-{place}", "type", "veth", "peer", "name", port, "netns", NAME + place))
            run(*inside("switch", "ip", "link", "set", f"{net}-{place}", "master", net, "up"))
        run(*inside("a", "ip", "link", "add", "cable0", "type", "veth", "peer", "name", "cable0", "netns", NAME + "b"))
        self.settings = {"a": FIRST, "b": pair.for_second(FIRST)}
        self.services = {}
        for place, settings in self.settings.items():
            for port, item in settings["interface_addresses"].items():
                run(*inside(place, "ip", "addr", "add", item["address"], "dev", port))
                run(*inside(place, "ip", "link", "set", port, "up"))
            run(*inside(place, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
            config = parse(settings)
            run(*inside(place, "nft", "-f", "-"), input=compile_config(config))
            own = self.folder / place
            own.mkdir()
            (own / "pair.json").write_text(pair.render(config)["pair.json"])
            (own / KEY).write_text("a long secret for both\n")
            (own / "leases").write_text(f"leases of {place}\n")
            (own / "settings.json").write_text(json.dumps(self.settings["b"]))
            (own / "run.py").write_text(RUN)
        for place, address, way in (("pc", "10.1.0.10/24", "10.1.0.1"), ("web", "198.51.100.10/24", None)):
            run(*inside(place, "ip", "addr", "add", address, "dev", "eth0"))
            run(*inside(place, "ip", "link", "set", "eth0", "up"))
            if way:
                run(*inside(place, "ip", "route", "add", "default", "via", way))

    def start(self, place):
        own = self.folder / place
        log = open(self.folder / f"{place}.log", "w")
        self.addCleanup(log.close)
        process = subprocess.Popen(inside(place, sys.executable, str(own / "run.py"), str(own), str(own / "settings.json")), stdout=log, stderr=log)
        self.services[place] = process
        self.addCleanup(process.wait)
        self.addCleanup(process.terminate)

    def status(self, place):
        try:
            return json.loads((self.folder / place / "status.json").read_text())
        except (OSError, ValueError):
            return {}

    def until(self, what, ready, seconds=25):
        end = time.monotonic() + seconds
        while not ready():
            if time.monotonic() > end:
                self.fail(f"{what}: {self.status('a')} {self.status('b')}\n" + "\n".join((self.folder / f"{place}.log").read_text()[-1500:] for place in self.services))
            time.sleep(0.2)

    def connections_followed(self, place):
        return len(subprocess.run(["pgrep", "-f", f"conntrackd -C {self.folder}/{place}/"], capture_output=True, text=True).stdout.split())

    def answers_dhcp(self, place):
        return "67" in run(*inside(place, "nft", "list", "set", "inet", "fwcore", "pair_active")).stdout.split("type inet_service")[1]

    def test_the_second_one_takes_over(self):
        self.start("a")
        self.until("the first one works", lambda: self.status("a").get("active"))
        self.start("b")
        self.until("the second one has the settings", lambda: self.status("a").get("same") and self.status("b").get("seen"))
        time.sleep(3)
        self.assertEqual((self.status("a")["active"], self.status("b")["active"]), (True, False))
        self.assertEqual(json.loads(json.loads((self.folder / "b" / "taken.json").read_text())["text"]), self.settings["b"])
        self.assertEqual((self.answers_dhcp("a"), self.answers_dhcp("b"), (self.folder / "b" / "standby").exists()), (True, False, True))
        code = "import socket\ns = socket.create_server(('', 80))\nwhile True:\n c, a = s.accept()\n while d := c.recv(99): c.sendall(a[0].encode())\n c.close()"
        server = subprocess.Popen(inside("web", sys.executable, "-c", code))
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        time.sleep(0.5)
        code = "import socket, sys\ns = socket.create_connection(('198.51.100.10', 80), 5)\ns.settimeout(25)\nfor line in sys.stdin:\n s.sendall(b'x'); print(s.recv(99).decode(), flush=True)"
        client = subprocess.Popen(inside("pc", sys.executable, "-c", code), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        for close in (client.stdout.close, client.wait, client.kill, client.stdin.close):
            self.addCleanup(close)

        def talk():
            client.stdin.write("x\n")
            client.stdin.flush()
            return client.stdout.readline().strip()
        self.assertEqual(talk(), "198.51.100.1")  # the shared address
        time.sleep(1.5)
        # The program that passes on the connections stops by itself: the addresses stay, and it starts again.
        self.assertEqual(self.connections_followed("a"), 1)
        subprocess.run(["pkill", "-ABRT", "-f", f"conntrackd -C {self.folder}/a/"], check=True)
        self.until("the program starts again", lambda: "starts again" in (self.folder / "a.log").read_text() and self.connections_followed("a") == 1)
        time.sleep(2)
        self.assertEqual((self.services["a"].poll(), self.status("a")["active"], self.status("b")["active"], talk()), (None, True, False, "198.51.100.1"))
        time.sleep(1.5)
        # The first firewall loses its power.
        for port in ("lan-a", "wan-a"):
            run(*inside("switch", "ip", "link", "set", port, "down"))
        run(*inside("a", "ip", "link", "set", "cable0", "down"))
        start = time.monotonic()
        self.assertEqual(talk(), "198.51.100.1")  # the same connection goes on
        print(f"the connection went on after {time.monotonic() - start:.1f} s")
        self.until("the second one works", lambda: self.status("b")["active"] and self.answers_dhcp("b"))
        self.assertFalse((self.folder / "b" / "standby").exists())
        # It comes back, and nothing moves again.
        run(*inside("a", "ip", "link", "set", "cable0", "up"))
        for port in ("lan-a", "wan-a"):
            run(*inside("switch", "ip", "link", "set", port, "up"))
        self.until("the first one waits", lambda: self.status("a").get("active") is False and self.status("a").get("same"))
        time.sleep(4)
        self.assertEqual((self.status("a")["active"], self.status("b")["active"], talk()), (False, True, "198.51.100.1"))
        # A cable is pulled out of the one that works.
        run(*inside("switch", "ip", "link", "set", "wan-b", "down"))
        self.until("the one with all its cables works", lambda: self.status("a")["active"] and not self.status("b")["active"])
        self.assertEqual(talk(), "198.51.100.1")
        run(*inside("switch", "ip", "link", "set", "wan-b", "up"))
        time.sleep(4)
        # An update or a restart says goodbye.
        self.services["a"].terminate()
        self.until("the second one works again", lambda: self.status("b")["active"], 8)
        self.assertEqual(talk(), "198.51.100.1")


if __name__ == "__main__":
    unittest.main()
