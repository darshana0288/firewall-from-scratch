"""Two real internet connections. The first one stops answering while its cable stays in."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fwcore import kernel, monitor
from fwcore.engine import Engine
from fwcore.store import Store
from tests.netns.lab import needs_root, run
from tests.test_failover import two

SETUP = """
ip link set lo up
for n in 0 1; do
  ip link add wan$n type veth peer name eth0 netns far$n
  ip addr add 10.9$n.0.1/24 dev wan$n; ip link set wan$n up
  ip -n far$n addr add 10.9$n.0.2/24 dev eth0; ip -n far$n link set eth0 up; ip -n far$n link set lo up
  ip -n far$n addr add 1.1.1.1/32 dev lo
  ip route add default via 10.9$n.0.2 dev wan$n metric $((100 + n * 100))
done
"""


def through():
    return json.loads(run("ip", "-j", "route", "get", "1.1.1.1").stdout)[0]["dev"]


@needs_root
class RealFailoverTest(unittest.TestCase):
    def elsewhere(self) -> bool:
        """Run this test in a network of its own. True if that was done, False inside of it."""
        if os.environ.get("FW_FAILOVER_LAB") != "1":
            done = subprocess.run(["unshare", "--net", "--mount", sys.executable, "-m", "unittest", self.id()], env={**os.environ, "FW_FAILOVER_LAB": "1"}, text=True, capture_output=True, timeout=100)
            self.assertEqual(done.returncode, 0, done.stderr)
            return True
        run("mount", "-t", "tmpfs", "lab", "/run")  # the names of our networks stay in here
        for n in (0, 1):
            run("ip", "netns", "add", f"far{n}")
        run("sh", "-ec", SETUP)
        return False

    def test_moves_to_the_backup_and_back(self):
        if self.elsewhere():
            return
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            (folder / "failover.json").write_text(json.dumps({"ports": ["wan0", "wan1"]}))
            changed = []
            real = mock.Mock(wraps=kernel, spec=kernel)
            for skipped in ("save_settings", "use_settings", "load", "check", "set_forwarding", "end_connections"):
                setattr(real, skipped, mock.Mock())
            real.setting_files.side_effect, real.warnings.side_effect, real.manages_addresses.side_effect = dict, lambda ports: [], lambda: True
            engine = Engine(Store(folder / "store"), real)
            with mock.patch.object(monitor, "PROBE_SECONDS", 0.1), mock.patch.object(kernel, "MONITOR_RUN", folder):
                threading.Thread(target=monitor.watch_ways, args=(str(folder / "failover.json"), folder, changed), daemon=True).start()
                engine.apply(json.dumps(two()), 600)

                def wait(port):
                    end = time.monotonic() + 25
                    while time.monotonic() < end:
                        engine.follow_internet()
                        if through() == port:
                            return
                        time.sleep(0.2)
                    self.fail(f"the traffic does not go through {port}")

                time.sleep(1)
                wait("wan0")
                run("ip", "-n", "far0", "addr", "del", "1.1.1.1/32", "dev", "lo")
                wait("wan1")
                run("ip", "-n", "far0", "addr", "add", "1.1.1.1/32", "dev", "lo")
                wait("wan0")
                self.assertEqual(changed, [("way_gone", "wan0"), ("way_back", "wan0")])
                self.assertEqual(run("ip", "route", "show", "default", "proto", "88").stdout, "")

    def test_chosen_traffic_goes_through_the_other_port(self):
        if self.elsewhere():
            return
        run("ip", "netns", "add", "pc")
        run("sh", "-ec", "ip link add lan0 type veth peer name eth0 netns pc; ip addr add 10.1.0.1/24 dev lan0; ip link set lan0 up; ip -n pc link set lo up;"
            "ip -n pc addr add 10.1.0.5/24 dev eth0; ip -n pc addr add 10.1.0.6/24 dev eth0; ip -n pc link set eth0 up; ip -n pc route add default via 10.1.0.1;"
            "echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv4/conf/wan1/rp_filter")
        serve = "import socket, sys\ns = socket.create_server(('', 80))\nwhile True:\n c, a = s.accept(); c.sendall(f'{sys.argv[1]} {a[0]}'.encode()); c.close()"
        for n in (0, 1):
            process = subprocess.Popen(["ip", "netns", "exec", f"far{n}", sys.executable, "-c", serve, f"far{n}"])
            self.addCleanup(process.wait)
            self.addCleanup(process.kill)
        ask = "import socket, sys\ntry: print(socket.create_connection(('1.1.1.1', 80), 2, (sys.argv[1], 0)).recv(99).decode())\nexcept OSError as e: print(e)"

        def use(device):
            return run("ip", "netns", "exec", "pc", sys.executable, "-c", ask, device).stdout.strip()

        real, works = mock.Mock(wraps=kernel, spec=kernel), {"wan0": True, "wan1": True}
        for skipped in ("save_settings", "use_settings"):
            setattr(real, skipped, mock.Mock())
        real.setting_files.side_effect, real.warnings.side_effect, real.manages_addresses.side_effect, real.internet_works.side_effect = dict, lambda ports: [], lambda: True, lambda: works
        rules = {"rules": [{"name": "out", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow"}], "outbound_nat": [{"name": "nat", "src_zone": "LAN"}]}
        with tempfile.TemporaryDirectory() as name:
            engine = Engine(Store(Path(name)), real)
            engine.apply(json.dumps(two(**rules, wan_choices=[{"name": "tv", "port": "wan1", "source": ["10.1.0.5"], "services": ["web"]}])), 600)
            time.sleep(0.5)
            for wan1, tv in ((True, "far1 10.91.0.1"), (False, "far0 10.90.0.1"), (True, "far1 10.91.0.1")):
                works["wan1"] = wan1
                engine.follow_internet()
                self.assertEqual((use("10.1.0.5"), use("10.1.0.6")), (tv, "far0 10.90.0.1"))
            engine.cancel()
            engine.follow_internet()
            # Half of the connections, but the same device and server always the same way. More servers make more chances.
            run("sh", "-ec", "for n in 0 1; do for i in $(seq 1 30); do ip -n far$n addr add 9.9.9.$i/32 dev lo; done; done; ip -n far0 addr add 8.8.0.9/32 dev lo; ip -n far1 addr add 8.8.1.9/32 dev lo")
            web = {"name": "web", "protocol": "tcp", "port": 80, "to_zone": "LAN", "to_address": "10.1.0.5"}
            engine.apply(json.dumps(two(**rules, failover={"backup": "wan1", "share": 50}, port_forwards=[web])), 600)
            time.sleep(0.5)
            engine.follow_internet()
            many = ask.replace("'1.1.1.1'", "sys.argv[1]").replace(", (sys.argv[1], 0)", "")
            ways = [[run("ip", "netns", "exec", "pc", sys.executable, "-c", many, f"9.9.9.{i}").stdout.strip() for i in range(1, 31)] for _ in range(2)]
            self.assertEqual(ways[0], ways[1])
            self.assertTrue(5 <= ways[0].count("far1 10.91.0.1") <= 25 and set(ways[0]) == {"far0 10.90.0.1", "far1 10.91.0.1"}, ways[0])
            # Who comes in on the backup port gets the answer from there, whatever the default way is.
            process = subprocess.Popen(["ip", "netns", "exec", "pc", sys.executable, "-c", serve, "pc"])
            self.addCleanup(process.wait)
            self.addCleanup(process.kill)
            time.sleep(0.3)
            for n in (0, 1):
                come = many.replace("(sys.argv[1], 80)", f"('10.9{n}.0.1', 80)").replace(", 2)", f", 2, ('8.8.{n}.9', 0))")
                self.assertEqual(run("ip", "netns", "exec", f"far{n}", sys.executable, "-c", come).stdout.strip(), f"pc 8.8.{n}.9")
            engine.cancel()
            engine.follow_internet()
            self.assertNotIn("88", run("ip", "rule").stdout)

    def test_only_internet_ports_on_hyper_v_stop_cutting_large_blocks(self):
        if self.elsewhere():
            return
        self.assertEqual(kernel.send_single_packets(["wan0", "gone"]), [])  # these are not ports of Hyper-V
        with mock.patch.object(kernel, "_hyper_v", lambda port: port == "wan0"):
            self.assertEqual(kernel.send_single_packets(["wan1", "wan0"]), ["wan0"])
            self.assertEqual(kernel.send_single_packets(["wan0"]), [])  # the kernel says that it is off now
        with mock.patch.object(kernel, "_hyper_v", lambda port: True):
            self.assertEqual(kernel.send_single_packets(["wan0", "wan1"]), ["wan1"])
            with self.assertRaisesRegex(kernel.KernelError, "gone"):
                kernel.send_single_packets(["gone"])


if __name__ == "__main__":
    unittest.main()
