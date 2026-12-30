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
    def test_moves_to_the_backup_and_back(self):
        if os.environ.get("FW_FAILOVER_LAB") != "1":
            done = subprocess.run(["unshare", "--net", "--mount", sys.executable, "-m", "unittest", "tests.netns.test_failover"], env={**os.environ, "FW_FAILOVER_LAB": "1"}, text=True, capture_output=True, timeout=100)
            self.assertEqual(done.returncode, 0, done.stderr)
            return
        run("mount", "-t", "tmpfs", "lab", "/run")  # the names of our networks stay in here
        for n in (0, 1):
            run("ip", "netns", "add", f"far{n}")
        run("sh", "-ec", SETUP)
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


if __name__ == "__main__":
    unittest.main()
