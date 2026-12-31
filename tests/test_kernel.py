import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fwcore import kernel

TCP = ("fwcore deny *default: IN=eth1 OUT= MAC=00:15:5d SRC=10.10.10.27 DST=10.10.10.50 LEN=52 TOS=0x00 TTL=128 ID=1 DF "
       "PROTO=TCP SPT=50000 DPT=8899 WINDOW=64240 RES=0x00 SYN URGP=0")
ICMP = ("fwcore allow lan-out: IN=lan0 OUT=wan0 SRC=10.1.0.10 DST=1.1.1.1 LEN=80 PROTO=ICMP TYPE=3 CODE=3 "
        "[SRC=1.1.1.1 DST=10.1.0.10 PROTO=UDP SPT=53 DPT=40000 ]")


class PortGroupTest(unittest.TestCase):
    def test_a_group_made_anew_gets_its_ports_back(self):
        """From a spare line to LACP only the file of the group changes, not those of its ports."""
        files = {"05-fwcore-lag-lan.netdev": "Kind=bond", "05-fwcore-no8.network": "Bond=lag-lan\n", "05-fwcore-no9.network": "DHCP=no\n"}
        with mock.patch.object(kernel, "setting_files", return_value=files), mock.patch.object(kernel, "_exists", return_value=True):
            with self.assertRaisesRegex(kernel.KernelError, "^no8 could not"):
                kernel._join_ports({"05-fwcore-lag-lan.netdev"}, seconds=0)
            kernel._join_ports({"05-fwcore-eth0.network"}, seconds=0)


class TrafficLogTest(unittest.TestCase):
    def read(self, *messages, code=0):
        out = "".join(json.dumps({"MESSAGE": m, "__REALTIME_TIMESTAMP": "1800000000123456"}) + "\n" for m in messages)
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], code, out, "no access")):
            return kernel.traffic(10)

    def test_older_entries_are_only_read_when_asked_for(self):
        for older, wanted in ((False, "-k"), (True, "_TRANSPORT=kernel")):
            with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as ran:
                kernel.traffic(10, older)
            self.assertEqual([word for word in ran.call_args[0][0] if word in ("-k", "_TRANSPORT=kernel")], [wanted])

    def test_reads_a_blocked_packet(self):
        self.assertEqual(self.read(TCP), [{
            "time": 1800000000, "action": "deny", "rule": "*default", "in": "eth1", "out": "", "page": False,
            "source": "10.10.10.27", "destination": "10.10.10.50", "protocol": "TCP", "port": 8899}])

    def test_the_packet_inside_an_icmp_error_does_not_replace_the_outer_one(self):
        entry = self.read(ICMP)[0]
        self.assertEqual((entry["source"], entry["destination"], entry["protocol"]), ("10.1.0.10", "1.1.1.1", "ICMP"))

    def test_other_lines_are_skipped(self):
        self.assertEqual(self.read("fwcore something else", "", [102, 119]), [])

    def test_no_match_is_empty_and_a_failure_is_reported(self):
        self.assertEqual(self.read(code=1), [])
        with self.assertRaisesRegex(kernel.KernelError, "could not read the log"):
            self.read(code=2)


class DevicesTest(unittest.TestCase):
    def test_joins_addresses_we_gave_out_and_devices_seen(self):
        near = [{"dst": "10.1.0.5", "dev": "eth2", "lladdr": "3c:22:fb:01:02:03", "state": ["STALE"]}, {"dst": "10.1.0.6", "dev": "eth2", "state": ["FAILED"]},
                {"dst": "10.1.0.7", "dev": "eth2", "lladdr": "00:15:5d:01:02:03", "state": ["REACHABLE"]}]
        given = [{"address": a, "mac": "3c:22:fb:01:02:03", "name": n, "expires": 1} for a, n in (("10.1.0.5", "phone"), ("10.1.0.9", "tv"))]
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(kernel, "MAKERS", Path(folder) / "oui.txt"), mock.patch.dict(kernel._makers, clear=True), \
                mock.patch.object(kernel, "leases", return_value=given), mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(near), "")):
            kernel.MAKERS.write_text("3C-22-FB   (hex)\t\tApple, Inc.\n3C22FB     (base 16)\t\tApple, Inc.\n", encoding="utf-8")
            found = {d["address"]: (d["name"], d["interface"], d["online"], d["maker"]) for d in kernel.devices()}
        self.assertEqual(found, {"10.1.0.5": ("phone", "eth2", True, "Apple, Inc."), "10.1.0.9": ("tv", "", False, "Apple, Inc."), "10.1.0.7": ("", "eth2", True, "")})


if __name__ == "__main__":
    unittest.main()
