import json
import subprocess
import unittest
from unittest import mock

from fwcore import kernel

TCP = ("fwcore deny *default: IN=eth1 OUT= MAC=00:15:5d SRC=10.10.10.27 DST=10.10.10.50 LEN=52 TOS=0x00 TTL=128 ID=1 DF "
       "PROTO=TCP SPT=50000 DPT=8899 WINDOW=64240 RES=0x00 SYN URGP=0")
ICMP = ("fwcore allow lan-out: IN=lan0 OUT=wan0 SRC=10.1.0.10 DST=1.1.1.1 LEN=80 PROTO=ICMP TYPE=3 CODE=3 "
        "[SRC=1.1.1.1 DST=10.1.0.10 PROTO=UDP SPT=53 DPT=40000 ]")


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
            "time": 1800000000, "action": "deny", "rule": "*default", "in": "eth1", "out": "",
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


if __name__ == "__main__":
    unittest.main()
