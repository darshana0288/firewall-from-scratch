import http.server
import threading
import unittest
from unittest import mock

from fwcore import speedtest


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    status, asked, received = 200, [], 0

    def do_GET(self):
        Site.asked.append(self.path)
        size = int(self.path.partition("=")[2])
        self.send_response(Site.status)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(bytes(size))

    def do_POST(self):
        while size := int(self.rfile.readline(), 16):
            Site.received += len(self.rfile.read(size))
            self.rfile.readline()
        self.rfile.readline()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


class SpeedTest(unittest.TestCase):
    def setUp(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Site.status, Site.asked, Site.received = 200, [], 0
        for name, value in (("PIECE", 1_000_000), ("DOWN", 2_000_000), ("UP", 1_000_000), ("_connect", lambda: speedtest.http.client.HTTPConnection(*server.server_address))):
            patch = mock.patch.object(speedtest, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_measures_both_ways(self):
        found = speedtest.run()
        self.assertEqual(Site.asked, ["/__down?bytes=1000000"] * 2)
        self.assertEqual(Site.received, 4 * speedtest.BLOCK)
        self.assertTrue(found["down"] > 0 < found["up"])

    def test_says_when_the_server_refuses(self):
        Site.status = 403
        with self.assertRaisesRegex(OSError, "did not work: the test server answered 403"):
            speedtest.run()
