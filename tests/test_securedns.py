import asyncio
import json
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from fwcore import safesearch, securedns
from fwcore.model import ConfigError, parse
from fwcore.services import DNS_FILE
from fwcore.services import render as render_dns
from tests.test_model import lab

PORT = {"interface_addresses": {"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, "network_services": {"lan0": {}}}


def question(name, number=b"ab", more=b""):
    return number + struct.pack("!HHHHH", 0x0100, 1, 0, 0, bool(more)) + b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0\0\1\0\1" + more


class SecureDnsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.key, cls.cert = Path(folder.name) / "key.pem", Path(folder.name) / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=dns.test",
                        "-addext", "subjectAltName=DNS:dns.test", "-keyout", cls.key, "-out", cls.cert], check=True, capture_output=True)

    def lab(self, work, name="dns.test", trusted=True, addresses=("127.0.0.1",)):
        """Run work(upstream) with a server that answers 10.0.0.N to N.test, the slow ones last."""
        self.connections = 0

        async def server(reader, writer):
            self.connections += 1

            async def answer(asked):
                label = safesearch.question_of(asked)[0].split(".")[0]
                if label == "never":
                    return
                if label == "bye":
                    writer.close()
                    return
                await asyncio.sleep(0.2 if label == "1" else 0)
                count = 60 if label == "big" else 1
                data = asked[:2] + struct.pack("!HHHHH", 0x8180, 1, count, 0, 0) + asked[12:safesearch.question_of(asked)[2]] + b"".join(b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4\x0a\0\0" + bytes([int(label) if label.isdigit() else n]) for n in range(count))
                writer.write(struct.pack("!H", len(data)) + data)
            try:
                while True:
                    asyncio.create_task(answer(await reader.readexactly(int.from_bytes(await reader.readexactly(2), "big"))))
            except (OSError, EOFError):
                writer.close()

        async def main():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.cert, self.key)
            running = await asyncio.start_server(server, "127.0.0.1", 0, ssl=context)
            trust = ssl.create_default_context(cafile=self.cert if trusted else None)
            upstream = securedns.Upstream(name, addresses, running.sockets[0].getsockname()[1], trust)
            upstream.WAIT = 0.5
            try:
                return await work(upstream)
            finally:
                running.close()
        return asyncio.run(main())

    def test_many_lookups_share_one_connection(self):
        async def work(upstream):
            return await asyncio.gather(*(upstream.ask(question(f"{n}.test", bytes([n, 7]))) for n in range(1, 40)))
        answers = self.lab(work)
        self.assertEqual([(a[:2], safesearch.addresses_in(a)) for a in answers], [(bytes([n, 7]), [f"10.0.0.{n}"]) for n in range(1, 40)])
        self.assertEqual(self.connections, 1)

    def test_a_connection_that_ended_and_a_dead_server_are_replaced(self):
        async def work(upstream):
            first = await upstream.ask(question("2.test"))
            gone = await upstream.ask(question("bye.test"))
            return first, gone, await upstream.ask(question("3.test"))
        first, gone, last = self.lab(work, addresses=("127.0.0.77", "127.0.0.1"))  # nothing answers at the first one
        self.assertEqual((safesearch.addresses_in(first), gone, safesearch.addresses_in(last)), (["10.0.0.2"], None, ["10.0.0.3"]))

    def test_a_wrong_certificate_gives_no_answer(self):
        async def work(upstream):
            return await upstream.ask(question("2.test"))
        for more in ({"trusted": False}, {"name": "dns.google"}):
            with self.subTest(more):
                self.assertIsNone(self.lab(work, **more))
                self.assertEqual(self.connections, 0)

    def test_the_service_answers_dnsmasq(self):
        async def work(upstream):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            task = asyncio.create_task(securedns.run(upstream, port))
            await asyncio.sleep(0.1)
            ask = lambda q: asyncio.to_thread(safesearch.ask, q, ("127.0.0.1", port), 3)  # noqa: E731
            found = [await ask(q) for q in (question("5.test"), question("big.test"), question("big.test", more=b"\0\0\x29\x10\0\0\0\0\0\0\0"), question("never.test"))]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(struct.pack("!H", len(question("big.test"))) + question("big.test"))
            found.append(await reader.readexactly(int.from_bytes(await reader.readexactly(2), "big")))
            writer.close()
            task.cancel()
            return found
        small, cut, large, never, tcp = self.lab(work)
        self.assertEqual(safesearch.addresses_in(small), ["10.0.0.5"])
        self.assertEqual((cut[2] & 2, safesearch.addresses_in(cut), len(cut)), (2, [], len(question("big.test"))))
        self.assertEqual([len(safesearch.addresses_in(answer)) for answer in (large, tcp)], [60, 60])
        self.assertEqual((never[:2], never[3] & 15), (b"ab", 2))

    def test_configuration(self):
        config = parse(lab(**PORT, secure_dns="quad9", dns_servers=["1.1.1.1"]))
        self.assertEqual(json.loads(securedns.render(config)[securedns.SECURE_DNS_FILE]), {"provider": "quad9"})
        text = render_dns(config)[DNS_FILE]
        self.assertIn("no-resolv\nserver=127.0.0.1#5304\n", text)
        self.assertNotIn("1.1.1.1", text)
        self.assertEqual(securedns.render(parse(lab(**PORT))), {})
        with self.assertRaises(ConfigError):
            parse(lab(**PORT, secure_dns="1.1.1.1"))


if __name__ == "__main__":
    unittest.main()
