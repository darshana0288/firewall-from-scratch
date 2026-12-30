"""Sends the DNS lookups of the firewall to the internet through an encrypted connection (DNS over TLS).

dnsmasq cannot do that, so it asks this small service on the machine itself. The service keeps one connection open for
all lookups. If the encrypted way does not work, there is no answer: it never falls back to the open one.
"""
import asyncio
import contextlib
import json
import logging
import ssl
import struct
import time
from pathlib import Path

from . import safesearch
from .filter import tell_systemd
from .model import SECURE_DNS, SECURE_DNS_PORT, Config

SECURE_DNS_FILE = "secure-dns.json"
MOST_WAITING = 1000
PLAIN_SIZE = 512  # what fits in an answer over UDP, unless the question allows more
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    """Return {file name: content} with the provider, or nothing when it is off."""
    return {SECURE_DNS_FILE: json.dumps({"provider": config.secure_dns}, indent=2) + "\n"} if config.secure_dns and config.network_services else {}


def works() -> bool:
    """Whether the service on this machine gets answers."""
    for name in ("www.google.com", "www.wikipedia.org", "www.google.com"):
        if safesearch.look_up(name, lambda question: safesearch.ask(question, ("127.0.0.1", SECURE_DNS_PORT), 5)):
            return True
        time.sleep(1)
    return False


def room(question: bytes) -> int:
    """How large an answer over UDP can be: what the question says (EDNS), or 512 bytes."""
    found = safesearch.question_of(question)
    if found and struct.unpack_from("!HHH", question, 6) == (0, 0, 1) and question[found[2]:found[2] + 3] == b"\0\0\x29" and len(question) >= found[2] + 5:
        return max(PLAIN_SIZE, struct.unpack_from("!H", question, found[2] + 3)[0])
    return PLAIN_SIZE


def failure(question: bytes) -> bytes:
    """"Server failure", so that whoever asks does not wait."""
    end = found[2] if (found := safesearch.question_of(question)) else 12
    return question[:2] + bytes([0x80 | question[2] & 0x79, 0x82]) + struct.pack("!HHHH", int(end > 12), 0, 0, 0) + question[12:end]


class Connection:
    """One encrypted connection. Many questions can wait in it at the same time; the number of each says which answer is its own."""

    def __init__(self, reader, writer):
        self._reader, self._writer, self._waiting, self._last = reader, writer, {}, 0
        self.open = True
        self._task = asyncio.create_task(self._read())

    async def _read(self) -> None:
        with contextlib.suppress(OSError, EOFError, ssl.SSLError):
            while True:
                answer = await self._reader.readexactly(int.from_bytes(await self._reader.readexactly(2), "big"))
                waiting = self._waiting.get(answer[:2])
                if waiting and not waiting.done():
                    waiting.set_result(answer)
        self.close()

    def close(self) -> None:
        self.open = False
        self._writer.close()
        for waiting in self._waiting.values():
            if not waiting.done():
                waiting.set_exception(ConnectionError("the server closed the connection"))
        if self._task is not asyncio.current_task():
            self._task.cancel()

    async def ask(self, question: bytes) -> bytes:
        if len(self._waiting) >= MOST_WAITING:
            raise ConnectionError("too many lookups at once")
        while (number := struct.pack("!H", self._last)) in self._waiting:
            self._last = (self._last + 1) % 65536
        self._last = (self._last + 1) % 65536
        waiting = self._waiting[number] = asyncio.get_running_loop().create_future()
        try:
            self._writer.write(struct.pack("!H", len(question)) + number + question[2:])
            answer = await waiting
        finally:
            del self._waiting[number]
        return question[:2] + answer[2:]


class Upstream:
    """The servers of the provider. When one does not answer, the next one gets the question."""

    WAIT = 2.5  # seconds for one server, also for a new connection to it

    def __init__(self, name: str, addresses, port=853, context=None):
        self._name, self._addresses, self._port, self._context = name, list(addresses), port, context or ssl.create_default_context()
        self._connection, self._opening = None, asyncio.Lock()

    async def _connected(self) -> Connection:
        async with self._opening:
            if not self._connection or not self._connection.open:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(self._addresses[0], self._port, ssl=self._context, server_hostname=self._name), self.WAIT)
                self._connection = Connection(reader, writer)
            return self._connection

    async def ask(self, question: bytes) -> bytes | None:
        for _ in range(len(self._addresses) + 1):  # the first try can meet a connection that ended unnoticed
            address, connection = self._addresses[0], None
            try:
                connection = await self._connected()
                return await asyncio.wait_for(connection.ask(question), self.WAIT)
            except (OSError, TimeoutError, ssl.SSLError, EOFError) as error:
                log.info("%s did not answer: %s", address, error or type(error).__name__)
                if self._addresses[0] == address and (connection is None or connection is self._connection):
                    self._addresses.append(self._addresses.pop(0))  # another lookup may have done this already
                    if connection:
                        connection.close()
        return None


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, upstream: Upstream):
        self._upstream, self._tasks = upstream, set()

    def connection_made(self, transport) -> None:
        self._transport = transport

    def datagram_received(self, question: bytes, client) -> None:
        if len(question) > 12 and len(self._tasks) < MOST_WAITING:
            task = asyncio.create_task(self._answer(question, client))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _answer(self, question: bytes, client) -> None:
        answer = await self._upstream.ask(question) or failure(question)
        if len(answer) > room(question):  # says "cut off", and dnsmasq asks again over TCP
            answer = answer[:2] + bytes([answer[2] | 2, answer[3]]) + failure(question)[4:]
        self._transport.sendto(answer, client)


async def _tcp(upstream: Upstream, reader, writer) -> None:
    with contextlib.suppress(OSError, EOFError, TimeoutError):
        while True:
            question = await asyncio.wait_for(reader.readexactly(int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 30), "big")), 30)
            if len(question) <= 12:
                break
            answer = await upstream.ask(question) or failure(question)
            writer.write(struct.pack("!H", len(answer)) + answer)
            await writer.drain()
    writer.close()


async def run(upstream: Upstream, port=SECURE_DNS_PORT) -> None:
    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: _Udp(upstream), ("127.0.0.1", port))
    try:
        server = await asyncio.start_server(lambda reader, writer: _tcp(upstream, reader, writer), "127.0.0.1", port)
        tell_systemd("READY=1")
        await server.serve_forever()
    finally:
        udp.close()


def serve(settings: str) -> None:
    name, *addresses = SECURE_DNS[json.loads(Path(settings).read_text(encoding="utf-8"))["provider"]]

    async def start() -> None:
        await run(Upstream(name, addresses))
    asyncio.run(start())
