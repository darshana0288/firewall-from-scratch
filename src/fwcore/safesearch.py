"""Safe search: which names lead to the strict servers of a search engine, and a small DNS server that says where these are.

The companies offer these servers for schools and families. An answer with the address of the strict server is enough:
it shows the certificate of the normal name, and leaves out what is not for children.
"""
import contextlib
import os
import socket
import struct
import threading
import time

PORT = 5303  # of this DNS server, only on 127.0.0.1
KEEP_SECONDS = 300
_COUNTRIES = [*"""com ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy
hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st
td tg tl tm tn to tt vu ws""".split(),
              *(f"com.{code}" for code in """af ag ar au bd bh bn bo br bz co cu cy do ec eg et fj gh gi gt hk jm kh kw lb ly mm mt mx my na ng ni np om pa pe pg
ph pk pr py qa sa sb sg sl sv tj tr tw ua uy vc vn""".split()),
              *(f"co.{code}" for code in "ao bw ck cr id il in jp ke kr ls ma mz nz th tz ug uk uz ve vi za zm zw".split())]
# What can be chosen: {strict server: its normal names}
SAFE = {
    "search": {
        "forcesafesearch.google.com": [f"www.google.{country}" for country in _COUNTRIES],
        "strict.bing.com": ["www.bing.com", "edgeservices.bing.com"],
        "safe.duckduckgo.com": ["duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com"],
        "forcesafe.search.brave.com": ["search.brave.com"],
    },
    # The names are from Google's help for schools.
    "youtube": {"restrict.youtube.com": ["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"]},
}


def names(chosen) -> dict[str, str]:
    """{normal name: strict server}"""
    return {name: server for key in chosen for server, normal in SAFE[key].items() for name in normal}


def question_of(packet: bytes) -> tuple[str, int, int] | None:
    """(name, type, where the question ends) of a DNS packet with one question."""
    if len(packet) < 17 or struct.unpack_from("!H", packet, 4)[0] != 1:
        return None
    parts, at = [], 12
    while at < len(packet) and packet[at]:
        if packet[at] > 63:
            return None
        parts.append(packet[at + 1:at + 1 + packet[at]].decode("ascii", "replace").lower())
        at += packet[at] + 1
    if at + 5 > len(packet):
        return None
    return ".".join(parts), struct.unpack_from("!H", packet, at + 1)[0], at + 5


def addresses_in(packet: bytes) -> list[str]:
    """The IPv4 addresses in a DNS answer."""
    asked = question_of(packet)
    if not asked:
        return []
    found, at = [], asked[2]
    with contextlib.suppress(struct.error, IndexError):
        for _ in range(struct.unpack_from("!H", packet, 6)[0]):
            while packet[at] and packet[at] < 64:
                at += packet[at] + 1
            at += 2 if packet[at] else 1
            kind, _, _, size = struct.unpack_from("!HHIH", packet, at)
            at += 10
            if kind == 1 and size == 4 and at + 4 <= len(packet):
                found.append(socket.inet_ntoa(packet[at:at + 4]))
            at += size
    return found


def ask(question: bytes, server=("127.0.0.1", 53), seconds=1.5) -> bytes | None:
    """The answer of the DNS server of the firewall, because it knows the servers that the admin chose."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(seconds)
        s.connect(server)
        for _ in range(2):
            s.send(question)
            with contextlib.suppress(TimeoutError):
                answer = s.recv(4096)
                if answer[:2] == question[:2]:
                    return answer
    return None


def look_up(name: str, ask=ask) -> list[str]:
    question = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + struct.pack("!BHH", 0, 1, 1)
    return addresses_in(ask(question) or b"")


class Safe:
    """Answers with the address of the strict server. Without one it answers "server failure", never the normal address."""

    def __init__(self, chosen, ask=ask, clock=time.monotonic):
        self._names, self._ask, self._clock, self._known, self._mutex = names(chosen), ask, clock, {}, threading.Lock()

    def _addresses(self, server: str) -> list[str]:
        with self._mutex:
            seen, known = self._known.get(server, (None, []))
            if seen is None or self._clock() - seen > KEEP_SECONDS:
                known = look_up(server, self._ask) or known  # an old address is better than none
                if known:
                    self._known[server] = self._clock(), known
            return known

    def answer(self, packet: bytes) -> bytes | None:
        asked = question_of(packet)
        if not asked or packet[2] & 0xF8:
            return None
        name, kind, end = asked
        if name not in self._names:  # dnsmasq also sends what is under a name, and that is an ordinary one
            return self._ask(packet)
        found, code = [], 0
        if kind == 1:  # nothing for the other kinds, so that the device takes this one
            found = self._addresses(self._names[name])
            code = 0 if found else 2
        records = b"".join(struct.pack("!HHHIH", 0xC00C, 1, 1, KEEP_SECONDS, 4) + socket.inet_aton(address) for address in found)
        return packet[:2] + bytes([0x80 | packet[2] & 1, 0x80 | code]) + struct.pack("!HHHH", 1, len(found), 0, 0) + packet[12:end] + records

    def serve(self) -> None:
        """Start answering, in the background."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", PORT))

        def work() -> None:
            while True:
                with contextlib.suppress(OSError):
                    packet, client = s.recvfrom(2048)
                    answer = self.answer(packet)
                    if answer:
                        s.sendto(answer, client)
        for _ in range(4):  # one that waits for an answer does not hold up the others
            threading.Thread(target=work, daemon=True).start()
