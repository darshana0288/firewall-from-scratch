"""An internet provider for the tests: it answers PPPoE on one port, and pppd asks for the user name dana@isp and the password "right one"."""
import signal
import socket
import struct
import subprocess
import sys
from pathlib import Path

PORT, FOLDER = sys.argv[1], Path(sys.argv[2])
DISCOVERY, ANY = 0x8863, b"\xff" * 6
PADI, PADO, PADR, PADS, PADT = 0x09, 0x07, 0x19, 0x65, 0xA7
signal.signal(signal.SIGTERM, lambda *_: sys.exit())

wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(DISCOVERY))
wire.bind((PORT, DISCOVERY))
us = wire.getsockname()[4]
Path("/etc/ppp/pap-secrets").write_text('"dana@isp" provider "right one" *\n')  # this test has files of its own there
sessions = {}


def tag(kind: int, data: bytes) -> bytes:
    return struct.pack("!HH", kind, len(data)) + data


def send(to: bytes, code: int, session: int, tags: bytes) -> None:
    wire.send(to + us + struct.pack("!HBBHH", DISCOVERY, 0x11, code, session, len(tags)) + tags)


print("ready", flush=True)
try:
    while True:
        frame = wire.recv(2000)
        to, sender = frame[:6], frame[6:12]
        _, kind, code, session, size = struct.unpack("!HBBHH", frame[12:20])
        tags, unique, at = frame[20:20 + size], b"", 0
        while at + 4 <= len(tags):
            name, length = struct.unpack_from("!HH", tags, at)
            if name == 0x0103:
                unique = tag(name, tags[at + 4:at + 4 + length])
            at += 4 + length
        if to not in (us, ANY) or sender == us:
            continue
        if code == PADI:
            send(sender, PADO, 0, tag(0x0101, b"") + tag(0x0102, b"provider") + unique)
        elif code == PADR:
            number = max(sessions, default=0) + 1
            send(sender, PADS, number, tag(0x0101, b"") + unique)
            sessions[number] = subprocess.Popen(["pppd", "nodetach", "plugin", "pppoe.so", f"nic-{PORT}", "pppoe-sess", f"{number}:{sender.hex(':')}", "203.0.113.1:203.0.113.50", "auth", "require-pap", "name", "provider",
                                                 "ms-dns", "9.9.9.9", "mtu", "1492", "mru", "1492", "noccp", "noipv6", "noipx", "nodefaultroute", "ifname", f"isp{number}"], stdout=sys.stderr)
        elif code == PADT and session in sessions:
            sessions[session].terminate()
finally:
    for child in sessions.values():
        child.terminate()
