"""A tiny DHCP and DNS client, run inside a test host: client.py dhcp MAC [NAME] | client.py dns SERVER NAME [SOURCE]"""
import socket
import struct
import sys
import time

DEVICE = "eth0"


def dhcp(mac, name=""):
    """Ask for an address like a new device does. Prints: address router dns domain, or 'nothing'."""
    raw = bytes.fromhex(mac.replace(":", ""))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEVICE.encode())
        s.bind(("", 68))

        def ask(kind, *options):
            named = [(12, name.encode())] if name else []
            text = b"".join(bytes([code, len(value)]) + value for code, value in [(53, bytes([kind])), (55, bytes([1, 3, 6, 15])), (60, b"MSFT 5.0"), *named, *options])
            packet = struct.pack("!4B4sHH16s16s192s4s", 1, 1, 6, 0, b"test", 0, 0x8000, bytes(16), raw, bytes(192), b"\x63\x82\x53\x63")
            # Like every device, ask again if no answer comes. The first one takes 3 seconds: dnsmasq checks that the address is free.
            for wait in (5, 5):
                s.sendto(packet + text + b"\xff", ("255.255.255.255", 67))
                end = time.monotonic() + wait
                while (left := end - time.monotonic()) > 0:
                    s.settimeout(left)
                    try:
                        reply = s.recv(2048)
                    except TimeoutError:
                        break
                    found, at = {}, 240
                    while reply[at] != 255:
                        found[reply[at]] = reply[at + 2:at + 2 + reply[at + 1]]
                        at += 2 + reply[at + 1]
                    if found[53] != b"\x02" or kind == 1:  # not a late offer
                        return reply[16:20], found
            raise TimeoutError

        try:
            address, offer = ask(1)
            address, reply = ask(3, (50, address), (54, offer[54]))
        except TimeoutError:
            return "nothing"
    assert reply[53] == b"\x05", reply
    return " ".join([socket.inet_ntoa(address), socket.inet_ntoa(reply[3]), socket.inet_ntoa(reply[6]), reply[15].decode()])


def dns(server, name, source=""):
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((source, 0))
        s.settimeout(1.5)
        s.sendto(struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + question, (server, 53))
        try:
            reply = s.recv(2048)
        except TimeoutError:
            return "nothing"
    return socket.inet_ntoa(reply[-4:]) if struct.unpack("!H", reply[6:8])[0] else f"error {reply[3] & 15}"


if __name__ == "__main__":
    print({"dhcp": dhcp, "dns": dns}[sys.argv[1]](*sys.argv[2:]))
