"""An internet provider for the tests: it announces a network (RA) and hands out a prefix (DHCPv6 with prefix delegation)."""
import select
import socket
import struct
import sys
import time

PORT = sys.argv[1]
INDEX = socket.if_nametoindex(PORT)
PREFIX, NETWORK = socket.inet_pton(socket.AF_INET6, "2001:db8:77::"), socket.inet_pton(socket.AF_INET6, "2001:db8:1::")
US = struct.pack("!HH", 3, 1) + b"\x02\0\0\0\0\x99"  # DUID


def option(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def options(data):
    found, at = {}, 0
    while at + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, at)
        found[kind] = data[at + 4:at + 4 + size]
        at += 4 + size
    return found


def announce(s):
    """Router advertisement with a /64, and the flags for "other settings" and "addresses" off, as some providers do."""
    prefix = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 3600, 1800, 0) + NETWORK
    s.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + prefix, ("ff02::1", 0, 0, INDEX))


icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, INDEX)
dhcp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
dhcp.bind(("::", 547))
dhcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", INDEX))
print("ready", flush=True)
last = 0.0
while True:
    if time.monotonic() - last > 1:
        try:
            announce(icmp)
        except OSError:
            pass  # its own address is not ready yet
        last = time.monotonic()
    if not select.select([dhcp], [], [], 0.5)[0]:
        continue
    message, sender = dhcp.recvfrom(2000)
    asked = options(message[4:])
    if message[0] not in (1, 3, 5, 6) or 1 not in asked:
        continue
    answer = option(1, asked[1]) + option(2, US)
    if 25 in asked:  # a prefix for the networks behind it
        answer += option(25, asked[25][:4] + struct.pack("!II", 600, 900) + option(26, struct.pack("!IIB", 1800, 3600, 56) + PREFIX))
    dhcp.sendto(bytes([2 if message[0] == 1 else 7]) + message[1:4] + answer, sender)
