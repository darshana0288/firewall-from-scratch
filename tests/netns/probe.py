"""Small network tools that run inside a test namespace."""
import selectors
import socket
import sys


def family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def serve(ports):
    """Reply to each TCP line or UDP packet with the peer address we see."""
    poll = selectors.DefaultSelector()
    for port in ports:
        for af, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                try:
                    s = socket.socket(af, kind)
                except OSError:
                    continue  # no IPv6 on this kernel
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if af == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((host, port))
                if kind == socket.SOCK_STREAM:
                    s.listen()
                poll.register(s, selectors.EVENT_READ, "listen" if kind == socket.SOCK_STREAM else "udp")
    print("ready", flush=True)
    while True:
        for key, _ in poll.select():
            s = key.fileobj
            if key.data == "listen":
                poll.register(s.accept()[0], selectors.EVENT_READ, "tcp")
            elif key.data == "udp":
                _, peer = s.recvfrom(100)
                s.sendto(peer[0].encode(), peer)
            else:
                try:
                    if not s.recv(100):
                        raise OSError
                    s.sendall(s.getpeername()[0].encode())
                except OSError:
                    poll.unregister(s)
                    s.close()


def connect(kind, host, port, source):
    s = socket.socket(family(host), kind)
    s.settimeout(1)
    if source:
        s.bind((source, 0))
    s.connect((host, port))
    return s


def ask(s):
    s.sendall(b"x\n")
    return s.recv(100).decode()


def main():
    mode, *args = sys.argv[1:]
    if mode == "serve":
        serve([int(a) for a in args])
    kind = socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM
    host, port, source = args[0], int(args[1]), args[2] if len(args) > 2 else None
    try:
        s = connect(kind, host, port, source)
        print("open", ask(s), flush=True)
    except OSError as error:
        print("blocked", type(error).__name__, flush=True)
        return
    if mode == "hold":  # keep one connection open and use it on request
        for _ in sys.stdin:
            try:
                print("open", ask(s), flush=True)
            except OSError as error:
                print("blocked", type(error).__name__, flush=True)


main()
