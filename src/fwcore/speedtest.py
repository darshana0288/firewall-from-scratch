"""Measures how fast the internet connection is, with the public test servers of Cloudflare. Runs only when somebody asks."""
import http.client
import ssl
import time

HOST = "speed.cloudflare.com"
SECONDS = 6  # for each direction
BLOCK = 256 * 1024
PIECE = 50_000_000  # the server refuses to send 100 MB at once
DOWN, UP = 2 * PIECE, PIECE  # at most, so that a fast line does not move gigabytes


def _connect() -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(HOST, timeout=10, context=ssl.create_default_context())


def _speed(size: int, start: float) -> int:
    return round(size * 8 / max(time.monotonic() - start, 0.001))


def download() -> int:
    """Bits per second."""
    link = _connect()
    try:
        size, start = 0, None
        while size < DOWN and (start is None or time.monotonic() - start < SECONDS):
            link.request("GET", f"/__down?bytes={PIECE}", headers={"User-Agent": "firewall"})
            reply = link.getresponse()
            if reply.status != 200:
                raise OSError(f"the test server answered {reply.status}")
            start = start or time.monotonic()  # connecting does not count
            while time.monotonic() - start < SECONDS and (data := reply.read(BLOCK)):
                size += len(data)
        return _speed(size, start)
    finally:
        link.close()


def upload() -> int:
    """Bits per second. Sends zeros."""
    link = _connect()
    try:
        link.putrequest("POST", "/__up")
        link.putheader("User-Agent", "firewall")
        link.putheader("Content-Type", "application/octet-stream")
        link.putheader("Transfer-Encoding", "chunked")
        link.endheaders()
        size, start, chunk = 0, time.monotonic(), b"%x\r\n" % BLOCK + bytes(BLOCK) + b"\r\n"
        while time.monotonic() - start < SECONDS and size < UP:
            link.send(chunk)
            size += BLOCK
        link.send(b"0\r\n\r\n")
        link.getresponse().read()
        return _speed(size, start)
    finally:
        link.close()


def run() -> dict:
    try:
        return {"time": int(time.time()), "down": download(), "up": upload()}
    except (OSError, http.client.HTTPException) as error:
        raise OSError(f"The speed test did not work: {error}") from None
