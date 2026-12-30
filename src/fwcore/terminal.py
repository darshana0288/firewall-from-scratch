"""The terminal on the web page. It is not a shell: only the commands below exist, and each checks its own words.

The commands that ask other machines run in the web app, without root. Those that look at this machine run in the
privileged service. The ones marked as admin also need the password and phone code again, and a yes each time.
"""
import re
import select
import socket
import struct
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass

from .compiler import TABLE

ADMIN_SECONDS = 5 * 60  # after the password and phone code
MOST_TEXT = 60_000
SERVICES = {"dns": "fwcore-dns.service", "filter": "fwcore-filter.service", "encrypted-dns": "fwcore-secure-dns.service", "monitor": "fwcore-monitor.service", "block-page": "fwcore-page.service"}
_HOST = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*")


class TerminalError(ValueError):
    """What to tell the person who typed the command."""


@dataclass(frozen=True)
class Command:
    usage: str
    about: str
    run: Callable[..., str]
    here: bool = False  # runs in the web app
    admin: bool = False
    warning: str = ""


def words_of(text) -> list[str]:
    if not isinstance(text, str) or len(text) > 200:
        raise TerminalError("This command is too long.")
    words = text.split()
    if not words:
        raise TerminalError("Type a command, or help.")
    if words[0].lower() not in COMMANDS:
        raise TerminalError(f"{words[0][:40]!r} is not one of the commands here. Type help to see them.")
    if not all(re.fullmatch(r"[A-Za-z0-9._:-]+", word) for word in words):
        raise TerminalError("Only letters, digits, dots, colons and dashes can be used here.")
    return [words[0].lower(), *words[1:]]


def run(text) -> str:
    """Run one command that words_of accepts. The caller has checked who may do that."""
    name, *rest = words_of(text)
    command = COMMANDS[name]
    try:
        return command.run(*rest)[:MOST_TEXT].rstrip() or "Nothing to show."
    except TypeError:
        raise TerminalError(f"Use it like this: {command.usage}") from None
    except PermissionError:
        raise TerminalError("This machine does not let the web page do that.") from None
    except (OSError, subprocess.SubprocessError) as error:
        raise TerminalError(f"That did not work: {error}") from None


def _tool(*command: str, seconds: float = 15) -> str:
    done = subprocess.run(command, text=True, capture_output=True, timeout=seconds, errors="replace", stdin=subprocess.DEVNULL)
    if done.returncode != 0:
        raise TerminalError(done.stderr.strip()[:500] or "That did not work.")
    return done.stdout


# --- asking other machines ---


def _address(host: str) -> str:
    if not _HOST.fullmatch(host):
        raise TerminalError(f"{host!r} is not a name or an address. For example: google.com or 8.8.8.8")
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except OSError:
        raise TerminalError(f"No address was found for {host}.") from None


def ping(host: str) -> str:
    address, times, lines = _address(host), [], []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as s:
        for number in range(1, 5):
            start = time.monotonic()
            s.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, number) + b"fwcore ping", (address, 0))  # the kernel adds the checksum
            while (left := start + 1 - time.monotonic()) > 0:
                if select.select([s], [], [], left)[0] and struct.unpack_from("!H", s.recv(256), 6)[0] == number:
                    times.append((time.monotonic() - start) * 1000)
                    lines.append(f"{number}  answer from {address} in {times[-1]:.1f} ms")
                    break
            else:
                lines.append(f"{number}  no answer")
            time.sleep(0.2 if len(times) == number else 0)
    return "\n".join([f"Asking {host} ({address})", *lines, f"{len(times)} of 4 answered" + (f", {sum(times) / len(times):.1f} ms on average" if times else "")])


def trace(host: str) -> str:
    address, lines, silent = _address(host), [], 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IP, 11, 1)  # IP_RECVERR: a normal user may read who refused a packet
        for hop in range(1, 21):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, hop)
            start = time.monotonic()
            try:
                s.sendto(b"fwcore trace", (address, 33433 + hop))
            except OSError:
                pass  # an earlier answer comes back here
            found = None
            poll = select.poll()
            poll.register(s, 0)
            if poll.poll(1000):
                _, more, _, _ = s.recvmsg(256, 512, socket.MSG_ERRQUEUE)
                for level, kind, data in more:
                    if (level, kind) == (socket.IPPROTO_IP, 11) and len(data) >= 24:
                        found = socket.inet_ntoa(data[20:24]), data[5] == 3
            lines.append(f"{hop:2}  {found[0]}  {(time.monotonic() - start) * 1000:.1f} ms" if found else f"{hop:2}  no answer")
            silent = 0 if found else silent + 1
            if found and (found[1] or found[0] == address):
                return "\n".join([f"The way to {host} ({address})", *lines])
            if silent == 5:
                break
    return "\n".join([f"The way to {host} ({address})", *lines, "The rest of the way does not answer. Many servers hide themselves like this."])


def lookup(name: str) -> str:
    if not _HOST.fullmatch(name):
        raise TerminalError(f"{name!r} is not a name. For example: google.com")
    try:
        found = sorted({item[4][0] for item in socket.getaddrinfo(name, None, socket.AF_INET)})
    except OSError:
        return f"{name} has no address, or the lookup failed."
    return "\n".join([name, *(f"  {address}" for address in found)])


# --- looking at this machine ---


def log_lines(count: str = "30") -> str:
    if not count.isdigit() or not 1 <= int(count) <= 300:
        raise TerminalError("Choose 1 to 300 lines. For example: log 50")
    return _tool("journalctl", "-u", "fwcore-*", "-n", count, "--no-pager", "-q", "-o", "short")


def _uptime() -> str:
    return _tool("uptime", "-p") + _tool("uptime", "-s").strip() + " was the last start"


# --- changing something: with the password again, and a yes ---


def restart(service: str) -> str:
    if service not in SERVICES:
        raise TerminalError(f"Choose one of these: {', '.join(SERVICES)}")
    if _tool("systemctl", "show", "-p", "ActiveState", "--value", SERVICES[service]).strip() == "inactive":
        raise TerminalError(f"{service} is not in use now, so there is nothing to restart.")
    _tool("systemctl", "restart", SERVICES[service], seconds=25)
    return f"{service} runs again."


def renew(port: str) -> str:
    if port not in {name for _, name in socket.if_nameindex()} - {"lo"}:
        raise TerminalError(f"There is no port {port}. Type interfaces to see them.")
    _tool("networkctl", "renew", port)
    return f"{port} asks for a new address now."


def _end_connections() -> str:
    from .kernel import end_connections  # the web app never needs it

    end_connections()
    return "All open connections ended. Devices connect again by themselves."


def _reboot() -> str:
    _tool("systemctl", "reboot")
    return "The machine restarts now. This page comes back in a minute or two."


def _help() -> str:
    width = max(len(command.usage) for command in COMMANDS.values()) + 3
    line = lambda command: f"  {command.usage:<{width}}{command.about}"  # noqa: E731
    return "\n".join(["For everyone who may change the firewall:", *(line(c) for c in COMMANDS.values() if not c.admin), "",
                      "For admins, after the password and phone code:", *(line(c) for c in COMMANDS.values() if c.admin), "",
                      "On this page:", f"  {'clear':<{width}}Empty the screen", f"  {'lock':<{width}}Stop being an admin here before the 5 minutes are over"])


COMMANDS = {
    "help": Command("help", "This list", _help, here=True),
    "ping": Command("ping google.com", "Does this name or address answer, and how fast", ping, here=True),
    "trace": Command("trace google.com", "The routers on the way there", trace, here=True),
    "lookup": Command("lookup google.com", "The addresses behind a name", lookup, here=True),
    "interfaces": Command("interfaces", "The network ports and their addresses", lambda: _tool("ip", "-br", "-4", "addr")),
    "routes": Command("routes", "Where traffic goes", lambda: _tool("ip", "-4", "route")),
    "neighbors": Command("neighbors", "The devices that this machine talked to", lambda: _tool("ip", "-4", "neigh")),
    "services": Command("services", "The parts of the firewall, and if they run", lambda: _tool("systemctl", "list-units", "fwcore-*", "--all", "--plain", "--no-legend", "--no-pager")),
    "log": Command("log 30", "The last lines that the firewall itself wrote", log_lines),
    "uptime": Command("uptime", "How long the machine runs", _uptime),
    "memory": Command("memory", "Memory in use", lambda: _tool("free", "-h")),
    "disk": Command("disk", "Space on the disk", lambda: _tool("df", "-h", "/")),
    "rules": Command("rules", "The active nftables rules of the firewall", lambda: _tool("nft", "list", "table", "inet", TABLE), admin=True, warning="This shows all rules, also the names and addresses in them. It changes nothing."),
    "restart": Command("restart dns", f"Restart one part: {', '.join(SERVICES)}", restart, admin=True, warning="This part stops for a few seconds. With dns, encrypted-dns or filter, sites do not open during that time."),
    "renew": Command("renew eth0", "Ask for a new address on a port with an automatic one", renew, admin=True, warning="The address of this port can change. If you reach this page through it, the page can lose contact."),
    "end-connections": Command("end-connections", "End every open connection", _end_connections, admin=True, warning="Calls, downloads and games of all devices are interrupted for a moment."),
    "reboot": Command("reboot", "Restart the machine", _reboot, admin=True, warning="All networks behind the firewall have no internet for a minute or two, and you must sign in again."),
}
