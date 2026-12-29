"""Everything that changes the running system. Needs root."""
import json
import os
import re
import socket
import struct
import subprocess

from .compiler import TABLE

_FORWARD = "/proc/sys/net/ipv4/ip_forward"

# Used at boot when the confirmed version cannot be loaded: let nothing in or through.
EMERGENCY = f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
	chain input {{
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
	}}
	chain forward {{
		type filter hook forward priority filter; policy drop;
	}}
}}
"""


class KernelError(RuntimeError):
    """The system refused a change. The message says why."""


def _nft(*args: str, script: str | None = None) -> str:
    try:
        done = subprocess.run(["nft", *args], input=script, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not run nft: {error}") from None
    if done.returncode != 0:
        raise KernelError(f"nftables refused the rules: {done.stderr.strip()[:500]}")
    return done.stdout


def load(script: str) -> None:
    """Load a ruleset in one transaction: all of it or nothing."""
    _nft("-f", "-", script=script)


def check(script: str) -> None:
    """Ask nftables whether it would accept a ruleset, without changing anything."""
    _nft("-c", "-f", "-", script=script)


def remove() -> None:
    """Remove our table, whether or not it exists."""
    _nft("-f", "-", script=f"table inet {TABLE}\ndelete table inet {TABLE}\n")


def set_forwarding(on: bool) -> None:
    try:
        with open(_FORWARD, "w", encoding="ascii") as file:
            file.write("1" if on else "0")
    except OSError as error:
        raise KernelError(f"could not change packet forwarding: {error}") from None


def end_connections() -> None:
    """Empty the connection table, so every open connection is checked again."""
    delete, request_ack, netfilter = (1 << 8) | 2, 0x1 | 0x4, 12
    message = struct.pack("=IHHII", 20, delete, request_ack, 1, 0) + bytes(4)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, netfilter) as link:
            link.settimeout(5)
            link.bind((0, 0))
            link.send(message)
            reply = link.recv(4096)
    except OSError as error:
        raise KernelError(f"could not end existing connections: {error}") from None
    code = struct.unpack_from("=i", reply, 16)[0]
    if code != 0:
        raise KernelError(f"could not end existing connections: {os.strerror(-code)}")


def interfaces() -> list[dict]:
    """The machine's network interfaces, without loopback."""
    try:
        done = subprocess.run(["ip", "-j", "addr"], text=True, capture_output=True, timeout=10, check=True)
        found = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise KernelError(f"could not list the interfaces: {error}") from None
    return [
        {
            "name": item["ifname"],
            "up": item.get("operstate") == "UP",
            "addresses": [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", []) if a["family"] == "inet"],
        }
        for item in found
        if item["ifname"] != "lo"
    ]


_LINE = re.compile(rf"{TABLE} (allow|deny|reject) (\*?[A-Za-z][A-Za-z0-9_-]*): (.*)")


def _read_line(entry: dict) -> dict | None:
    match = _LINE.match(str(entry.get("MESSAGE", "")))
    if not match:
        return None
    action, rule, rest = match.groups()
    values: dict[str, str] = {}
    for part in rest.split():
        key, _, value = part.partition("=")
        values.setdefault(key, value)  # an ICMP error repeats the fields of the packet it is about
    port = values.get("DPT", "")
    return {
        "time": int(entry["__REALTIME_TIMESTAMP"]) // 1_000_000,
        "action": action,
        "rule": rule,
        "in": values.get("IN", ""),
        "out": values.get("OUT", ""),
        "source": values.get("SRC", ""),
        "destination": values.get("DST", ""),
        "protocol": values.get("PROTO", ""),
        "port": int(port) if port.isdigit() else None,
    }


def traffic(limit: int) -> list[dict]:
    """Logged packets since the last start, newest first. Only the kernel can write these lines."""
    command = ["journalctl", "-k", "-r", "-q", "--no-pager", "-n", str(limit), "-g", f"^{TABLE} ",
               "-o", "json", "--output-fields=MESSAGE"]
    try:
        done = subprocess.run(command, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KernelError(f"could not read the log: {error}") from None
    if done.returncode not in (0, 1):  # 1 means that nothing matched
        raise KernelError(f"could not read the log: {done.stderr.strip()[:300]}")
    found = (_read_line(json.loads(line)) for line in done.stdout.splitlines())
    return [entry for entry in found if entry]


def warnings(interfaces) -> list[str]:
    """Things that can make the rules behave differently from what they say."""
    found = []
    present = {name for _, name in socket.if_nameindex()}
    for name in sorted(set(interfaces) - present):
        found.append(f"interface {name} does not exist on this machine")
    for item in json.loads(_nft("-j", "list", "chains"))["nftables"]:
        chain = item.get("chain", {})
        ours = (chain.get("family"), chain.get("table")) == ("inet", TABLE)
        if not ours and chain.get("type") == "filter" and chain.get("hook") in ("input", "forward"):
            found.append(
                f"another firewall also filters traffic: chain {chain['name']} in table "
                f"{chain['family']} {chain['table']}; it can drop what these rules allow"
            )
    return found
