"""Dynamic routing: learns the way to other networks from other routers (OSPF, BGP, RIP), and tells them about ours.

FRRouting does the work. This part writes its settings, starts its programs, and writes down which neighbors answer
and what they told us. The way to the internet of a WAN port always counts more than one that was learned.
"""
import json
import logging
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

from .model import Config
from .reporter import SECRETS
from .store import write_file

ROUTING_FILE = "routing.json"
RUN, PROGRAMS, MEET = Path("/run/fwcore-routing"), Path("/usr/lib/frr"), Path("/run/frr")
MOST_ROUTES = 10000  # of one BGP neighbor
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    chosen = config.routing
    if not chosen:
        return {}
    ports = {name: item.address for name, item in config.interface_addresses.items() if item.address}
    if config.vpn:
        ports["vpn0"] = config.vpn.address
    if config.openvpn:
        ports["ovpn0"] = config.openvpn.address
    if config.ike:
        ports["ike0"] = config.ike.address
    ours = [str(ports[name].network) for name in chosen.announce]
    first = next((ports[name].ip for name in (*chosen.announce, *chosen.ospf_networks, *chosen.rip_networks, *sorted(ports)) if name in ports), None)
    return {ROUTING_FILE: json.dumps({"id": str(first), "announce": ours, "ospf": {"ports": list(chosen.ospf_networks), "area": chosen.area, "secret": chosen.secret} if chosen.ospf_networks else None,
                                      "bgp": {"as": chosen.number, "neighbors": [{"name": n.name, "address": str(n.address), "as": n.number, "secret": n.secret} for n in chosen.neighbors]} if chosen.neighbors else None,
                                      "rip": {"ports": list(chosen.rip_networks), "secret": chosen.rip_secret} if chosen.rip_networks else None}, indent=2) + "\n"}


def settings(chosen: dict, read) -> dict[str, str]:
    """{program: its settings}. read(name) gives a password. They are only for FRRouting."""
    allowed = "".join(f"ip prefix-list ours seq {5 * (n + 1)} permit {network}\n" for n, network in enumerate(chosen["announce"])) + "ip prefix-list ours seq 9999 deny any\n"
    only_ours = f"{allowed}!\nroute-map ours permit 10\n match ip address prefix-list ours\n!\n"
    found = {"zebra": "log stdout warnings\n"}
    ospf, bgp = chosen["ospf"], chosen["bgp"]
    if ospf:
        key = read(ospf["secret"]) if ospf["secret"] else None
        if key and not re.fullmatch(r"[!-~]{1,16}", key):
            raise ValueError("the OSPF key can have up to 16 characters without spaces")
        ports = "".join(f"interface {port}\n ip ospf area {ospf['area']}\n" + (f" ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 {key}\n" if key else "") + "!\n" for port in ospf["ports"])
        found["ospfd"] = f"log stdout notifications\n{only_ours}{ports}router ospf\n ospf router-id {chosen['id']}\n log-adjacency-changes\n redistribute connected route-map ours\n!\n"
    if bgp:
        lines, inside = [], []
        for n in bgp["neighbors"]:
            key = read(n["secret"]) if n["secret"] else None
            if key and not re.fullmatch(r"[!-~]{1,80}", key):
                raise ValueError(f"the password for {n['name']} can have up to 80 characters without spaces")
            lines += [f" neighbor {n['address']} remote-as {n['as']}", f" neighbor {n['address']} description {n['name']}", f" neighbor {n['address']} timers 10 30", *([f" neighbor {n['address']} password {key}"] if key else [])]
            # Only our own networks go out, so nobody sends the traffic of others through us.
            inside += [f"  neighbor {n['address']} activate", f"  neighbor {n['address']} route-map ours out", f"  neighbor {n['address']} maximum-prefix {MOST_ROUTES}"]
        found["bgpd"] = "\n".join([f"log stdout notifications\n{only_ours}router bgp {bgp['as']}", f" bgp router-id {chosen['id']}", " no bgp ebgp-requires-policy", " bgp log-neighbor-changes", *lines, " address-family ipv4 unicast", "  redistribute connected route-map ours", *inside, " exit-address-family", "!"]) + "\n"
    if rip := chosen.get("rip"):
        key = read(rip["secret"]) if rip["secret"] else None
        if key and not re.fullmatch(r"[!-~]{1,16}", key):
            raise ValueError("the RIP key can have up to 16 characters without spaces")
        chain = f"key chain rip\n key 1\n  key-string {key}\n exit\nexit\n!\n" if key else ""
        ports = "".join(f"interface {port}\n ip rip send version 2\n ip rip receive version 2\n" + (" ip rip authentication mode md5\n ip rip authentication key-chain rip\n" if key else "") + "exit\n!\n" for port in rip["ports"])
        found["ripd"] = f"{only_ours}{chain}{ports}router rip\n version 2\n" + "".join(f" network {port}\n" for port in rip["ports"]) + " redistribute connected route-map ours\nexit\n!\n"
    return found


def rip_neighbors(text: str, routes: list[dict]) -> list[dict]:
    """How the neighbors with RIP are doing. FRRouting says it only as a table."""
    found = []
    for address, refused in re.findall(r"^\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+\d+\s+\d+\s+\S+\s*$", text.partition("Routing Information Sources:")[2], re.M):
        up = refused == "0" or any(route["from"] == "RIP" and route["gateway"] == address for route in routes)
        found.append({"kind": "RIP", "name": address, "address": address, "port": "", "up": up, "state": "Connected" if up else "It sends something that is not accepted. Is the key the same on both sides?"})
    return found


def neighbors(chosen: dict, ospf: dict, bgp: dict) -> list[dict]:
    """How each neighbor is doing."""
    found = []
    for name, entries in (ospf.get("neighbors") or {}).items():
        for entry in entries if isinstance(entries, list) else []:
            state = str(entry.get("nbrState") or entry.get("state") or "")
            found.append({"kind": "OSPF", "name": name, "address": entry.get("ifaceAddress") or entry.get("address") or name, "port": str(entry.get("ifaceName", "")).split(":")[0], "up": state.startswith("Full") or state.startswith("2-Way"), "state": state})
    peers = (bgp.get("ipv4Unicast") or bgp).get("peers") or {}
    for n in (chosen["bgp"] or {"neighbors": []})["neighbors"]:
        peer = peers.get(n["address"], {})
        found.append({"kind": "BGP", "name": n["name"], "address": n["address"], "port": "", "up": peer.get("state") == "Established", "state": peer.get("state", "Starting"), "routes": peer.get("pfxRcd", 0)})
    return found


def learned(routes: dict) -> list[dict]:
    """The networks that others told us about and that are in use."""
    found = []
    for network, entries in routes.items():
        for entry in entries:
            if entry.get("protocol") in ("ospf", "bgp", "rip") and entry.get("selected") and entry.get("installed"):
                hops = [hop for hop in entry.get("nexthops", []) if hop.get("active") and hop.get("ip")]
                if hops:
                    found.append({"network": network, "from": entry["protocol"].upper(), "gateway": hops[0]["ip"], "port": hops[0].get("interfaceName", "")})
    return sorted(found, key=lambda entry: tuple(map(int, re.findall(r"\d+", entry["network"]))))[:1000]


def _tell(*command: str) -> str | None:
    try:
        done = subprocess.run(["vtysh", *command], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        log.warning("vtysh: %s", (done.stdout + done.stderr).strip()[-500:])
    return done.stdout if done.returncode == 0 else None


def _ask(question: str) -> dict:
    try:
        return json.loads(_tell("-c", question) or "{}")
    except ValueError:
        return {}


def serve(path: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    status = RUN / "status.json"
    try:
        files = settings(chosen, lambda name: (SECRETS / name).read_text(encoding="utf-8").strip())
    except (OSError, ValueError) as error:
        text = "The password is not on this machine. Choose Change and type it again" if isinstance(error, OSError) else str(error)
        write_file(status, json.dumps({"neighbors": [], "routes": [], "problem": text}), 0o644)
        log.error("%s", text)
        signal.pause()
        return
    if (PROGRAMS / "mgmtd").exists():  # newer versions need it, and it takes no file
        files = {"mgmtd": None, **files}
    stopping, running = [], {}
    MEET.mkdir(mode=0o755, exist_ok=True)
    shutil.chown(MEET, "frr", "frr")  # systemd makes it for root
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    for name, text in files.items():
        file = RUN / f"{name}.conf"
        if text is not None:
            write_file(file, text, 0o600)
            shutil.chown(file, "frr", "frr")
        by_file = text is not None and name != "ripd"  # in newer versions, mgmtd holds the settings of ripd, so they go in through vtysh
        running[name] = subprocess.Popen([str(PROGRAMS / name), "-u", "frr", "-g", "frr", "-A", "127.0.0.1", "-P", "0", *(["-f", str(file)] if by_file else [])], stdin=subprocess.DEVNULL)
        time.sleep(1)
        if name == "ripd":
            shutil.chown(file, "root", "root")
            for _ in range(5):
                if _tell("-f", str(file)) is not None:
                    break
                time.sleep(1)
    after = 0.0
    while not stopping and all(process.poll() is None for process in running.values()):
        if time.monotonic() >= after:
            routes = learned(_ask("show ip route json"))
            near = neighbors(chosen, _ask("show ip ospf neighbor json") if chosen["ospf"] else {}, _ask("show bgp ipv4 unicast summary json") if chosen["bgp"] else {})
            near += rip_neighbors(_tell("-c", "show ip rip status") or "", routes) if chosen.get("rip") else []
            write_file(status, json.dumps({"neighbors": near, "routes": routes, "problem": None}), 0o644)
            after = time.monotonic() + 5
        time.sleep(0.3)
    for process in reversed(running.values()):  # first those that tell the neighbors, then the one that takes the ways away
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
    status.unlink(missing_ok=True)
    raise SystemExit(0 if stopping else 1)
