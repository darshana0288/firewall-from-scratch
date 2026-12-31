"""Two firewalls as a pair: one works, the other one waits and takes over when the first one is gone.

Devices use addresses that belong to both ("shared"). keepalived gives them to the one that works, conntrackd tells the
other one about open connections, so that they go on, and this service brings the settings, their passwords and the
addresses that DHCP gave out to the second firewall. The settings are changed on the first one only.
"""
import base64
import contextlib
import hashlib
import json
import logging
import secrets
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .model import CONNECTIONS_PORT, PAIR_PORT, Config
from .reporter import SECRETS, STANDBY
from .services import LEASES
from .store import write_file

PAIR_FILE = "pair.json"
RUN = Path("/run/fwcore-pair")
MOST = 8_000_000
EVERY = 3
ONLY_ACTIVE = (67, 5353)  # DHCP, and the search for printers and TVs: two answers would be one too many
log = logging.getLogger("fwcore")


def render(config: Config) -> dict[str, str]:
    pair = config.pair
    if not pair:
        return {}
    own = {name: item.address for name, item in config.interface_addresses.items() if item.address}
    shared = [{"port": e.port, "own": str(own[e.port].ip), "other": str(e.other), "shared": f"{e.shared}/{own[e.port].network.prefixlen}"} for e in pair.addresses]
    return {PAIR_FILE: json.dumps({"second": pair.second, "port": pair.port, "own": str(own[pair.port].ip), "peer": str(pair.peer), "secret": pair.secret, "shared": shared}, indent=2) + "\n"}


def for_second(settings: dict) -> dict:
    """The settings of the second firewall, made from those of the first."""
    found = json.loads(json.dumps(settings))
    pair, ports = found["pair"], found["interface_addresses"]

    def swap(port: str, address: str) -> str:
        old, size = ports[port]["address"].split("/")
        ports[port]["address"] = f"{address}/{size}"
        return old
    own = swap(pair["port"], pair["peer"])
    addresses = {port: {"shared": entry["shared"], "other": swap(port, entry["other"])} for port, entry in pair["addresses"].items()}
    found["pair"] = {**pair, "second": True, "peer": own, "addresses": addresses}
    return found


# --- the programs of others ---


def keepalived(chosen: dict) -> str:
    """One heartbeat on every shared network and on the cable between the two. Only when all are silent, the other one is gone.
    When both are there, the one with more working ports has the addresses; if that is equal, nothing moves."""
    lines = ["global_defs {", " router_id firewall", " vrrp_garp_master_refresh 60", " script_user root", " enable_script_security", "}", "vrrp_sync_group all {", " group {", "  cable", *(f"  n{number}" for number in range(len(chosen["shared"]))), " }"]
    if chosen["shared"]:
        lines += [" track_interface {", *(f"  {port} weight 10" for port in sorted({e["port"].split(".")[0] for e in chosen["shared"]})), " }", " sync_group_tracking_weight"]
    lines.append("}")

    def instance(name, number, port, own, other, shared=None):
        return [f"vrrp_instance {name} {{", " state BACKUP", f" interface {port}", " dont_track_primary", f" virtual_router_id {number}", " priority 100", " advert_int 1", f" unicast_src_ip {own}", " unicast_peer {", f"  {other}", " }",
                *([" virtual_ipaddress {", f"  {shared} dev {port}", " }"] if shared else []), "}"]
    lines += instance("cable", 1, chosen["port"], chosen["own"], chosen["peer"])
    for number, entry in enumerate(chosen["shared"]):
        lines += instance(f"n{number}", number + 2, entry["port"], entry["own"], entry["other"], entry["shared"])
    return "\n".join(lines) + "\n"


def conntrackd(chosen: dict, run: Path) -> str:
    ours = sorted({"127.0.0.1", chosen["own"], chosen["peer"], *(a for e in chosen["shared"] for a in (e["own"], e["other"]))})
    return "\n".join(["Sync {", " Mode FTFW {", "  DisableExternalCache Off", "  CommitTimeout 1800", "  PurgeTimeout 5", " }", " UDP {", f"  IPv4_address {chosen['own']}", f"  IPv4_Destination_Address {chosen['peer']}", f"  Port {CONNECTIONS_PORT}", f"  Interface {chosen['port']}",
                      "  SndSocketBuffer 1249280", "  RcvSocketBuffer 1249280", "  Checksum on", " }", "}", "General {", " HashSize 32768", " HashLimit 131072", " LogFile off", " Syslog off", f" LockFile {run}/conntrackd.lock", " UNIX {", f"  Path {run}/conntrackd.ctl", " }",
                      " NetlinkBufferSize 2097152", " NetlinkBufferSizeMaxGrowth 8388608", " Filter From Userspace {", "  Protocol Accept {", "   TCP", "   UDP", "   ICMP", "  }", "  Address Ignore {", *(f"   IPv4_address {address}" for address in ours), "  }", " }", "}"]) + "\n"


# --- the talk between the two ---


def _box(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.scrypt(secret.encode(), salt=b"firewall pair", n=2**14, r=8, p=1, dklen=32)))


def _line(connection: socket.socket, file) -> bytes:
    line = file.readline(MOST)
    if not line.endswith(b"\n"):
        raise OSError("the other firewall hung up")
    return line.strip()


def tell(box: Fernet, address: tuple[str, int], what: dict, own: str = "") -> dict:
    """Ask the second firewall. It answers only who has the same secret, and each question works once."""
    with socket.create_connection(address, 5, (own, 0)) as connection, connection.makefile("rb") as file:
        once = _line(connection, file).decode("ascii")
        connection.settimeout(60)
        connection.sendall(box.encrypt(json.dumps({**what, "once": once}).encode()) + b"\n")
        try:
            answer = json.loads(box.decrypt(_line(connection, file)))
        except InvalidToken:
            raise OSError("the other firewall has another secret") from None
        if answer.pop("once", None) != once + "!":
            raise OSError("the other firewall gave an old answer")
        return answer


def hear(box: Fernet, listener: socket.socket, peer: str, answer) -> None:
    """Answer one question of the first firewall, if there is one."""
    try:
        connection, (sender, _) = listener.accept()
    except TimeoutError:
        return
    opened = time.monotonic()
    with connection, connection.makefile("rb") as file:
        if sender != peer:
            return
        connection.settimeout(10)
        try:
            once = secrets.token_hex(16)
            connection.sendall(once.encode() + b"\n")
            try:
                what = json.loads(box.decrypt(_line(connection, file)))
            except InvalidToken:
                connection.sendall(b"no\n")
                log.warning("the first firewall has another secret")
                return
            if what.pop("once", None) != once:
                return
            connection.sendall(box.encrypt(json.dumps({**answer(what, opened), "once": once + "!"}).encode()) + b"\n")
        except (OSError, ValueError, KeyError, TypeError) as error:
            log.warning("the talk with the first firewall broke off: %s", error)


# --- the service ---


def _run(*command: str) -> bool:
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if done.returncode:
        log.warning("%s: %s", " ".join(command[:4]), done.stderr.strip()[-300:])
    return done.returncode == 0


class Pair:
    """Which one works now, and what changes when that changes."""

    def __init__(self, chosen: dict, run: Path = RUN, leases: str = LEASES, command=_run, clock=time.time):
        self.chosen, self._run, self._leases, self._command, self._clock = chosen, run, Path(leases), command, clock
        self.active: bool | None = None
        self.status = {"active": False, "since": int(clock()), "seen": None, "same": False, "problem": None}
        self._held: str | None = None  # the addresses that the other one gave out
        self._lock = threading.Lock()
        self._stops: list[float] = []  # when conntrackd stopped by itself

    def _conntrackd(self, *what: str) -> None:
        for option in what:
            self._command("conntrackd", "-C", str(self._run / "conntrackd.conf"), option)

    def look(self) -> None:
        """Does this machine have the shared addresses?"""
        done = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=10)
        try:
            here = {a["local"] for port in json.loads(done.stdout) for a in port.get("addr_info", []) if "local" in a}
        except ValueError:
            return
        wanted = [e["shared"].split("/")[0] for e in self.chosen["shared"]]
        if any(address in here for address in wanted) and not all(address in here for address in wanted):
            return  # it is just moving
        active = bool(wanted) and wanted[0] in here
        if active != self.active:
            self._change(active)
        if active:  # also after new rules, which start without it
            self._command("nft", "add", "element", "inet", "fwcore", "pair_active", "{ " + ", ".join(map(str, ONLY_ACTIVE)) + " }")

    def share_again(self) -> None:
        """conntrackd stopped and is new: it knows only what the kernel has. Exchange everything with the other one."""
        self._stops = [*self._stops[-2:], self._clock()]
        self._conntrackd(*(("-R", "-B") if self.active else ("-n",)))

    def _change(self, active: bool) -> None:
        log.info("this firewall %s now", "works" if active else "waits")
        if active:
            self._conntrackd("-c", "-f", "-R", "-B")  # use what the other one told us, then tell it what we have
            with self._lock:
                if self._held is not None and self._command("systemctl", "stop", "fwcore-dns.service"):
                    self._write_leases()
                    self._command("systemctl", "start", "fwcore-dns.service")
                self._held = None
            (self._run / STANDBY.name).unlink(missing_ok=True)
        else:
            self._conntrackd("-n")  # not "-t": it would cut open connections if the addresses are back in a moment
            self._command("nft", "flush", "set", "inet", "fwcore", "pair_active")
            write_file(self._run / STANDBY.name, "", 0o644)
        self.active = active
        self.status |= {"active": active, "since": int(self._clock())}

    def _write_leases(self) -> None:
        try:
            with open(self._leases, "r+", encoding="utf-8") as file:  # it keeps its owner
                file.write(self._held)
                file.truncate()
        except OSError as error:
            log.warning("could not take over the addresses that DHCP gave out: %s", error)

    def leases(self) -> str | None:
        """What the other one has to know if it takes over."""
        if not self.active:
            return None
        try:
            return self._leases.read_text(encoding="utf-8")
        except OSError:
            return None

    def hold(self, leases) -> None:
        with self._lock:
            if isinstance(leases, str) and not self.active:
                self._held = leases

    def say(self) -> None:
        often = len(self._stops) == 3 and self._clock() - self._stops[0] < 120
        problem = self.status["problem"] or ("Open connections are not passed on: conntrackd stops again and again. The rest of the pair works" if often else None)
        write_file(self._run / "status.json", json.dumps({**self.status, "problem": problem, "second": self.chosen["second"]}), 0o644)


def serve(path: str, ask=None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if ask is None:
        from .helper import ask
    chosen = json.loads(Path(path).read_text(encoding="utf-8"))
    pair, stopping = Pair(chosen), threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    try:
        box = _box((SECRETS / chosen["secret"]).read_text(encoding="utf-8").strip())
    except OSError:
        pair.status["problem"] = "The secret is not on this machine. Choose Change and type it again"
        pair.say()
        stopping.wait()
        return
    for name, text in (("keepalived.conf", keepalived(chosen)), ("conntrackd.conf", conntrackd(chosen, RUN))):
        write_file(RUN / name, text, 0o600)

    def follow_connections() -> subprocess.Popen:
        (RUN / "conntrackd.lock").unlink(missing_ok=True)  # after a crash
        started = subprocess.Popen(["conntrackd", "-C", str(RUN / "conntrackd.conf")], stdin=subprocess.DEVNULL)
        time.sleep(0.5)  # it has to be there when the first change comes
        return started
    connections, heartbeat = follow_connections(), None
    if chosen["shared"]:
        heartbeat = subprocess.Popen(["keepalived", "-n", "-l", "-f", str(RUN / "keepalived.conf"), "-p", str(RUN / "keepalived.pid"), "-r", str(RUN / "vrrp.pid"), "-c", str(RUN / "checkers.pid")], stdin=subprocess.DEVNULL)

    def answer(what: dict, opened: float) -> dict:
        pair.hold(what.get("leases"))
        try:
            found = ask("pair_take", text=json.dumps(what["settings"]), files=what["files"], opened_at=opened) if what.get("settings") else {"same": False}
        except RuntimeError as error:
            found = {"same": False, "problem": str(error)[:300]}
        pair.status |= {"seen": int(time.time()), "same": bool(found.get("same")), "problem": found.get("problem")}
        return {**found, "leases": pair.leases(), "active": pair.active}

    def question() -> None:
        try:
            given = ask("pair_give")
            found = tell(box, (chosen["peer"], PAIR_PORT), {**given, "leases": pair.leases()}, chosen["own"])
            pair.hold(found.get("leases"))
            pair.status |= {"seen": int(time.time()), "same": bool(found.get("same")), "problem": f"The second firewall says: {found['problem']}" if found.get("problem") else None}
        except (RuntimeError, OSError, ValueError) as error:
            pair.status |= {"problem": f"The second firewall does not answer: {error}"[:300], "same": False}

    def talk() -> None:
        listener = None
        while not stopping.is_set():
            if not chosen["second"]:
                question()
                stopping.wait(EVERY)
                continue
            try:
                if listener is None:
                    listener = socket.create_server((chosen["own"], PAIR_PORT), backlog=4)
                    listener.settimeout(1)
                hear(box, listener, chosen["peer"], answer)
            except OSError as error:
                log.warning("cannot listen for the first firewall: %s", error)
                stopping.wait(2)
    threading.Thread(target=talk, daemon=True).start()
    ended = False
    while not stopping.is_set():
        if heartbeat and heartbeat.poll() is not None:
            log.error("keepalived stopped by itself with the code %s", heartbeat.returncode)
            ended = True
            break
        if connections.poll() is not None:  # without it, only open connections are at risk. The addresses stay where they are
            log.error("conntrackd stopped by itself with the code %s and starts again", connections.returncode)
            connections = follow_connections()
            with contextlib.suppress(subprocess.TimeoutExpired):
                pair.share_again()
        with contextlib.suppress(subprocess.TimeoutExpired):
            pair.look()
        pair.say()
        stopping.wait(1)
    for program in filter(None, (heartbeat, connections)):  # keepalived says goodbye, so the other one takes over at once
        program.terminate()
        try:
            program.wait(8)
        except subprocess.TimeoutExpired:
            program.kill()
    (RUN / "status.json").unlink(missing_ok=True)
    raise SystemExit(1 if ended else 0)
