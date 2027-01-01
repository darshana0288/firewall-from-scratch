"""Safe apply: a new version stays only if someone confirms it in time.

The confirm must arrive over a connection opened after the rules changed,
because an older connection keeps working even when new ones are blocked.
"""
import contextlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass, replace

from . import __version__, addresses, backup, blocked, countries, diff, filter, flows, intrusion, ipsec, ipv6, lists, local, monitor, nat64, openvpn, ovpnsites, page, pair, portal, portlogin, pppoe, programs, reporter, routing, securedns, services, shared, signin, terminal, updates, vlanserver, websites
from . import kernel as real_kernel
from .compiler import Six, compile_config, rules_on, wan_marks
from .model import PPPOE_INTERFACE, Config, ConfigError, loads, merge
from .schedule import is_on
from .store import State, Store

CONSOLE = {"user": "console", "source": "local"}

DEFAULT_SECONDS = 90
MIN_SECONDS, MAX_SECONDS = 10, 600
MAX_ENTRIES = 5000  # of a log, in one answer
VPN_PROOF, VPN_QUIET = 180, 60  # seconds without a new proof of the key, and without any data, until a VPN device counts as gone
MOVE_DELAY = 1.5  # the answer must reach the browser before the address it came from is gone
log = logging.getLogger("fwcore")


class ApplyError(RuntimeError):
    """The request cannot be done now. The message is safe to show."""


def _settings(config: Config) -> dict[str, str]:
    """The files that go with a version, next to its rules."""
    return {**addresses.render(config), **services.render(config), **securedns.render(config), **filter.render(config), **monitor.render(config), **countries.render(config), **page.render(config), **blocked.render(config), **vlanserver.render(config), **lists.render(config), **local.render(config), **reporter.render(config), **pppoe.render(config), **portal.render(config), **ipsec.render(config), **routing.render(config), **intrusion.render(config), **pair.render(config), **websites.render(config), **openvpn.render(config), **ovpnsites.render(config), **flows.render(config), **portlogin.render(config), **nat64.render(config)}


def _changed(before: dict[str, str], after: dict[str, str]) -> set[str]:
    return {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}


def _harmless(before: dict, after: dict) -> bool:
    """Whether a change cannot take away anyone's way to the firewall."""
    changed = {change["section"] for change in diff.compare(before, after)}
    return bool(changed) and changed <= {"dns_filter", "activity", "blocked", "block_page", "secure_dns", "friction", "limits", "network_templates", "device_info", "dynamic_dns", "notices", "syslog", "dns_names", "dnssec", "time_server", "mdns", "line_speeds", "priorities", "auto_backup", "guest_portal", "intrusion", "flow_export", "sign_in_server", "other_firewalls", "watched_by", "settings_given", "settings_from"}


@dataclass(frozen=True)
class _Pending:
    version: int
    token: str
    applied_at: float
    deadline: float
    move_at: float | None = None  # when to change addresses, DHCP or DNS, if this version does
    keep_for: dict | None = None  # who made a change that needs no confirm


class Engine:
    def __init__(self, store: Store, kernel=real_kernel, clock=time.monotonic, audit=None, wall=time.time):
        self._wall = wall
        self._timed: tuple | None = None  # the version in use, its configuration, and which rules with a schedule are on
        self._places: tuple = (None, None, ())  # the blocked countries, the date of the list, and their addresses
        self._lists: tuple = (None, None, {})  # the address lists, when they were updated, and their addresses
        self._locked: tuple | None = ()  # the version in the locked backup, and the file with its passphrase. () is not known yet
        self._through: str | None = ""  # the backup port, if the traffic goes there. "" is not known yet
        self._chosen: tuple | None = None  # what is sent through a chosen internet port, and which of these ports work
        self._placed: tuple = (None, None, 0)  # the version whose devices are in their VLAN, these devices, and when to look again
        self._known: frozenset = frozenset()  # (port, hardware address, IPv4 address) of the devices
        self._guests: set = set()  # (network, hardware address) of the guests that nftables lets through
        self._six: frozenset | None = None  # who may use IPv6
        self._marked: dict | None = {}  # the priorities of VLANs that are set
        self._shaped: dict | None = None  # the speeds of the internet lines that are set
        self._steps: dict[str, tuple[bool, float]] = {}  # Friction Mode: if the device is cut off now, and until when that stays so
        self._held: tuple | None = None  # what nftables drops for it
        self._macs: tuple[dict[str, str], float] = ({}, 0)  # the hardware address of each device, and until when to believe that
        self._heard: dict[str, tuple[int, float]] = {}  # what each VPN key has sent so far, and when that last grew
        self._audit = audit
        self._store, self._kernel, self._clock = store, kernel, clock
        self._mutex = threading.RLock()
        self._pair_failed: tuple[dict, float] | None = None  # settings of the first firewall that were tried here
        self._taken: dict = {}  # how taking over the settings of another firewall goes
        self._tried: tuple[dict, float] | None = None  # settings of another firewall that did not work here
        self._pending: _Pending | None = None

    # --- service life cycle ---

    def start(self) -> None:
        """Undo an unconfirmed version left behind by a crash or restart."""
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                log.warning("found an unconfirmed version at start; rolling back")
                self._roll_back("the service restarted before a confirm")
            else:
                self._renew_services()

    def stop(self) -> None:
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                self._roll_back("the service stopped before a confirm")
            elif self._held and any(self._held):
                self._kernel.hold(set())  # nobody would let these devices back

    def boot(self) -> None:
        """Load the confirmed version before the network starts; forward only if that works."""
        with self._mutex, self._store.lock():
            self._kernel.set_forwarding(False)
            self._save_settings()
            try:
                state = self._store.state()
                if state.pending is not None:
                    state = replace(state, pending=None)
                    self._store.set_state(state)
                if state.confirmed is None:
                    return
                self._activate(state.confirmed)
            except Exception:
                log.exception("the confirmed version did not load; blocking all traffic")
                self._kernel.load(real_kernel.EMERGENCY)
                raise

    def tick(self) -> float | None:
        """Roll back if time is up. Return the seconds left, or None if nothing is pending."""
        with self._mutex:
            if self._pending is None:
                return None
            if self._pending.move_at is not None and self._clock() >= self._pending.move_at:
                self._move()
                if self._pending is None:
                    return None
            left = self._pending.deadline - self._clock()
            if left > 0:
                return left if self._pending.move_at is None else max(0, min(left, self._pending.move_at - self._clock()))
            with self._store.lock():
                if self._still_pending():
                    log.warning("version %d was not confirmed in time; rolling back", self._pending.version)
                    self._roll_back("not confirmed in time")
            return None

    def follow_schedules(self) -> float | None:
        """Turn rules with a schedule on and off. Return the seconds until the next look, or None if there are none."""
        with self._mutex, self._store.lock():
            if not self._in_use():
                return None
            version, config, before = self._timed
            if not any(rule.schedule and rule.enabled for rule in config.rules) and not any(limit.schedule for limit in config.limits):
                return None
            on = rules_on(config, self._local())
            if on != before:
                self._load(version, config)
                if before is not None:
                    changed = set(on) ^ set(before)
                    # A connection that is open already must stop too when a block starts or a permission ends.
                    if any(rule.name in changed and (rule.action == "allow") != (rule.name in on) for rule in config.rules):
                        self._kernel.end_connections()
                    words = [f"{name} is {'on' if name in on else 'off'}" for name in sorted(changed)]
                    log.info("schedule: %s", ", ".join(words))
                    self._note("schedule", {"user": "firewall", "source": "local"}, ", ".join(words))
            return 60 - self._wall() % 60

    def follow_countries(self) -> float | None:
        """Use a new list of countries when there is one. Return the seconds until the next look."""
        with self._mutex, self._store.lock():
            if not self._in_use() or not self._timed[1].countries or not self._timed[1].countries.codes:
                return None
            if self._places[1] != self._kernel.country_list():
                self._load(self._timed[0], self._timed[1])
                log.info("the list of countries is loaded: %d address ranges", len(self._places[2]))
            return 10

    def follow_lists(self) -> float | None:
        """Use the address lists when they are downloaded or renewed. Return the seconds until the next look."""
        with self._mutex, self._store.lock():
            if not self._in_use() or not self._timed[1].address_lists:
                return None
            if self._lists[1] != self._kernel.lists_stamp():
                before = self._lists[2]
                self._script(self._timed[1], self._local())
                if self._lists[2] != before:
                    self._load(self._timed[0], self._timed[1])
                    log.info("the address lists are loaded: %s", ", ".join(f"{name} {len(found)}" for name, found in self._lists[2].items()))
            return 5

    def _look_at_devices(self, config: Config) -> None:
        """Remember the IPv4 addresses of the devices. One that was quiet for a while keeps its last ones."""
        found: dict[tuple[str, str], set[str]] = {}
        for port, mac, address in self._kernel.neighbors():
            found.setdefault((port, mac), set()).add(address)
        known: dict[tuple[str, str], set[str]] = {}
        for port, mac, address in self._known if len(self._known) < 5000 else ():
            known.setdefault((port, mac), set()).add(address)
        ports = config.interface_addresses
        self._known = frozenset((port, mac, address) for (port, mac), addresses in {**known, **found}.items() if port in ports for address in addresses)

    def follow_ipv6(self) -> float | None:
        """Let devices use IPv6 when their IPv4 address is known and nothing is set for them alone."""
        with self._mutex, self._store.lock():
            if not self._in_use() or not ipv6.networks(self._timed[1]):
                return None
            self._look_at_devices(self._timed[1])
            allowed = ipv6.allowed(self._timed[1], self._known)
            if allowed != self._six:
                self._kernel.allow_ipv6(allowed)
                self._six = allowed
            return 5

    def follow_lines(self) -> float | None:
        """Keep the queue of each internet line short, so that calls and games stay quick while something loads."""
        with self._mutex, self._store.lock():
            if not self._in_use():
                return None
            speeds = {port: (down, up) for port, down, up in self._timed[1].line_speeds}
            if not speeds and self._shaped == {}:
                return None
            try:
                changed = self._kernel.shape(speeds)
            except real_kernel.KernelError as error:
                log.warning("%s", error)
                self._shaped = None
                return 60
            if changed:
                log.info("line speed: %s", ", ".join(f"{port} {down:g} down, {up:g} up" for port, (down, up) in speeds.items()) or "off")
            self._shaped = speeds
            return 60 if speeds else None

    def follow_priorities(self) -> float | None:
        """Some internet providers only answer on their VLAN with a certain priority."""
        with self._mutex, self._store.lock():
            wanted = {vlan.interface: vlan.priority for vlan in self._timed[1].vlans} if self._in_use() else {}
            if not any(wanted.values()) and not self._marked:
                return None
            try:
                if self._kernel.mark_vlans(wanted):
                    log.info("priority of VLANs: %s", ", ".join(f"{name} {priority}" for name, priority in wanted.items()))
            except real_kernel.KernelError as error:
                log.warning("%s", error)
                return 10
            self._marked = {name: priority for name, priority in wanted.items() if priority}
            return 10 if self._marked else None

    def follow_sites(self) -> float | None:
        """Look up the other VPN sites again while they do not answer, because the address behind a name can change."""
        with self._mutex, self._store.lock():
            sites = self._timed[1].vpn.sites if self._in_use() and self._timed[1].vpn else ()
        named = {site.public_key: site.endpoint for site in sites if site.endpoint and re.search("[A-Za-z]", site.endpoint)}
        if not named:
            return None
        for device in self._kernel.vpn_devices():
            if device["public_key"] in named and self._wall() - device["seen"] > VPN_PROOF:
                self._kernel.call_site(device["public_key"], named[device["public_key"]])  # without the lock, for this can take seconds
        return 60

    def follow_backup(self) -> float | None:
        """Lock a backup of the version in use, for the service that sends it."""
        with self._mutex, self._store.lock():
            chosen = self._timed[1].auto_backup if self._in_use() else None
            version = self._store.state().confirmed
            wanted = (version, chosen.passphrase) if chosen and version else None
            if wanted == self._locked:
                return None if wanted is None else 5
            if chosen and version is None:
                return 5
            try:
                if wanted is None:
                    self._kernel.save_backup(None)
                else:
                    settings = json.dumps({"firewall_backup": 1, "created": int(self._wall()), "config": json.loads(self._store.read(version))})
                    self._kernel.save_backup(backup.seal(settings, self._kernel.read_secret(chosen.passphrase), version, self._wall()))
            except real_kernel.KernelError as error:
                log.warning("automatic backup: %s", error)
                return 60
            self._locked = wanted
            return 5

    def follow_guests(self) -> float | None:
        """Open the way for guests who signed in, and close it when their time is over."""
        with self._mutex, self._store.lock():
            if not self._in_use() or not self._timed[1].guest_portal:
                return None
            self._let_in(self._timed[1])
            return 1

    def _let_in(self, config: Config) -> None:
        if not config.guest_portal:
            return
        now = self._wall()
        found = {(guest["network"], guest["mac"]) for guest in self._kernel.guests() if guest["start"] - 60 <= now < guest["until"] and guest["network"] in config.guest_portal.networks}
        if found != self._guests:
            self._kernel.let_in(found)
            self._guests = found

    def guests(self) -> list:
        """The devices that are signed in now."""
        with self._mutex:
            chosen = self._timed[1].guest_portal if self._in_use() else None
        now = self._wall()
        return [guest for guest in self._kernel.guests() if now < guest["until"] and guest["network"] in chosen.networks] if chosen else []

    def end_guest(self, network: str, mac: str, who: dict) -> dict:
        guest = next((guest for guest in self.guests() if (guest["network"], guest["mac"]) == (network, mac)), None)
        if not guest:
            raise ApplyError("this device is not signed in any more")
        self._kernel.end_guest(network, mac, self._wall())
        self._note("guest signed out", who, f"{guest['address']} ({mac})")
        return {}

    def follow_ports(self) -> float | None:
        """Keep uploads fast on Hyper-V. Looked at again and again, because a port that is made new forgets it."""
        with self._mutex, self._store.lock():
            if not self._in_use():
                return None
            try:
                changed = self._kernel.send_single_packets([port for port, zone in self._timed[1].interfaces.items() if zone == "WAN"])
            except real_kernel.KernelError as error:
                log.warning("%s", error)  # slow uploads are no reason to stop anything else
            else:
                if changed:
                    log.info("Linux now cuts large blocks into packets on %s, not Hyper-V", ", ".join(changed))
            return 60

    def follow_devices(self) -> float | None:
        """Keep devices in the VLAN that was chosen for them. Return the seconds until the next look."""
        with self._mutex, self._store.lock():
            version, devices = (self._timed[0], [(p.vlan.port, p.vlan.interface, p.mac) for p in self._timed[1].placed if not p.by_switch]) if self._in_use() else (None, [])
            if not devices and self._placed[1] == []:
                return None
            left = self._placed[2] - self._clock()
            if (version, devices) == self._placed[:2] and left > 0:
                return left
            try:
                wait = 30 if self._kernel.place_devices(devices) else 1  # a VLAN that is new appears in a moment
            except real_kernel.KernelError as error:
                log.warning("%s", error)  # the rules block these devices until it works
                wait = 5
            self._placed = (version, devices, self._clock() + wait)
            return wait

    def follow_internet(self) -> float | None:
        """Use the backup connection while the first one has no internet. Return the seconds until the next look."""
        with self._mutex, self._store.lock():
            ports = self._timed[1].failover if self._in_use() else None
            if not ports:
                if self._through is not None and self._kernel.use_backup(None):
                    self._through = None
                self._choose_ports(None, {})
                return None
            works = self._kernel.internet_works()
            self._choose_ports(self._timed[1], works)
            if works is None:
                return 5  # nobody measures, so everything stays as it is
            first, backup = ports
            wanted = backup if works.get(backup) and not works.get(first) else backup if self._through == backup and not works.get(first) else None
            before = self._through
            if not self._kernel.use_backup(wanted):  # each time, because networkd takes away routes that it does not know
                return 5
            self._through = wanted
            if wanted != before and (wanted or before):
                self._kernel.end_connections()  # they belong to the address of the other connection
                text = f"{first} has no internet; using {backup}" if wanted else f"{first} works again"
                log.info("internet: %s", text)
                self._note("internet", {"user": "firewall", "source": "local"}, text)
            return 5

    def _choose_ports(self, config: Config | None, works: dict[str, bool] | None) -> None:
        """Keep the ways for traffic that goes through a chosen port. A port without internet is left out."""
        marks = wan_marks(config) if config else {}
        if not marks and self._chosen == ((), set()):
            return
        before = self._chosen
        if works is None:  # nobody measures: as before, or all of them at the start
            working = before[1] & set(marks) if before and before[0] == config.wan_choices else set(marks)
        else:
            working = {port for port in marks if works.get(port)}
        self._kernel.use_choices(marks, working)  # each time, because networkd takes away what it does not know
        self._chosen = (config.wan_choices if config else (), working)
        # Answers to visitors need no new start; only traffic that was sent somewhere by choice does.
        chose = bool(config and (config.wan_choices or config.share)) or before is not None and bool(before[0])
        if before is not None and before != self._chosen and chose:
            self._kernel.end_connections()  # an open one would leave with the address of the other port

    def follow_friction(self) -> float | None:
        """Friction Mode: cut its devices off and let them back at irregular times. Return the seconds until the next step."""
        with self._mutex, self._store.lock():
            if not self._in_use() or not self._timed[1].friction:
                return None
            now, local, steps = self._clock(), self._local(), {}
            for device in self._timed[1].friction:
                if device.schedule and not is_on(device.schedule, local):
                    continue
                stopped, until = self._steps.get(device.name, (True, now))
                if now >= until:
                    stopped = not stopped
                    until = now + (device.stops if stopped else device.works) * (0.5 + secrets.randbelow(1000) / 1000)
                steps[device.name] = (stopped, until)
            self._steps = steps
            stopped = [entry for entry in self._timed[1].friction if steps.get(entry.name, (False,))[0]]
            whole, some = [entry for entry in stopped if not entry.sites], [entry for entry in stopped if entry.sites]
            held = ({"-".join(str(ipaddress.IPv4Address(end)) for end in sorted(set(ends))) for ends in merge(ends for entry in whole for ends in entry.addresses)},
                    {mac for entry in whole for mac in entry.macs}, self._to_sites(some, now) if some else set())
            if held != self._held:
                self._kernel.hold(*held)
                self._held = held
            # An app that is cut off asks for other servers, so look again soon.
            return max(0.1, min([1.0 if some else 60.0, *(until - now for _, until in steps.values())]))

    def _to_sites(self, entries, now: float) -> set[tuple[str, str]]:
        """(device, address) for what these entries hold back."""
        found, used = set(), self._kernel.site_addresses()
        if any(entry.macs for entry in entries) and now >= self._macs[1]:
            self._macs = ({device["address"]: device["mac"] for device in self._kernel.devices()}, now + 20)
        for device, sites in used.items():
            number = int(ipaddress.IPv4Address(device))
            for entry in entries:
                if any(low <= number <= high for low, high in entry.addresses) or self._macs[0].get(device) in entry.macs:
                    found.update((device, address) for site in entry.sites for address in sites.get(site, ()))
        return found

    # --- requests ---

    def apply(self, text: str, seconds: int = DEFAULT_SECONDS, end_connections: bool = False, who: dict = CONSOLE, keep_harmless: bool = False) -> dict:
        """keep_harmless: do not wait for a confirm when the change cannot lock anyone out."""
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not MIN_SECONDS <= seconds <= MAX_SECONDS:
            raise ApplyError(f"the time limit must be {MIN_SECONDS} to {MAX_SECONDS} seconds")
        config = loads(text)
        now = self._local()
        script = self._script(config, now)
        with self._mutex, self._store.lock():
            state = self._store.state()
            if state.pending is not None:
                raise ApplyError(f"version {state.pending} is still waiting for a confirm")
            self._kernel.check(script)
            moves = _settings(config) != self._kernel.setting_files()
            if moves:
                self._check_addresses(config)
            # The VLANs and the VPN of this version do not exist yet.
            found = self._kernel.warnings(set(config.interfaces) - addresses.created(_settings(config)))
            version = self._store.add(text)
            # Written before the rules change, so a crash at any point rolls back.
            self._store.set_state(replace(state, pending=version))
            try:
                self._kernel.load(script)
                self._timed, self._held, self._six, self._guests = (version, config, rules_on(config, now)), None, None, set()
                self._let_in(config)
                self._kernel.set_forwarding(True, bool(config.ipv6), bool(config.flow_export and not config.pair))
                if end_connections:
                    self._kernel.end_connections()
            except real_kernel.KernelError:
                self._roll_back("the new rules did not load")
                raise
            applied = self._clock()
            token = secrets.token_urlsafe(24)
            self._pending = _Pending(version, token, applied, applied + seconds, applied + MOVE_DELAY if moves else None)
            keeps = keep_harmless is True and state.confirmed is not None and _harmless(json.loads(self._store.read(state.confirmed)), json.loads(text))
            log.info("version %d applied; %s", version, "it needs no confirm" if keeps else f"waiting {seconds} seconds for a confirm")
            self._note("apply", who, f"version {version}, " + ("no confirm needed" if keeps else f"{seconds} seconds to confirm"))
            if keeps:
                self._pending = replace(self._pending, keep_for=who)
                if not moves:
                    self._keep(who)
            return {"version": version, "keeps": keeps, "token": token, "seconds": seconds, "warnings": found, "addresses": addresses.fixed(config)}

    def confirm(self, token: str, opened_at: float, who: dict = CONSOLE) -> dict:
        """Keep the pending version. opened_at is when the client's connection was accepted."""
        self.tick()
        with self._mutex, self._store.lock():
            if not self._still_pending():
                raise ApplyError("nothing is waiting for a confirm")
            pending = self._pending
            if not isinstance(token, str) or not hmac.compare_digest(token.encode(), pending.token.encode()):
                raise ApplyError("this confirm link does not belong to the pending version")
            if pending.move_at is not None:
                raise ApplyError("the network settings are still changing; try again in a few seconds")
            if isinstance(opened_at, bool) or not isinstance(opened_at, (int, float)):
                raise ApplyError("the connection time is missing")
            if not pending.applied_at < opened_at <= self._clock():
                raise ApplyError("confirm over a new connection: this one was open before the change")
            return self._keep(who)

    def cancel(self, who: dict = CONSOLE) -> dict:
        with self._mutex, self._store.lock():
            if self._store.state().pending is None:
                raise ApplyError("nothing is waiting for a confirm")
            self._roll_back("undone by hand", who)
            return {"version": self._store.state().confirmed}

    def restore(self, version: int | None, seconds: int = DEFAULT_SECONDS, who: dict = CONSOLE) -> dict:
        """Bring back an older version through the normal safe apply."""
        if version is None:
            version = self._store.state().previous
            if version is None:
                raise ApplyError("there is no previous version")
        if isinstance(version, bool) or version not in self._store.versions():
            raise ApplyError(f"version {version} does not exist")
        return self.apply(self._store.read(version), seconds, end_connections=True, who=who)

    def status(self) -> dict:
        self.tick()
        with self._mutex:
            state, left = self._store.state(), self._pending and max(0, self._pending.deadline - self._clock())
            return {
                "confirmed": state.confirmed,
                "previous": state.previous,
                "pending": state.pending,
                "seconds_left": None if left is None or state.pending is None else round(left),
                "versions": self._store.versions(),
            }

    def overview(self) -> dict:
        """Everything the web app shows: status, the configuration in use, and the machine."""
        status = self.status()
        with self._mutex:
            version = status["pending"] or status["confirmed"]
            config = json.loads(self._store.read(version)) if version else None
            found = self._kernel.warnings(config["interfaces"]) if config else []
            ports = self._kernel.interfaces()
            port = next((name for name, item in (config or {}).get("interface_addresses", {}).items() if item.get("mode") == "pppoe"), None)
            if port:  # the page shows the connection at its port
                line = next((item for item in ports if item["name"] == PPPOE_INTERFACE), {"addresses": []})
                ports = [{**item, "addresses": line["addresses"], "pppoe": self._kernel.pppoe_status()} if item["name"] == port else item for item in ports if item["name"] != PPPOE_INTERFACE]
            if (config or {}).get("port_logins"):
                signed = self._kernel.port_logins()
                ports = [{**item, "login": signed.get(item["name"]) or {"open": False, "problem": None}} if item["name"] in config["port_logins"] else item for item in ports]
            return {**status, "config": config, "warnings": found, "interfaces": ports, "not_translated": ipv6.not_translated(loads(json.dumps(config))) if (config or {}).get("ipv6") else {}, "clock": time.strftime("%H:%M %Z", self._local())}

    def programs(self) -> dict:
        """The older programs that can come back, and why the last try did not work."""
        return {"version": __version__, "kept": programs.kept(), "problem": programs.problem()}

    def go_back(self, program: str, who: dict) -> dict:
        """Install an older program, with the settings that it had."""
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                raise ApplyError("a change is still waiting for a confirm")
            try:
                self._kernel.go_back(program, who)
            except programs.ProgramError as error:
                raise ApplyError(str(error)) from None
        return {}

    def updates(self) -> dict:
        """What is known about updates, and how the last one went."""
        return updates.show()

    def take_update(self, file: str, who: dict) -> dict:
        """Keep the file of a new version of the firewall, and say what it is."""
        with self._mutex:
            if self._kernel.updating():
                raise ApplyError("an update is running already")
            try:
                found = updates.take(file)
            except programs.ProgramError as error:
                raise ApplyError(str(error)) from None
        self._note("update", who, f"brought the file of version {found['version']}")
        return found

    def update(self, what: str, who: dict, sha256: str | None = None) -> dict:
        """Look for updates, or install them."""
        with self._mutex, self._store.lock():
            if what != "check" and self._store.state().pending is not None:
                raise ApplyError("a change is still waiting for a confirm")
            if self._kernel.updating():
                raise ApplyError("an update is running already")
            try:
                self._kernel.update(what, who, sha256)
            except programs.ProgramError as error:
                raise ApplyError(str(error)) from None
        return {}

    def power(self, what: str, who: dict) -> dict:
        """Restart the whole machine, or shut it down."""
        if what not in ("reboot", "poweroff"):
            raise ApplyError("unknown request")
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                raise ApplyError("a change is still waiting for a confirm; try again after it")
            if self._kernel.updating():
                raise ApplyError("an update is running. Wait until it has ended, or the machine may not start again")
            self._note("power", who, "restarts the machine" if what == "reboot" else "shuts the machine down")
            self._kernel.power(what)
        return {}

    def versions(self) -> list:
        """The stored versions, newest first, with when and by whom they were applied and if they were kept."""
        with self._mutex:
            state, numbers = self._store.state(), self._store.versions()
        applied, kept = {}, {state.confirmed, state.previous}
        for entry in self.audit_read(MAX_ENTRIES):
            match = re.match(r"version ([0-9]+)", entry["detail"])
            if match and entry["event"] == "apply":
                applied.setdefault(int(match[1]), entry)
            elif match and entry["event"] == "confirm":
                kept.add(int(match[1]))
        return [{"version": n, "time": applied.get(n, {}).get("time"), "user": applied.get(n, {}).get("user", ""), "kept": n in kept} for n in reversed(numbers)]

    def compare(self, old: int | None, new: int) -> list:
        """What changed from one version to another. Old None: compared with nothing."""
        with self._mutex, self._store.lock():
            for version in (old, new):
                if isinstance(version, bool) or version not in (None, *self._store.versions()) or new is None:
                    raise ApplyError(f"version {version} does not exist")
            before, after = (json.loads(self._store.read(version)) if version else None for version in (old, new))
        return diff.compare(before, after)

    def traffic(self, limit: int = 300, older: bool = False) -> list:
        """Logged packets since the last start, or also from before. No lock: reading the log must not hold up a rollback."""
        return self._kernel.traffic(max(1, min(int(limit), MAX_ENTRIES)), older is True)

    def leases(self) -> list:
        """Devices that got an address from this firewall."""
        return self._kernel.leases()

    def devices(self) -> list:
        """The devices in our networks, with the maker of their network card."""
        return self._kernel.devices()

    def terminal(self, text: str, admin: bool, who: dict) -> str:
        """One command of the terminal on the web page. Only those in terminal.py exist."""
        try:
            name = terminal.words_of(text)[0]
            command = terminal.COMMANDS[name]
            if command.admin and admin is not True:
                raise ApplyError("this command needs an admin")
            if command.admin and name != "rules" and self._store.state().pending is not None:
                raise ApplyError("a change is still waiting for a confirm; try again after it")
            self._note("terminal", who, text)
            return terminal.run(text)
        except terminal.TerminalError as error:
            raise ApplyError(str(error)) from None

    def dns_filter(self) -> dict | None:
        """What the DNS filter blocked today, and the state of its lists. None when it does not run."""
        return self._kernel.filter_status()

    def vpn(self) -> dict:
        """The public key of the VPN, when each device was last there, and which ones are there now."""
        devices, now = self._kernel.vpn_devices(), self._clock()
        with self._mutex:
            before, self._heard = self._heard, {}
            for device in devices:
                # WireGuard has no goodbye. A device that is there sends something every 25 seconds, and proves its key again every two minutes.
                received, heard = before.get(device["public_key"], (None, now))
                heard = heard if received == device["received"] else now
                self._heard[device["public_key"]] = (device["received"], heard)
                device["online"] = bool(device["seen"]) and self._wall() - device["seen"] < VPN_PROOF and now - heard < VPN_QUIET
        return {"public_key": self._kernel.vpn_public_key(), "devices": devices + self._kernel.openvpn_devices() + self._kernel.ike_devices(), "services": self._kernel.vpn_services(), "ipsec": self._kernel.ipsec_status(), "openvpn_sites": self._kernel.openvpn_sites()}

    def pair(self) -> dict:
        return self._kernel.pair_status()

    def pair_give(self) -> dict:
        """What the second firewall needs: the confirmed settings, made for it, and their passwords."""
        with self._mutex, self._store.lock():
            state = self._store.state()
            if state.confirmed is None or state.pending is not None:
                return {"settings": None, "files": {}}
            text = self._store.read(state.confirmed)
        settings = json.loads(text)
        if not settings.get("pair") or settings["pair"].get("second"):
            return {"settings": None, "files": {}}
        return {"settings": pair.for_second(settings), "files": self._kernel.pair_files(text)}

    def pair_take(self, text: str, files: dict, opened_at: float) -> dict:
        """The first firewall sent its settings. That it reaches us again over a new connection after a change confirms the change."""
        who = {"user": "first firewall", "source": "pair"}
        wanted, config = json.loads(text), loads(text)
        with self._mutex, self._store.lock():
            state = self._store.state()
            now = json.loads(self._store.read(state.pending or state.confirmed)) if state.pending or state.confirmed else {}
        if not (now.get("pair") or {}).get("second") or not config.pair or not config.pair.second:
            raise ApplyError("this firewall is not set up as the second one")
        if state.pending is not None:
            if now == wanted and self._pending:
                with contextlib.suppress(ApplyError):  # too early
                    self.confirm(self._pending.token, opened_at, who)
                    return {"same": True}
            return {"same": False}
        fresh = self._kernel.take_pair_files(files)
        if now == wanted and not fresh:
            return {"same": True}
        if now == wanted:
            return {"same": False}
        if self._pair_failed and self._pair_failed[0] == wanted and self._clock() - self._pair_failed[1] < 600:
            raise ApplyError("these settings did not work here, so the old ones are back. The next try is in a few minutes")
        self._pair_failed = (wanted, self._clock())  # until they are confirmed, or change
        self.apply(text, DEFAULT_SECONDS, who=who)
        return {"same": False}

    def openvpn(self) -> dict:
        """What belongs into every profile for the OpenVPN app."""
        return self._kernel.openvpn_keys()

    def ike(self) -> dict:
        """The certificate by which devices know this firewall."""
        return {"certificate": self._kernel.ike_certificate()}

    def websites(self) -> dict:
        """The certificate of each website."""
        return self._kernel.website_status()

    def others(self) -> dict:
        """How the other firewalls are."""
        found = self._kernel.other_firewalls()
        with self._mutex:
            if self._taken.get("firewall") in found:
                found[self._taken["firewall"]]["settings"] = self._taken
        return found

    def watched_by(self) -> dict:
        """The hash of the code with which another firewall may ask how this one is."""
        with self._mutex:
            return {"code": self._timed[1].watched_by if self._in_use() else None}

    def settings_given(self) -> dict:
        """The same, with the settings that the other firewall may take over."""
        with self._mutex, self._store.lock():
            state = self._store.state()
            settings = json.loads(self._store.read(state.confirmed)) if state.confirmed is not None else {}
        return {"code": settings.get("watched_by"), "settings": shared.give(settings, settings.get("settings_given", []))}

    def follow_settings(self) -> float | None:
        """Take over what another firewall gives."""
        with self._mutex:
            with self._store.lock():
                chosen = self._timed[1].settings_from if self._in_use() else None
                state = self._store.state()
                if not chosen or (self._timed[1].pair and self._timed[1].pair.second):  # the second one of a pair gets them from the first
                    self._taken = {}
                    return None
                if state.pending is not None or state.confirmed is None:
                    return 5
                settings = json.loads(self._store.read(state.confirmed))
            found = self._kernel.given_settings()
            if found.get("firewall") != chosen.firewall:
                return 5
            if found["problem"] or not isinstance(found["given"], dict):
                self._taken = {**self._taken, "firewall": chosen.firewall, "problem": found["problem"] or "its answer cannot be read"}
                return 5
            wanted, problems = shared.take(settings, found["given"], chosen.parts)
            if wanted != settings:
                if self._tried and self._tried[0] == wanted and self._clock() - self._tried[1] < 600:
                    return 5
                self._tried = (wanted, self._clock())
                try:
                    loads(json.dumps(wanted))  # before anything else looks at it
                    if not _harmless(settings, wanted):
                        raise ApplyError("these settings need somebody who confirms them")
                    self.apply(json.dumps(wanted), who={"user": f"firewall {chosen.firewall}", "source": "shared settings"}, keep_harmless=True)
                except (ConfigError, ApplyError, real_kernel.KernelError) as error:
                    log.warning("settings of the firewall %s: %s", chosen.firewall, error)
                    problems = [str(error)[:200]]
                else:
                    self._taken = {"time": int(self._wall())}
            elif self._tried and self._tried[0] == wanted:
                self._tried = None
            self._taken = {"firewall": chosen.firewall, "time": self._taken.get("time"), "problem": "; ".join(problems) or None}
            return 5

    def check_password(self, user: str, password: str) -> dict:
        """Ask the server for logins. Without the lock, for this can take seconds."""
        with self._mutex:
            chosen = self._timed[1].sign_in_server if self._in_use() else None
        if not chosen:
            raise ApplyError("no server for logins is set up")
        try:
            if chosen.kind == "ldap":
                return {"good": signin.ldap(chosen.server, chosen.port, chosen.account, chosen.certificate, user, password)}
            return {"good": signin.check(chosen.server, chosen.port, self._kernel.read_secret(chosen.secret), user, password)}
        except (signin.NoAnswer, real_kernel.KernelError) as error:
            log.warning("login: %s", error)
            raise ApplyError(str(error)) from None

    def threats(self) -> dict:
        return self._kernel.threats()

    def routing(self) -> dict:
        """The neighbors of dynamic routing, and what they told us."""
        return self._kernel.routing_status()

    def vlans(self, addresses: list) -> dict:
        """The secrets for these switches, and what the switches asked last."""
        if not isinstance(addresses, list) or len(addresses) > 100 or not all(isinstance(address, str) for address in addresses):
            raise ApplyError("bad request")
        return self._kernel.vlan_answers(addresses)

    def vpn_key(self, private: str, preshared: str, who: dict) -> dict:
        """Keep the key of a VPN service. It works only once a version names it."""
        public = self._kernel.save_vpn_key(private, preshared)
        self._note("vpn service key", who, "a key for a VPN service was saved")
        return {"key": public}

    def save_secret(self, value: str, who: dict) -> dict:
        """Keep a password for dynamic DNS or notifications. The settings only hold the name of its file."""
        if not isinstance(value, str) or not re.fullmatch(r"[!-~]([ -~]{0,498}[!-~])?", value):
            raise ApplyError("the password must be one line of up to 500 normal characters")
        name = self._kernel.save_secret(value)
        self._note("password saved", who, "for dynamic DNS or a notification")
        return {"secret": name}

    def save_ovpn(self, file: str, user: str, password: str, who: dict) -> dict:
        """Keep the file of another site with OpenVPN. The settings only hold the name of ours."""
        try:
            kept = ovpnsites.read_profile(file, user, password)
        except ovpnsites.ProfileError as error:
            raise ApplyError(str(error)) from None
        name = self._kernel.save_secret(json.dumps(kept), "fwcore-openvpn")
        host, port, kind = kept["remotes"][0]
        self._note("file of a VPN site saved", who, f"{host}:{port}")
        return {"profile": name, "server": f"{host}:{port} ({kind.upper()})"}

    def save_port_login(self, method: str, password: str, certificates: str, who: dict) -> dict:
        """Keep the password, or the certificate and its key, for signing in at a port."""
        try:
            kept = portlogin.read_login(method, password, certificates)
        except portlogin.LoginError as error:
            raise ApplyError(str(error)) from None
        name = self._kernel.save_secret(json.dumps(kept), "root")
        self._note("password saved", who, "for signing in at a port")
        return {"secret": name, "checks": "ca" in kept}

    def reports(self, test: bool = False, who: dict = CONSOLE) -> dict:
        """What the services for dynamic DNS and notifications did last. With test: send everything now."""
        if test is True:
            if not self._kernel.send_test():
                raise ApplyError("nothing is set up yet, or it was not applied yet")
            self._note("test notice", who, "")
        return self._kernel.report_status()

    def wake(self, mac: str, who: dict) -> dict:
        """Start a device that sleeps (Wake-on-LAN)."""
        if not isinstance(mac, str) or not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac.lower()):
            raise ApplyError("that is not a hardware address")
        with self._mutex:
            zones = self._timed[1].interfaces if self._in_use() else {}
        ports = self._kernel.wake(mac.lower(), [port for port, zone in zones.items() if zone not in ("WAN", "VPN")])
        if not ports:
            raise ApplyError("no inside port could send it")
        self._note("wake", who, mac.lower())
        return {"ports": ports}

    def audit_read(self, limit: int = 200) -> list:
        return self._audit.read(limit) if self._audit else []

    def audit_add(self, event: str, who: dict, detail: str = "") -> None:
        """Let the web app record logins. It cannot fake or remove rule changes."""
        if event not in ("login", "login failed", "locked", "logout", "admin set up", "backup", "backup opened",
                         "terminal unlocked", "login created", "login link made", "role changed", "user deleted", "watch code made", "certificate of the page"):
            raise ApplyError("unknown event")
        self._note(event, who, detail)

    # --- local recovery, used from the console even when the service is down ---

    def recover(self, disable: bool = False) -> dict:
        with self._mutex, self._store.lock():
            if disable:
                try:
                    confirmed = self._store.state().confirmed
                    previous = confirmed or self._store.state().previous
                except (OSError, ValueError, TypeError):
                    previous = None  # must work even when the state file is damaged
                self._store.set_state(State(previous=previous))
            self._roll_back("console recovery" + (", all rules removed" if disable else ""), CONSOLE)
            return {"version": self._store.state().confirmed}

    # --- internal; callers hold the locks ---

    def _keep(self, who: dict) -> dict:
        version = self._pending.version
        self._store.set_state(State(confirmed=version, previous=self._store.state().confirmed))
        self._pending = None
        log.info("version %d confirmed", version)
        self._note("confirm", who, f"version {version}")
        return {"version": version}

    def _still_pending(self) -> bool:
        if self._pending and self._store.state().pending != self._pending.version:
            self._pending = None  # the recovery command already undid it
        return self._pending is not None

    def _check_addresses(self, config: Config) -> None:
        """Refuse addresses that cannot work on this machine, before anything changes."""
        if not self._kernel.manages_addresses():
            raise ApplyError("addresses can only be set here on a machine whose network is run by systemd-networkd, like Ubuntu Server, or Debian after the installer handed the ports over")
        present = {item["name"]: item["addresses"] for item in self._kernel.interfaces()}
        ours = addresses.created(_settings(config))
        for name in sorted(set(config.interface_addresses) - set(present) - ours):
            raise ApplyError(f"{name} does not exist on this machine, so it cannot get an address")
        # What this version removes makes room for others.
        for name in addresses.created(self._kernel.setting_files()) - ours:
            present.pop(name, None)
        for login in config.port_logins:
            if login.port not in present:
                raise ApplyError(f"{login.port} does not exist on this machine, so it cannot sign in")
        for group in config.port_groups:  # their ports give up what they have
            for port in group.ports:
                if present.pop(port, None) is None:
                    raise ApplyError(f"{port} does not exist on this machine, so it cannot be part of {group.name}")
        wanted = addresses.fixed(config)
        for name, text in wanted.items():
            network = ipaddress.IPv4Interface(text).network
            for other, used in present.items():
                if other not in wanted and any(network.overlaps(ipaddress.IPv4Interface(a).network) for a in used):
                    raise ApplyError(f"{network} is already the network of {other}; {name} needs its own network")
        for route in config.routes:
            for other, used in present.items():
                if other not in wanted and any(route.destination.subnet_of(ipaddress.IPv4Interface(a).network) for a in used):
                    raise ApplyError(f"route {route.name!r}: {route.destination} is directly connected to {other}, so it needs no route")

    def _move(self) -> None:
        """Change the addresses, DHCP and DNS for the pending version. From then on, a confirm needs a new connection."""
        with self._store.lock():
            if not self._still_pending():
                return
            config = loads(self._store.read(self._pending.version))
            try:
                before, after = self._kernel.setting_files(), _settings(config)
                self._kernel.save_settings(after)
                changed = _changed(before, after)
                self._kernel.use_settings(changed, addresses.fixed(config))
                if securedns.SECURE_DNS_FILE in changed and securedns.SECURE_DNS_FILE in after and not self._kernel.secure_dns_works():
                    raise real_kernel.KernelError("the encrypted DNS server did not answer; the internet provider or a router in front may block it (TCP port 853)")
                if config.dnssec and config.network_services and services.DNS_FILE in changed and not self._kernel.dns_works(next(iter(config.network_services))):
                    raise real_kernel.KernelError("with DNSSEC, names could not be looked up; the DNS server that you chose may not support it")
            except real_kernel.KernelError as error:
                log.warning("the new network settings did not work: %s", error)
                self._roll_back(f"the new network settings did not work: {error}")
                return
            self._pending = replace(self._pending, applied_at=self._clock(), move_at=None)
            if self._pending.keep_for:
                self._keep(self._pending.keep_for)

    def _save_settings(self, use: bool = False) -> None:
        """Set the addresses, DHCP and DNS of the confirmed version. A problem here must not stop the rules from loading."""
        try:
            state = self._store.state()
            # After "recover --disable" nothing is confirmed, but the machine keeps its addresses.
            version = state.confirmed or state.previous
            if version is None and state.pending is None:
                return
            config = loads(self._store.read(version)) if version else None
            files = _settings(config) if config else {}
            before = self._kernel.setting_files()
            if state.pending is not None and files == before:
                # A crash may have come between writing the files and using them.
                before = _settings(loads(self._store.read(state.pending)))
            self._kernel.save_settings(files)
            if use and files != before:
                self._kernel.use_settings(_changed(before, files), addresses.fixed(config) if config else {})
        except Exception as error:
            log.exception("could not set the network settings of the confirmed version")
            self._note("problem", {"user": "firewall", "source": "local"}, f"the network settings were not set back: {error}; restart the machine")

    def _renew_services(self) -> None:
        """An update can write the settings of DHCP, DNS and the like in a better way. Use that now, and leave addresses and rules alone."""
        try:
            version = self._store.state().confirmed
            if version is None:
                return
            before = self._kernel.setting_files()
            wanted = {name: text for name, text in _settings(loads(self._store.read(version))).items() if name in real_kernel.UNITS}
            files = {**{name: text for name, text in before.items() if name not in real_kernel.UNITS}, **wanted}
            if files != before:
                self._kernel.save_settings(files)
                try:
                    self._kernel.use_settings(_changed(before, files), {})
                except Exception:
                    self._kernel.save_settings(before)
                    self._kernel.use_settings(_changed(before, files), {})
                    raise
        except Exception:
            log.exception("could not renew the settings of the services; the old ones stay in use")

    def _in_use(self) -> bool:
        """Read the version in use, unless that was done already."""
        state = self._store.state()
        version = state.pending or state.confirmed
        if version is not None and (self._timed is None or self._timed[0] != version):
            self._timed, self._held = (version, loads(self._store.read(version)), None), None
        return version is not None

    def _local(self):
        time.tzset()  # the admin may have changed the time zone of the machine
        return time.localtime(self._wall())

    def _script(self, config: Config, now) -> str:
        if config.countries and config.countries.codes:
            wanted = config.countries.codes, self._kernel.country_list()
            if self._places[:2] != wanted:
                self._places = (*wanted, self._kernel.country_ranges(wanted[0]))
        if config.address_lists:
            wanted = config.address_lists, self._kernel.lists_stamp()
            if self._lists[:2] != wanted:
                self._lists = (*wanted, self._kernel.list_ranges(wanted[0]))
        six = None
        if ipv6.networks(config):
            self._look_at_devices(config)
            places = config.countries and config.countries.codes
            six = Six(ipv6.allowed(config, self._known), self._kernel.country_ranges6(places) if places else (), self._kernel.list_ranges6(config.address_lists) if config.address_lists else {})
        return compile_config(config, now, self._places[2] if config.countries and config.countries.codes else (), self._lists[2] if config.address_lists else {}, six)

    def _load(self, version: int, config: Config) -> None:
        now = self._local()
        self._kernel.load(self._script(config, now))
        self._timed, self._held, self._six, self._guests = (version, config, rules_on(config, now)), None, None, set()
        self._let_in(config)  # at once, or every signed-in guest would wait a second

    def _activate(self, version: int) -> None:
        config = loads(self._store.read(version))
        self._load(version, config)
        self._kernel.set_forwarding(True, bool(config.ipv6), bool(config.flow_export and not config.pair))

    def _note(self, event: str, who: dict, detail: str) -> None:
        if self._audit:
            self._audit.add(event, who, detail)

    def _roll_back(self, reason: str, who: dict | None = None) -> None:
        state = self._store.state()
        try:
            if state.confirmed is None:
                self._kernel.set_forwarding(False)
                self._kernel.remove()
            else:
                self._activate(state.confirmed)
        except Exception:
            log.exception("rollback failed; blocking all traffic")
            self._kernel.set_forwarding(False)
            self._kernel.load(real_kernel.EMERGENCY)
        self._save_settings(use=True)
        self._pending = None
        self._store.set_state(replace(state, pending=None))
        # Nothing let in by the undone version may stay open.
        self._kernel.end_connections()
        log.info("now running version %s", state.confirmed or "none")
        now = f"version {state.confirmed}" if state.confirmed else "no rules"
        self._note("rollback", who or {"user": "firewall", "source": "local"}, f"{reason}; now running {now}")
