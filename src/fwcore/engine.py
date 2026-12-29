"""Safe apply: a new version stays only if someone confirms it in time.

The confirm must arrive over a connection opened after the rules changed,
because an older connection keeps working even when new ones are blocked.
"""
import hmac
import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass, replace

from . import kernel as real_kernel
from .compiler import compile_config
from .model import loads
from .store import State, Store

CONSOLE = {"user": "console", "source": "local"}

DEFAULT_SECONDS = 90
MIN_SECONDS, MAX_SECONDS = 10, 600
log = logging.getLogger("fwcore")


class ApplyError(RuntimeError):
    """The request cannot be done now. The message is safe to show."""


@dataclass(frozen=True)
class _Pending:
    version: int
    token: str
    applied_at: float
    deadline: float


class Engine:
    def __init__(self, store: Store, kernel=real_kernel, clock=time.monotonic, audit=None):
        self._audit = audit
        self._store, self._kernel, self._clock = store, kernel, clock
        self._mutex = threading.RLock()
        self._pending: _Pending | None = None

    # --- service life cycle ---

    def start(self) -> None:
        """Undo an unconfirmed version left behind by a crash or restart."""
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                log.warning("found an unconfirmed version at start; rolling back")
                self._roll_back("the service restarted before a confirm")

    def stop(self) -> None:
        with self._mutex, self._store.lock():
            if self._store.state().pending is not None:
                self._roll_back("the service stopped before a confirm")

    def boot(self) -> None:
        """Load the confirmed version before the network starts; forward only if that works."""
        with self._mutex, self._store.lock():
            self._kernel.set_forwarding(False)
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
            left = self._pending.deadline - self._clock()
            if left > 0:
                return left
            with self._store.lock():
                if self._still_pending():
                    log.warning("version %d was not confirmed in time; rolling back", self._pending.version)
                    self._roll_back("not confirmed in time")
            return None

    # --- requests ---

    def apply(self, text: str, seconds: int = DEFAULT_SECONDS, end_connections: bool = False, who: dict = CONSOLE) -> dict:
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not MIN_SECONDS <= seconds <= MAX_SECONDS:
            raise ApplyError(f"the time limit must be {MIN_SECONDS} to {MAX_SECONDS} seconds")
        config = loads(text)
        script = compile_config(config)
        with self._mutex, self._store.lock():
            state = self._store.state()
            if state.pending is not None:
                raise ApplyError(f"version {state.pending} is still waiting for a confirm")
            self._kernel.check(script)
            found = self._kernel.warnings(config.interfaces)
            version = self._store.add(text)
            # Written before the rules change, so a crash at any point rolls back.
            self._store.set_state(replace(state, pending=version))
            try:
                self._kernel.load(script)
                self._kernel.set_forwarding(True)
                if end_connections:
                    self._kernel.end_connections()
            except real_kernel.KernelError:
                self._roll_back("the new rules did not load")
                raise
            now = self._clock()
            self._pending = _Pending(version, secrets.token_urlsafe(24), now, now + seconds)
            log.info("version %d applied; waiting %d seconds for a confirm", version, seconds)
            self._note("apply", who, f"version {version}, {seconds} seconds to confirm")
            return {"version": version, "token": self._pending.token, "seconds": seconds, "warnings": found}

    def confirm(self, token: str, opened_at: float, who: dict = CONSOLE) -> dict:
        """Keep the pending version. opened_at is when the client's connection was accepted."""
        self.tick()
        with self._mutex, self._store.lock():
            if not self._still_pending():
                raise ApplyError("nothing is waiting for a confirm")
            pending = self._pending
            if not isinstance(token, str) or not hmac.compare_digest(token.encode(), pending.token.encode()):
                raise ApplyError("this confirm link does not belong to the pending version")
            if isinstance(opened_at, bool) or not isinstance(opened_at, (int, float)):
                raise ApplyError("the connection time is missing")
            if not pending.applied_at < opened_at <= self._clock():
                raise ApplyError("confirm over a new connection: this one was open before the change")
            state = self._store.state()
            self._store.set_state(State(confirmed=pending.version, previous=state.confirmed))
            self._pending = None
            log.info("version %d confirmed", pending.version)
            self._note("confirm", who, f"version {pending.version}")
            return {"version": pending.version}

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
        left = self.tick()
        with self._mutex:
            state = self._store.state()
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
            return {**status, "config": config, "warnings": found, "interfaces": self._kernel.interfaces()}

    def traffic(self, limit: int = 300) -> list:
        """Recently logged packets. No lock: reading the log must not hold up a rollback."""
        return self._kernel.traffic(max(1, min(int(limit), 1000)))

    def audit_read(self, limit: int = 200) -> list:
        return self._audit.read(limit) if self._audit else []

    def audit_add(self, event: str, who: dict, detail: str = "") -> None:
        """Let the web app record logins. It cannot fake or remove rule changes."""
        if event not in ("login", "login failed", "locked", "logout", "admin set up", "backup", "backup opened"):
            raise ApplyError("unknown event")
        self._note(event, who, detail)

    # --- local recovery, used from the console even when the service is down ---

    def recover(self, disable: bool = False) -> dict:
        with self._mutex, self._store.lock():
            if disable:
                try:
                    confirmed = self._store.state().confirmed
                except (OSError, ValueError, TypeError):
                    confirmed = None  # must work even when the state file is damaged
                self._store.set_state(State(previous=confirmed))
            self._roll_back("console recovery" + (", all rules removed" if disable else ""), CONSOLE)
            return {"version": self._store.state().confirmed}

    # --- internal; callers hold the locks ---

    def _still_pending(self) -> bool:
        if self._pending and self._store.state().pending != self._pending.version:
            self._pending = None  # the recovery command already undid it
        return self._pending is not None

    def _activate(self, version: int) -> None:
        self._kernel.load(compile_config(loads(self._store.read(version))))
        self._kernel.set_forwarding(True)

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
        self._pending = None
        self._store.set_state(replace(state, pending=None))
        # Nothing let in by the undone version may stay open.
        self._kernel.end_connections()
        log.info("now running version %s", state.confirmed or "none")
        now = f"version {state.confirmed}" if state.confirmed else "no rules"
        self._note("rollback", who or {"user": "firewall", "source": "local"}, f"{reason}; now running {now}")
