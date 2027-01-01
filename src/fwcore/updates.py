"""Updates from the web page: a new version of the firewall itself, and the packages of Ubuntu or Debian.

A new version comes from the project on GitHub, or as a file that the page brings. The helper looks at it before it is used. The work is done by a service of its
own, for the helper and the web page restart in the middle of it. If a new version does not work here, the one before comes back.
"""
import base64
import binascii
import fcntl
import hashlib
import io
import json
import logging
import os
import re
import subprocess
import tarfile
import time
import urllib.request
import zlib
from pathlib import Path

from . import __version__, programs
from .programs import ProgramError
from .store import Store, write_file

FOLDER = Path("/var/lib/fwcore/updates")
UNIT = "fwcore-update.service"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
RESTART_FLAG = Path("/run/reboot-required")
MAX_FILE = 16 * 1024 * 1024  # of the package
MAX_UPLOAD = 24 * 1024 * 1024  # as the page sends it
# The folder with latest.json and the newest archive. The variable is for tests and for somebody with a copy of their own.
SOURCE = os.environ.get("FWCORE_SOURCE", "https://raw.githubusercontent.com/darshana0288/firewall-from-scratch/main/download/")
STARTS_IN = 120  # seconds from asking to the start of the service
KINDS = ("check", "system", "firewall")
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+~-]{0,63}")
# "Inst libc6 [2.41-12] (2.41-13 Debian-Security:13/stable-security [amd64])", and without [...] for a new package
_LINE = re.compile(r"^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)")
_WAIT = ("-o", "DPkg::Lock::Timeout=600")  # the system may be installing its own updates right now
_QUIET = ("-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")  # settings that somebody changed stay
log = logging.getLogger("fwcore")


def _read(folder: Path, name: str) -> dict:
    try:
        return json.loads((folder / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _tell(folder: Path, **new) -> None:
    write_file(folder / "state.json", json.dumps({**_read(folder, "state.json"), **new}))


def run(*command: str, seconds: int = 300) -> str:
    """NEEDRESTART_SUSPEND: on Ubuntu, a tool restarts services after an update, this one too."""
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1", "FWCORE_GOES_BACK": "1", "LC_ALL": "C.UTF-8"}
    try:
        done = subprocess.run(command, text=True, errors="replace", capture_output=True, timeout=seconds, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProgramError(str(error)) from None
    if done.returncode != 0:
        raise ProgramError((done.stderr.strip() or done.stdout.strip())[-400:] or f"{command[0]} failed")
    return done.stdout


# --- what the page shows ---


def running(folder: Path = FOLDER) -> bool:
    """The service holds a lock while it works. systemctl does not answer while an update replaces its libraries."""
    try:
        with open(folder / "lock", "ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False  # no folder: nobody ever asked
    try:
        return time.time() - (folder / "wanted.json").stat().st_mtime < STARTS_IN
    except OSError:
        return False


def restart_needed(folder: Path = FOLDER, flag: Path = RESTART_FLAG, boot_id: Path = BOOT_ID, root: Path = Path("/")) -> bool:
    """Something new is on the disk, and the machine still runs the old one."""
    if flag.exists():
        return True
    try:
        if _read(folder, "state.json").get("restart_for") == boot_id.read_text(encoding="utf-8").strip():
            return True
        for link in (root / "vmlinuz", root / "boot/vmlinuz"):
            if link.is_symlink() and Path(os.readlink(link)).name != f"vmlinuz-{os.uname().release}":
                return True
    except OSError:
        pass
    return False


def show(folder: Path = FOLDER) -> dict:
    state, staged = _read(folder, "state.json"), _read(folder, "staged.json")
    busy = running(folder)
    offer = state.get("offer")
    return {
        "offer": offer if offer and offer["version"] != __version__ else None, "offer_problem": state.get("offer_problem"),
        "version": __version__, "system": _system(), "checked": state.get("checked"), "packages": state.get("packages", []), "result": state.get("result"),
        "running": state.get("running") or {"what": "check"} if busy else None, "staged": staged or None, "restart": restart_needed(folder),
    }


def _system(path: str = "/etc/os-release") -> str:
    try:
        found = re.search(r'^PRETTY_NAME="?([^"\n]*)', Path(path).read_text(encoding="utf-8"), re.M)
    except OSError:
        return "Linux"
    return found[1] if found else "Linux"


# --- the file of a new version ---


def _package_in(data: bytes) -> bytes:
    """The package, from the file itself or from the archive for new machines, whose list of checksums must fit."""
    if data.startswith(b"!<arch>\n"):
        return data
    if not data.startswith(b"\x1f\x8b"):
        raise ProgramError("this is not a file of the firewall. Choose fwcore-VERSION.tar.gz or fwcore_VERSION_all.deb")
    try:
        unpacked = zlib.decompressobj(wbits=31).decompress(data, 2 * MAX_FILE)
        package, sums = None, ""
        with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive:
            for member in archive:
                name = member.name.rpartition("/")[2]
                if not member.isfile() or member.size > MAX_FILE:
                    continue
                if re.fullmatch(r"fwcore_[^/]+_all\.deb", name):
                    package = archive.extractfile(member).read()
                elif name == "SHA256SUMS":
                    sums = archive.extractfile(member).read().decode("utf-8", "replace")
    except (tarfile.TarError, zlib.error, EOFError, OSError):
        raise ProgramError("this file is damaged. Download it again") from None
    if package is None:
        raise ProgramError("there is no package of the firewall in this file")
    if hashlib.sha256(package).hexdigest() not in sums:
        raise ProgramError("this file is damaged: its checksum is wrong. Download it again")
    return package


def take(text: str, folder: Path = FOLDER, run=run) -> dict:
    """Keep the file of a new version, and say what it is. Nothing is installed."""
    try:
        if not isinstance(text, str) or len(text) > MAX_UPLOAD:
            raise ProgramError("this file is too large")
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise error if isinstance(error, ProgramError) else ProgramError("this file is damaged. Download it again") from None
    return _stage(data, folder, run)


def _stage(data: bytes, folder: Path, run) -> dict:
    package = _package_in(data)
    folder.mkdir(mode=0o700, exist_ok=True)
    forget(folder)
    new = folder / "new.deb"
    new.write_bytes(package)  # the folder is open to root only
    try:
        name, version = (run("dpkg-deb", "-f", str(new), field).strip() for field in ("Package", "Version"))
        if name != "fwcore" or not _VERSION.fullmatch(version):
            raise ProgramError("this is not a package of the firewall")
        if version == __version__:
            raise ProgramError(f"version {version} is in use already")
        try:
            run("dpkg", "--compare-versions", version, "gt", __version__)
        except ProgramError:
            raise ProgramError(f"version {version} is older than {__version__}. To go back, use the page History") from None
    except ProgramError:
        new.unlink()
        raise
    found = {"version": version, "sha256": hashlib.sha256(package).hexdigest(), "size": len(package)}
    write_file(folder / "staged.json", json.dumps(found))
    return found


def forget(folder: Path = FOLDER) -> None:
    for name in ("staged.json", "new.deb"):
        (folder / name).unlink(missing_ok=True)


# --- a new version from the project ---


def _fetch(name: str, most: int) -> bytes:
    request = urllib.request.Request(SOURCE + name, headers={"User-Agent": "firewall"})  # noqa: S310  (always from SOURCE)
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        data = reply.read(most + 1)
    if len(data) > most:
        raise ValueError("the file is too large")
    return data


def _find_new(run, folder: Path) -> None:
    """Ask the project for its newest version. Without an answer, the packages of the system are still looked at."""
    try:
        found = json.loads(_fetch("latest.json", 4096))
        offer = {name: str(found[name]) for name in ("version", "file", "sha256")}
        if not _VERSION.fullmatch(offer["version"]) or not re.fullmatch(r"fwcore-[0-9A-Za-z.-]{1,64}\.tar\.gz", offer["file"]) or not re.fullmatch("[0-9a-f]{64}", offer["sha256"]):
            raise ValueError("this is not a list of versions")
    except (OSError, ValueError, KeyError, TypeError) as error:
        log.warning("could not look for a new version: %s", error)
        _tell(folder, offer=None, offer_problem=str(error)[:200])
        return
    try:
        run("dpkg", "--compare-versions", offer["version"], "gt", __version__)
    except ProgramError:
        offer = None  # it is not newer
    _tell(folder, offer=offer, offer_problem=None)


def _bring(offer: dict, run, folder: Path) -> str:
    """Fetch the offered version and keep it like a file from the page. Returns the checksum of its package."""
    try:
        data = _fetch(offer["file"], MAX_FILE)
    except (OSError, ValueError) as error:
        _find_new(run, folder)  # the offer can be a day old
        newer = _read(folder, "state.json").get("offer") or {}
        if newer and newer["sha256"] != offer["sha256"]:
            raise ProgramError(f"version {offer['version']} is gone. Version {newer['version']} is there now: install that one") from None
        _tell(folder, offer=offer, offer_problem=None)  # it can be tried again
        raise ProgramError(f"version {offer['version']} could not be downloaded: {error}") from None
    if hashlib.sha256(data).hexdigest() != offer["sha256"]:
        raise ProgramError("the downloaded file has a wrong checksum. Check for updates, and then try once more")
    found = _stage(data, folder, run)
    if found["version"] != offer["version"]:
        forget(folder)
        raise ProgramError("the downloaded file is another version than the offered one")
    return found["sha256"]


# --- asked by the page, done by the service ---


def ask_for(what: str, who: dict, sha256: str | None = None, folder: Path = FOLDER) -> None:
    if what not in KINDS:
        raise ProgramError("unknown kind of update")
    if what == "firewall" and (not sha256 or sha256 not in (_read(folder, "staged.json").get("sha256"), (_read(folder, "state.json").get("offer") or {}).get("sha256"))):
        raise ProgramError("the file changed meanwhile. Choose it again")
    folder.mkdir(mode=0o700, exist_ok=True)
    write_file(folder / "wanted.json", json.dumps({"what": what, "who": who, "sha256": sha256}))


def wanted(folder: Path = FOLDER) -> dict:
    """What the page asked for. It counts once."""
    found = _read(folder, "wanted.json")
    (folder / "wanted.json").unlink(missing_ok=True)
    if found.get("what") not in KINDS:
        raise ProgramError("nobody asked for an update")
    return found


def look(run=run) -> list[dict]:
    """The packages that have an update. Nothing is removed for one, and the firewall itself is not among them."""
    found = []
    for line in run("apt-get", "-s", "upgrade", "--with-new-pkgs").splitlines():
        match = _LINE.match(line)
        if match and match[1] != "fwcore":
            found.append({"name": match[1], "old": match[2], "new": match[3], "security": "security" in match[4].lower()})
    return sorted(found, key=lambda package: (not package["security"], package["name"]))


def _ask_servers(run, sleep) -> None:
    for left in reversed(range(20)):
        try:
            run("apt-get", "update", "-q", "-o", "APT::Update::Error-Mode=any")
            return
        except ProgramError as error:
            if left and "lock" in str(error).lower():  # the system is asking too
                sleep(15)
                continue
            raise ProgramError(f"the servers of the system did not answer: {error}") from None


def _update_system(run, sleep, folder: Path) -> str:
    _ask_servers(run, sleep)
    packages = look(run)
    _tell(folder, checked=int(time.time()), packages=packages)
    if not packages:
        return "Everything was up to date"
    held = run("apt-mark", "showhold").split()
    if "fwcore" not in held:
        run("apt-mark", "hold", "fwcore")  # a new version of the firewall comes only from its own part of the page
    try:
        run("apt-get", "-q", *_QUIET, *_WAIT, "upgrade", "--with-new-pkgs", seconds=2 * 3600)
    finally:
        if "fwcore" not in held:
            run("apt-mark", "unhold", "fwcore")
    left = look(run)
    # Running programs use the old files until then, the firewall's own ones too.
    _tell(folder, checked=int(time.time()), packages=left, restart_for=BOOT_ID.read_text(encoding="utf-8").strip())
    done = len(packages) - len(left)
    return f"{done} {'package was' if done == 1 else 'packages were'} updated"


def _update_firewall(run, sleep, folder: Path, store: Store, sha256: str, kept: Path, answers) -> str:
    offer = _read(folder, "state.json").get("offer") or {}
    if offer.get("sha256") == sha256:
        sha256 = _bring(offer, run, folder)
    package, staged = (folder / "new.deb"), _read(folder, "staged.json")
    if not package.exists() or hashlib.sha256(package.read_bytes()).hexdigest() != sha256:
        raise ProgramError("the file changed meanwhile. Choose it again")
    with store.lock():
        before = store.state()
        if before.pending is not None:
            raise ProgramError("a change is still waiting for a confirm")
        run("/bin/sh", programs.KEEPER, "keep", __version__)
    old = kept / f"{__version__}.deb"
    if not old.exists():
        raise ProgramError("the present version could not be kept, so there would be no way back")
    try:
        try:
            _ask_servers(run, sleep)
        except ProgramError as error:
            log.warning("%s", error)  # without the internet it still works, if it needs no new package
        run("apt-get", "-q", *_QUIET, *_WAIT, "install", str(package), seconds=3600)
        if before.confirmed is not None:
            run("/usr/sbin/fwctl", "preview", str(store.directory / f"{before.confirmed}.json"))
        run("/usr/sbin/fwctl", "status")
        if not answers():
            raise ProgramError("its web page did not answer")
    except Exception as error:
        log.warning("%s did not work here: %s", staged.get("version"), error)
        if run("dpkg-query", "-W", "-f", "${Version} ${db:Status-Status}", "fwcore") != f"{__version__} installed":
            run("dpkg", "-i", str(old))
        raise ProgramError(f"{staged.get('version')} did not work here, so {__version__} is in use: {error}") from None
    forget(folder)
    _tell(folder, offer=None)
    return f"Version {staged.get('version')} is in use"


def work(store: Store, note, folder: Path = FOLDER, run=run, sleep=time.sleep, kept: Path = programs.FOLDER, answers=programs._page_answers) -> str:
    """The service: do what the page asked for, and write down how it went."""
    with open(folder / "lock", "ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # see running(). Programs started from here do not keep it
        return _work(wanted(folder), store, note, folder, run, sleep, kept, answers)


def _work(asked: dict, store: Store, note, folder: Path, run, sleep, kept: Path, answers) -> str:
    what, who = asked["what"], asked["who"]
    _tell(folder, running={"what": what, "since": int(time.time())}, **({} if what == "check" else {"result": None}))
    try:
        if what == "firewall":
            new = next((found for found in (_read(folder, "staged.json"), _read(folder, "state.json").get("offer") or {}) if found.get("sha256") == asked["sha256"]), {})
            note("update", who, f"the firewall, from {__version__} to {new.get('version')}")
            text = _update_firewall(run, sleep, folder, store, asked["sha256"], kept, answers)
        elif what == "system":
            note("update", who, "the packages of the system")
            text = _update_system(run, sleep, folder)
        else:
            _find_new(run, folder)
            _ask_servers(run, sleep)
            _tell(folder, checked=int(time.time()), packages=look(run))
            text = None
        _tell(folder, running=None, result={"what": what, "ok": True, "text": text, "time": int(time.time())} if text else None)
        if text:
            note("update", who, text)
        return text or "Looked for updates."
    except Exception as error:
        _tell(folder, running=None, result={"what": what, "ok": False, "text": str(error), "time": int(time.time())})
        if what != "check":
            note("update", who, f"did not work: {error}")
        raise
