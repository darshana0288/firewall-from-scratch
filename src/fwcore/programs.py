"""Older versions of the firewall itself. An update keeps the program before it (packaging/preinst), and this goes back to it.

The older program gets the settings it had, for it refuses settings that it does not know. If it does not work here, the
newer one comes back with its own settings.
"""
import json
import logging
import os
import re
import ssl
import subprocess
import time
import urllib.request
from dataclasses import replace
from pathlib import Path

from . import __version__
from .model import loads
from .store import Store, write_file

FOLDER = Path("/var/lib/fwcore/programs")
UNIT = "fwcore-go-back.service"
KEEPER = "/var/lib/dpkg/info/fwcore.preinst"  # the script that keeps a program
PATIENCE = 60  # seconds for the page of the other program to answer
log = logging.getLogger("fwcore")


class ProgramError(ValueError):
    pass


def kept(folder: Path = FOLDER) -> list[dict]:
    """The older programs, newest first."""
    found = []
    for file in folder.glob("*.deb"):
        if re.fullmatch(r"[0-9][0-9A-Za-z.+~-]*", file.stem) and file.stem != __version__:
            found.append({"version": file.stem, "time": int(file.stat().st_mtime), "settings": file.with_name(file.stem + ".settings").exists()})
    return sorted(found, key=lambda program: program["time"], reverse=True)


def problem(folder: Path = FOLDER) -> dict | None:
    """Why the last try did not work."""
    try:
        return json.loads((folder / "problem.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def ask_for(version: str, who: dict, folder: Path = FOLDER) -> None:
    if version not in [program["version"] for program in kept(folder)]:
        raise ProgramError("this version is not kept here any more")
    write_file(folder / "wanted.json", json.dumps({"version": version, "who": who}))


def wanted(folder: Path = FOLDER) -> dict:
    """What the page asked for. It counts once."""
    try:
        found = json.loads((folder / "wanted.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ProgramError("nobody asked for an older version") from None
    (folder / "wanted.json").unlink()
    return found


def _run(*command: str) -> None:
    try:
        done = subprocess.run(command, text=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "FWCORE_GOES_BACK": "1"})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProgramError(str(error)) from None
    if done.returncode != 0:
        raise ProgramError((done.stderr.strip() or done.stdout.strip())[-300:] or f"{command[0]} failed")


def _page_answers() -> bool:
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # our own machine
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    end = time.monotonic() + PATIENCE
    while time.monotonic() < end:
        try:
            with opener.open("https://127.0.0.1/", timeout=5) as reply:
                return reply.status == 200
        except OSError:
            time.sleep(1)
    return False


def go_back(version: str, who: dict, engine, store: Store, note, folder: Path = FOLDER, run=_run, answers=_page_answers) -> None:
    """Install an older program with the settings it had. Raises ProgramError if the present one is still in use."""
    if version not in [program["version"] for program in kept(folder)]:
        raise ProgramError("this version is not kept here any more")
    file, now = folder / f"{version}.deb", folder / f"{__version__}.deb"
    (folder / "problem.json").unlink(missing_ok=True)
    with store.lock():
        before = store.state()
        if before.pending is not None:
            raise ProgramError("a change is still waiting for a confirm")
        try:
            settings = (folder / f"{version}.settings").read_text(encoding="utf-8")
            loads(settings)
        except FileNotFoundError:
            settings = None
        run("/bin/sh", KEEPER, "keep", __version__)
        if not now.exists():
            raise ProgramError("the present version could not be kept, so there would be no way back")
        if settings and before.confirmed is not None and json.loads(settings) != json.loads(store.read(before.confirmed)):
            number = store.add(settings)
            store.set_state(replace(before, confirmed=number, previous=before.confirmed))
    note("program", who, f"going back from {__version__} to {version}")
    changed = False
    try:
        # First with this program, which can switch off what only it knows.
        engine.recover()
        changed = True
        run("dpkg", "-i", str(file))
        if store.state().confirmed is not None:
            run("/usr/sbin/fwctl", "preview", str(store.directory / f"{store.state().confirmed}.json"))  # if it cannot read them, it would block everything
            run("/usr/sbin/fwctl", "recover")
        run("/usr/sbin/fwctl", "status")
        if not answers():
            raise ProgramError("its web page did not answer")
    except Exception as error:
        log.warning("%s did not work here: %s", version, error)
        with store.lock():
            store.set_state(before)
        if changed:
            run("dpkg", "-i", str(now))
        run("/usr/sbin/fwctl", "recover")
        write_file(folder / "problem.json", json.dumps({"version": version, "time": int(time.time()), "problem": str(error)}))
        note("program", who, f"{version} did not work here, {__version__} is back: {error}")
        raise ProgramError(f"{version} did not work here, so {__version__} is back: {error}") from None
    note("program", who, f"{version} is in use")
