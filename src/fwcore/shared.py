"""Settings that several firewalls share. One gives them, the others ask for them every 30 seconds and take them over.

Only settings that fit everywhere are here, without networks, devices or addresses of one place. None of them can lock
anyone out, so nobody has to confirm. The firewall that takes them decides which, and checks them like its own.
"""
from .model import SECTIONS

PATH = "/api/shared"
FILTER = {"lists": ["ads"], "allow": [], "block": [], "apps": [], "safe": []}  # not the networks, and not the exceptions for single devices


def give(settings: dict, parts) -> dict:
    """What the others get to read."""
    found = {}
    if "filter" in parts:
        ours = settings.get("dns_filter")
        found["filter"] = ours and {key: ours.get(key, default) for key, default in FILTER.items()}
    if "dns" in parts:
        found["dns"] = settings.get("secure_dns")
    if "names" in parts:
        found["names"] = settings.get("dns_names", [])
    if "page" in parts:
        ours = settings.get("block_page")
        found["page"] = ours and ours.get("contact", "")
    return found


def take(settings: dict, given: dict, parts) -> tuple[dict, list[str]]:
    """(our settings with theirs in them, what could not be taken over). The caller checks the result."""
    new, problems = dict(settings), []

    def put(key, value):
        if value != settings.get(key, SECTIONS.get(key)):
            new[key] = value
    for part in parts:
        if part not in given:
            problems.append(f"it does not give {_WORDS[part]}")
        elif part == "filter":
            theirs, ours = given[part], settings.get("dns_filter")
            if not isinstance(theirs, dict):
                problems.append("ad blocking is off there")
            elif not ours or not ours.get("networks"):
                problems.append("ad blocking is off here. Turn it on for a network first")
            else:
                changed = {key: theirs[key] for key, default in FILTER.items() if key in theirs and theirs[key] != ours.get(key, default)}
                put("dns_filter", {**ours, **changed})
        elif part == "dns":
            put("secure_dns", given[part])
        elif part == "names":
            put("dns_names", given[part])
        elif part == "page":
            if not isinstance(given[part], str):
                problems.append("the page for blocked sites is off there")
            elif settings.get("block_page") is None:
                problems.append("the page for blocked sites is off here. Turn it on first")
            else:
                put("block_page", {**settings["block_page"], "contact": given[part]})
    return new, problems


_WORDS = {"filter": "its ad blocking", "dns": "its encrypted DNS", "names": "its own names", "page": "the text for blocked sites"}
