"""What is different between two configurations, item by item, for people to read."""
from .model import SECTIONS


def _value(key: str, value):
    """Empty and missing mean the same. So do 'enabled' and missing, because that is the default."""
    if key == "enabled":
        return None if value in (True, None) else "off"
    return value or None


def _fields(old: dict, new: dict) -> list[dict]:
    pairs = [(key, _value(key, old.get(key)), _value(key, new.get(key))) for key in {**old, **new} if key != "name"]
    return [{"key": key, "before": before, "after": after} for key, before, after in pairs if before != after]


def _items(section: str, value) -> dict[str, dict]:
    """Every section as {name: fields}."""
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return {item["name"]: item for item in value}
    if section in ("interfaces", "interface_addresses", "network_services", "device_vlans", "line_speeds", "port_logins"):
        return {name: item if isinstance(item, dict) else {"zone": item} for name, item in (value or {}).items()}
    return {"": value if isinstance(value, dict) else {"value": value}} if value else {}


def compare(old: dict | None, new: dict) -> list[dict]:
    """Both must be valid configurations."""
    found = []
    old = old or {}
    for section in ("interfaces", *SECTIONS):
        before, after = (_items(section, config.get(section, SECTIONS.get(section))) for config in (old, new))
        for name in {**before, **after}:
            what = "added" if name not in before else "removed" if name not in after else "changed"
            fields = _fields(before.get(name, {}), after.get(name, {}))
            if fields or what != "changed":
                found.append({"section": section, "name": name, "what": what, "fields": fields})
        # The first rule that matches decides, so their order counts.
        both = [[name for name in items if name in before and name in after] for items in (before, after)]
        if section in ("rules", "inside_rules", "wan_choices", "priorities") and both[0] != both[1]:
            found.append({"section": section, "name": "", "what": "order", "fields": [{"key": "order", "before": both[0], "after": both[1]}]})
    return found
