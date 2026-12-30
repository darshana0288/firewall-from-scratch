"""When a rule with a schedule is on. The clock is the one of the machine, so daylight saving time is included."""
import re
from dataclasses import dataclass

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")  # in the order of time.struct_time


@dataclass(frozen=True)
class Schedule:
    days: tuple[str, ...]  # the days on which it starts
    start: int  # minutes after midnight
    end: int  # not after the start: on the next day


def minutes(text) -> int | None:
    match = re.fullmatch(r"([01][0-9]|2[0-3]):([0-5][0-9])", text) if isinstance(text, str) else None
    return int(match[1]) * 60 + int(match[2]) if match else None


def is_on(schedule: Schedule, now) -> bool:
    """now is a local time.struct_time."""
    minute, today, yesterday = now.tm_hour * 60 + now.tm_min, DAYS[now.tm_wday], DAYS[now.tm_wday - 1]
    if schedule.start < schedule.end:
        return today in schedule.days and schedule.start <= minute < schedule.end
    return today in schedule.days and minute >= schedule.start or yesterday in schedule.days and minute < schedule.end
