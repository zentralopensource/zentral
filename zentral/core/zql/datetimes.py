from datetime import datetime, timedelta, timezone
import re

from .parser import MAX_INT64


# A datetime in a query is written in one form, with more or less of its end. What a function reads from an
# event has many more forms, and it is the event store that reads them.
DATETIME_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})"
    r"(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?"
    r"(Z|[+-]\d{2}(?::?\d{2})?)?)?",
    re.ASCII,
)
DATETIME_EXAMPLES = '"2026-12-01", "2026-12-01 10:30" or "2026-12-01T10:30:00Z"'

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# an event store holds a datetime as a count of nanoseconds in a signed 64-bit integer, from 1900
MIN_NANOSECONDS = (datetime(1900, 1, 1, tzinfo=timezone.utc) - EPOCH) // timedelta(seconds=1) * 10**9
MAX_NANOSECONDS = MAX_INT64


def read_datetime(text):
    """The nanoseconds from the epoch to a datetime of a query, or None if the text is not one. No zone: UTC."""
    match = DATETIME_RE.fullmatch(text)
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    try:
        value = datetime(
            int(year), int(month), int(day), int(hour or 0), int(minute or 0), int(second or 0), tzinfo=timezone.utc
        )
    except ValueError:
        return None
    offset = 0
    if zone and zone != "Z":
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:] or 0)
        if hours > 23 or minutes > 59:
            return None
        offset = hours * 3600 + minutes * 60
        if zone[0] == "-":
            offset = -offset
    seconds = (value - EPOCH) // timedelta(seconds=1) - offset
    nanoseconds = seconds * 10**9 + int((fraction or "").ljust(9, "0"))
    if not MIN_NANOSECONDS <= nanoseconds <= MAX_NANOSECONDS:
        return None
    return nanoseconds
