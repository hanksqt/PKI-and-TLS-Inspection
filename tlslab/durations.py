"""Parse short durations like 30s, 5m, 12h, 7d into timedelta."""

import re
from datetime import timedelta

_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
_DURATION = re.compile(r"([0-9]+)([smhd])")


def parse_duration(text: str) -> timedelta:
    """Return the timedelta for a whole number followed by s, m, h or d.

    Raises ValueError for anything else, including negatives, decimals,
    spaces, upper-case units and a missing unit.
    """
    match = _DURATION.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise ValueError(f"bad duration {text!r}: want a whole number then s, m, h or d, like 30s")
    return timedelta(**{_UNITS[match[2]]: int(match[1])})
