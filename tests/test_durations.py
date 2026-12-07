from datetime import timedelta

import pytest

from tlslab.durations import parse_duration


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30s", timedelta(seconds=30)),
        ("5m", timedelta(minutes=5)),
        ("12h", timedelta(hours=12)),
        ("7d", timedelta(days=7)),
        ("0s", timedelta(0)),
        ("90m", timedelta(minutes=90)),
        ("365d", timedelta(days=365)),
    ],
)
def test_parses(text, expected):
    assert parse_duration(text) == expected


@pytest.mark.parametrize(
    "text",
    ["", "30", "s", "-5m", "1.5h", "5 m", " 5m", "5m ", "5M", "5w", "5ms", "m5", "٣s", None, 30],
)
def test_rejects(text):
    with pytest.raises(ValueError, match="bad duration"):
        parse_duration(text)
