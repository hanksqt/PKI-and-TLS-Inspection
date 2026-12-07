"""Squid's cert validator helper protocol, with concurrency=1.

Request:  '<channel> cert_validate <len> <body>', the body spanning lines and exactly
          <len> bytes long. Keys: host=, proto_version=, cipher=, cert_N=<PEM>,
          error_name_N=, error_cert_N=cert_M.
Response: '<channel> OK|ERR <len> <body>\\x01', with error_name_N, error_reason_N and
          error_cert_N lines for every error Squid should act on. Squid treats the list
          as final, so the helper echoes Squid's own errors before adding its own.

Pure bytes in and out: no crypto here, so it stays easy to test.
"""

import re
from dataclasses import dataclass, field
from typing import BinaryIO

HEAD = re.compile(rb"(\d+) (\S+)(?: (\S+))?(?: (.*))?\n?", re.DOTALL)
MAX_BODY = 1 << 20  # a chain of a few certs is a few KiB
PEM_END = "-----END CERTIFICATE-----"
INDEXED = re.compile(r"(cert|error_name|error_cert)_(\d+)")


class ProtocolError(ValueError):
    """channel is None when the line wasn't a request at all: skip it, don't answer."""

    def __init__(self, message: str, channel: str | None = None):
        super().__init__(message)
        self.channel = channel


@dataclass(frozen=True)
class CertError:
    name: str
    cert: str = "cert_0"
    reason: str = ""


@dataclass
class Request:
    channel: str
    fields: dict[str, str] = field(default_factory=dict)
    certs: dict[str, str] = field(default_factory=dict)  # cert_N -> PEM text
    errors: list[CertError] = field(default_factory=list)


def read_message(stream: BinaryIO) -> tuple[str, bytes] | None:
    """Read one request. Returns (channel, body), None at EOF.

    A line that isn't a request head raises ProtocolError with no channel; the caller
    skips it, which lets the reader resync after a request it couldn't frame.
    """
    while True:
        line = stream.readline(MAX_BODY)
        if not line:
            return None
        if not line.strip():
            continue
        m = HEAD.fullmatch(line)
        if not m:
            raise ProtocolError(f"not a request head: {line[:60]!r}")
        channel = m.group(1).decode()
        code = m.group(2).decode("ascii", "replace")
        length = m.group(3).decode("ascii", "replace") if m.group(3) else None
        first = m.group(4) or b""
        if code != "cert_validate":
            raise ProtocolError(f"unknown request {code!r}", channel)
        if length is None or not length.isdigit():
            raise ProtocolError(f"bad body length {length!r}", channel)
        want = int(length)
        if want > MAX_BODY:
            raise ProtocolError(f"body of {want} bytes is too big", channel)
        body = first
        while len(body) < want:
            more = stream.read(want - len(body))
            if not more:
                raise ProtocolError(f"body ended after {len(body)} of {want} bytes", channel)
            body += more
        if len(body) > want:
            # Squid ends the record with a newline after the body; anything else is a framing error.
            if body[want:].strip():
                raise ProtocolError(f"body longer than its length {want}", channel)
            body = body[:want]
        return channel, body


def parse_body(channel: str, body: bytes) -> Request:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("body is not UTF-8", channel) from exc
    req = Request(channel)
    names: dict[int, str] = {}
    certs_of: dict[int, str] = {}
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip():
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ProtocolError(f"line without '=': {line[:60]!r}", channel)
        m = INDEXED.fullmatch(key)
        if m and m.group(1) == "cert":
            pem = [value]
            while not pem[-1].startswith(PEM_END):
                if i >= len(lines):
                    raise ProtocolError(f"{key} has no END CERTIFICATE line", channel)
                pem.append(lines[i])
                i += 1
            req.certs[key] = "\n".join(pem) + "\n"
        elif m and m.group(1) == "error_name":
            names[int(m.group(2))] = value
        elif m and m.group(1) == "error_cert":
            certs_of[int(m.group(2))] = value
        else:
            req.fields[key] = value
    for n in sorted(names):
        if not names[n]:
            raise ProtocolError(f"error_name_{n} is empty", channel)
        req.errors.append(CertError(names[n], certs_of.get(n, "cert_0"), "from squid"))
    if set(certs_of) - set(names):
        raise ProtocolError("error_cert without error_name", channel)
    return req


def _clean(text: str) -> str:
    """One line, no control characters: a reason must not break the framing."""
    return "".join(c if c.isprintable() else " " for c in text).strip()


def format_response(channel: str, errors: list[CertError]) -> bytes:
    body = "".join(
        f"error_name_{i}={_clean(e.name)}\nerror_reason_{i}={_clean(e.reason)}\nerror_cert_{i}={_clean(e.cert)}\n"
        for i, e in enumerate(errors)
    ).encode("utf-8")
    code = "ERR" if errors else "OK"
    return f"{channel} {code} {len(body)} ".encode() + body + b"\x01"


def format_broken(channel: str, message: str) -> bytes:
    text = _clean(message).replace('"', "'")
    return f'{channel} BH message="{text}"'.encode() + b"\x01"
