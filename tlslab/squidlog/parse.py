"""Parse Squid access log lines in the lab's `tlsinspect` logformat.

    <ts> src=<ip> status=<code>/<http> method=<m> url=<u> bump=<mode> sni=<sni>
    srv_subject="<dn>" srv_issuer="<dn>" cert_errors=<NAME[@depth=N]>[:<NAME>...]

`-` means "not known". OpenSSL errors carry `@depth=N`; the validator helper's don't.
"""

import re
from dataclasses import dataclass

FIELD = re.compile(r'(\w+)=(?:"([^"]*)"|(\S*))')
TS = re.compile(r"\d+(?:\.\d+)?")
REQUIRED = (
    "src",
    "status",
    "method",
    "url",
    "bump",
    "sni",
    "srv_subject",
    "srv_issuer",
    "cert_errors",
)


@dataclass(frozen=True)
class CertError:
    name: str
    depth: int | None = None


@dataclass(frozen=True)
class LogEntry:
    ts: float
    src: str
    result: str  # Squid's result code, e.g. TCP_TUNNEL or NONE_NONE_ABORTED
    http_status: int | None
    method: str
    url: str
    bump: str | None
    sni: str | None
    srv_subject: str | None
    srv_issuer: str | None
    cert_errors: tuple[CertError, ...]

    @property
    def error_names(self) -> tuple[str, ...]:
        return tuple(e.name for e in self.cert_errors)


def _dash(value: str) -> str | None:
    return None if value in ("", "-") else value


def parse_cert_errors(value: str) -> tuple[CertError, ...]:
    if value in ("", "-"):
        return ()
    errors = []
    for item in value.split(":"):
        name, _, depth = item.partition("@depth=")
        if not name:
            raise ValueError(f"empty error name in {value!r}")
        errors.append(CertError(name, int(depth) if depth else None))
    return tuple(errors)


def parse_line(line: str) -> LogEntry:
    """Parse one log line. Raises ValueError when it isn't in the tlsinspect format."""
    ts_text, _, rest = line.strip().partition(" ")
    if not TS.fullmatch(ts_text):
        raise ValueError(f"no timestamp: {line[:60]!r}")
    fields = {m[1]: m[2] if m[2] is not None else m[3] for m in FIELD.finditer(rest)}
    missing = [k for k in REQUIRED if k not in fields]
    if missing:
        raise ValueError(f"missing {', '.join(missing)}: {line[:60]!r}")
    result, _, http = fields["status"].partition("/")
    return LogEntry(
        ts=float(ts_text),
        src=fields["src"],
        result=result,
        http_status=int(http) if http.isdigit() and int(http) > 0 else None,
        method=fields["method"],
        url=fields["url"],
        bump=_dash(fields["bump"]),
        sni=_dash(fields["sni"]),
        srv_subject=_dash(fields["srv_subject"]),
        srv_issuer=_dash(fields["srv_issuer"]),
        cert_errors=parse_cert_errors(fields["cert_errors"]),
    )


def parse_lines(text: str) -> tuple[list[LogEntry], int]:
    """Parse a whole log. Returns the entries and how many non-blank lines were skipped."""
    entries, bad = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            entries.append(parse_line(line))
        except ValueError:
            bad += 1
    return entries, bad
