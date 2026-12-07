"""Group Squid access log entries into TLS sessions and count what the proxy did.

Squid starts a session's lines with a CONNECT: the client's own in explicit mode, the
intercepted one (url is the server IP) in transparent mode. A spliced session adds a
TCP_TUNNEL CONNECT when the tunnel closes. A bumped one adds a line per decrypted
request, with the full https:// URL. Lines join a session by client address and SNI,
in log order.
"""

from collections import Counter
from dataclasses import dataclass, field

from tlslab.squidlog.parse import LogEntry

DECISIONS = ("bump", "splice", "terminate", "other")
OUTCOMES = (
    "decrypted",
    "not_decrypted",
    "terminated",
    "blocked_by_profile",
    "forward_untrust",
    "other",
)
# stare at step 2 always ends in bump, or in Squid's error page when the profile blocks.
DECISION = {"bump": "bump", "stare": "bump", "splice": "splice", "terminate": "terminate"}
URL_LIMIT = 20  # Markdown lists this many URLs; JSON keeps them all


@dataclass
class Session:
    src: str
    sni: str
    start: float
    decision: str
    tunnel: bool = False
    requests: list[LogEntry] = field(default_factory=list)
    errors: dict[str, None] = field(default_factory=dict)  # ordered set of error names

    def add_errors(self, entry: LogEntry) -> None:
        self.errors.update(dict.fromkeys(entry.error_names))

    @property
    def blocked(self) -> bool:
        return self.decision == "bump" and any(
            r.http_status == 503 and r.cert_errors for r in self.requests
        )

    @property
    def forward_untrust(self) -> bool:
        """Decrypted although the server's certificate had errors the profile allows."""
        return self.decision == "bump" and bool(self.errors) and not self.blocked

    @property
    def outcome(self) -> str:
        if self.decision == "bump":
            return "blocked_by_profile" if self.blocked else "decrypted"
        return {"splice": "not_decrypted", "terminate": "terminated"}.get(self.decision, "other")


def host_of(url: str) -> str:
    """good.ext.test from good.ext.test:443, https://good.ext.test/x or [::1]:443."""
    if "://" in url:
        url = url.split("://", 1)[1].split("/", 1)[0]
    host, sep, port = url.rpartition(":")
    if sep and port.isdigit() and host:
        url = host
    return url.strip("[]") or "(none)"


def sessions_of(entries: list[LogEntry]) -> tuple[list[Session], int]:
    """Sessions in start order, and how many plain HTTP requests there were."""
    sessions: list[Session] = []
    latest: dict[tuple[str, str], list[Session]] = {}
    plain = 0

    def start(entry: LogEntry, key: str, decision: str) -> Session:
        s = Session(entry.src, key, entry.ts, decision)
        sessions.append(s)
        latest.setdefault((entry.src, key), []).append(s)
        return s

    for e in entries:
        key = e.sni or host_of(e.url)
        open_ = latest.get((e.src, key), [])
        if e.method == "CONNECT":
            if e.result == "TCP_TUNNEL":
                # The tunnel of a session that was spliced earlier.
                s = next(
                    (s for s in reversed(open_) if s.decision == "splice" and not s.tunnel), None
                )
                s = s or start(e, key, "splice")
                s.tunnel = True
            else:
                s = start(e, key, DECISION.get(e.bump or "", "other"))
            s.add_errors(e)
        elif e.url.startswith("https://"):
            s = next((s for s in reversed(open_) if s.decision == "bump"), None)
            # Squid checks the cert once per connection and serves its error page first,
            # so an error page after a served request opens a connection we didn't see start.
            error_page = e.http_status == 503 and bool(e.cert_errors)
            if s is None or (error_page and s.requests):
                s = start(e, key, "bump")  # its CONNECT is outside the log or the window
            s.requests.append(e)
            s.add_errors(e)
        else:
            plain += 1
    return sessions, plain


def summarize(entries: list[LogEntry]) -> dict:
    """Everything the decryption report shows, JSON-ready."""
    sessions, plain = sessions_of(entries)
    decisions = Counter(s.decision for s in sessions)
    outcomes = Counter(s.outcome for s in sessions)
    outcomes["forward_untrust"] = sum(s.forward_untrust for s in sessions)

    rows: dict[str, Counter] = {}
    for s in sessions:
        row = rows.setdefault(s.sni, Counter())
        row["sessions"] += 1
        row[s.outcome] += 1
        row["forward_untrust"] += s.forward_untrust

    errors = Counter(name for s in sessions for name in s.errors)
    urls = [r.url for s in sessions if s.decision == "bump" for r in s.requests]
    return {
        "sessions": len(sessions),
        "decisions": {d: decisions[d] for d in DECISIONS},
        "outcomes": {o: outcomes[o] for o in OUTCOMES},
        "by_sni": [
            {"sni": sni, "sessions": row["sessions"], **{o: row[o] for o in OUTCOMES}}
            for sni, row in sorted(rows.items())
        ],
        "cert_errors": [
            {"error": name, "sessions": n}
            for name, n in sorted(errors.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "decrypted_requests": {
            "count": len(urls),
            "distinct_urls": sorted(set(urls)),
        },
        "plain_http_requests": plain,
    }
