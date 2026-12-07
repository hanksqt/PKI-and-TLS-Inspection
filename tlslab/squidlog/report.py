"""Decryption log report: decryption.json and decryption.md."""

import json
from datetime import datetime

from tlslab.squidlog.parse import LogEntry
from tlslab.squidlog.summarize import URL_LIMIT, summarize

OUTCOME_LABELS = {
    "decrypted": "Decrypted",
    "not_decrypted": "Not decrypted",
    "terminated": "Terminated",
    "blocked_by_profile": "Blocked by profile",
    "forward_untrust": "Forward untrust",
    "other": "Other",
}


def document(
    entries: list[LogEntry],
    skipped: int,
    source: str,
    generated_at: datetime,
    since: float | None = None,
) -> dict:
    if since is not None:
        entries = [e for e in entries if e.ts >= since]
    return {
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "since": since,
        "lines": {"parsed": len(entries), "skipped": skipped},
        **summarize(entries),
    }


def to_json(doc: dict) -> str:
    return json.dumps(doc, indent=2) + "\n"


def _cell(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _code(value: str) -> str:
    return "`" + value.replace("`", "%60").replace("\n", " ") + "`"


def to_markdown(doc: dict) -> str:
    out = ["# Decryption report", ""]
    window = f" since {doc['since']}" if doc["since"] is not None else ""
    out.append(
        f"Generated {doc['generated_at']} from {_code(doc['source'])}{window}: "
        f"{doc['lines']['parsed']} log lines, {doc['lines']['skipped']} skipped, "
        f"{doc['sessions']} TLS sessions, {doc['plain_http_requests']} plain HTTP requests."
    )
    out += ["", "## Decisions", "", "| Decision | Sessions |", "|---|---|"]
    out += [f"| {d} | {n} |" for d, n in doc["decisions"].items()]
    out += ["", "## Outcomes", "", "| Outcome | Sessions |", "|---|---|"]
    for key, n in doc["outcomes"].items():
        note = " (part of decrypted)" if key == "forward_untrust" else ""
        out.append(f"| {OUTCOME_LABELS[key]}{note} | {n} |")

    out += ["", "## By SNI", ""]
    if doc["by_sni"]:
        out.append("| SNI | Sessions | " + " | ".join(OUTCOME_LABELS.values()) + " |")
        out.append("|---" * (len(OUTCOME_LABELS) + 2) + "|")
        for row in doc["by_sni"]:
            counts = " | ".join(str(row[k]) for k in OUTCOME_LABELS)
            out.append(f"| {_cell(row['sni'])} | {row['sessions']} | {counts} |")
    else:
        out.append("No TLS sessions.")

    out += ["", "## Certificate errors", ""]
    if doc["cert_errors"]:
        out += ["| Error | Sessions |", "|---|---|"]
        out += [f"| {_cell(e['error'])} | {e['sessions']} |" for e in doc["cert_errors"]]
    else:
        out.append("None.")

    req = doc["decrypted_requests"]
    urls = req["distinct_urls"]
    out += [
        "",
        "## What decryption buys you",
        "",
        (
            f"Squid saw {req['count']} HTTP requests with their full URLs ({len(urls)} distinct) "
            f"inside decrypted sessions. For the {doc['outcomes']['not_decrypted']} spliced "
            f"and {doc['outcomes']['terminated']} terminated sessions it saw only the SNI."
        ),
    ]
    if urls:
        out.append("")
        out += [f"- {_code(u)}" for u in urls[:URL_LIMIT]]
        if len(urls) > URL_LIMIT:
            out.append(f"- and {len(urls) - URL_LIMIT} more in decryption.json")
    return "\n".join(out) + "\n"


RENDER = {"json": to_json, "md": to_markdown}
