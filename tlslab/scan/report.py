"""Scanner reports in JSON, Markdown and HTML. Everything renders from the JSON document,
so the three always agree. Certificate fields come from remote servers: HTML is autoescaped
and Markdown cells are escaped."""

import json

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from tlslab.scan.models import RANK, SEVERITIES, CrlResult, TargetResult
from tlslab.scan.runner import ScanResult

FORMATS = ("json", "md", "html")


def _findings(items) -> list[dict]:
    ordered = sorted(items, key=lambda f: (-RANK[f.severity], f.code))
    return [{"code": f.code, "severity": f.severity, "message": f.message} for f in ordered]


def _target(r: TargetResult) -> dict:
    t = r.target
    return {
        "host": t.host,
        "port": t.port,
        "key": t.key,
        "tags": list(t.tags),
        "reachable": r.reachable,
        "tls_version": r.tls_version,
        "leaf": r.leaf,
        "chain": r.chain,
        "revocation": r.revocation,
        "findings": _findings(r.findings),
    }


def _crl(c: CrlResult) -> dict:
    return {
        "url": c.spec.url,
        "number": c.number,
        "this_update": c.this_update,
        "next_update": c.next_update,
        "revoked_count": c.revoked_count,
        "findings": _findings(c.findings),
    }


def exit_code(doc: dict, fail_on: str) -> int:
    floor = RANK[fail_on]
    found = [f for item in doc["targets"] + doc["crls"] for f in item["findings"]]
    return 1 if any(RANK[f["severity"]] >= floor for f in found) else 0


def document(result: ScanResult, inventory: str, fail_on: str = "low") -> dict:
    doc = {
        "generated_at": f"{result.generated_at:%Y-%m-%dT%H:%M:%SZ}",
        "inventory": inventory,
        "summary": {},
        "targets": [_target(r) for r in result.targets],
        "crls": [_crl(c) for c in result.crls],
    }
    counts = dict.fromkeys(reversed(SEVERITIES), 0)
    for item in doc["targets"] + doc["crls"]:
        for f in item["findings"]:
            counts[f["severity"]] += 1
    doc["summary"] = {
        "targets": len(doc["targets"]),
        "crls": len(doc["crls"]),
        "findings": counts,
        "fail_on": fail_on,
        "exit_code": exit_code(doc, fail_on),
    }
    return doc


def to_json(doc: dict) -> str:
    return json.dumps(doc, indent=2) + "\n"


def _md(text) -> str:
    return (
        "-"
        if text in (None, "")
        else str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")
    )


def _codes(item: dict) -> str:
    return ", ".join(f"{f['code']} ({f['severity']})" for f in item["findings"]) or "none"


def chain_text(chain: dict | None) -> str:
    if not chain or chain.get("trusted") is None:
        return "-"
    if chain["trusted"] is False:
        return "untrusted"
    return f"via {chain['completed_via']}" if chain.get("completed_via") else "trusted"


def to_markdown(doc: dict) -> str:
    s = doc["summary"]
    counts = ", ".join(f"{n} {sev}" for sev, n in s["findings"].items())
    intro = (
        f"Generated {doc['generated_at']} from `{_md(doc['inventory'])}`. "
        f"{s['targets']} targets, {s['crls']} CRLs. Findings: {counts}. "
        f"Exit code {s['exit_code']} (fail on {s['fail_on']})."
    )
    lines = [
        "# Certificate inventory scan",
        "",
        intro,
        "",
        "## Targets",
        "",
        "| Target | Findings | Issuer | Expires | Chain |",
        "|---|---|---|---|---|",
    ]
    for t in doc["targets"]:
        leaf = t["leaf"] or {}
        lines.append(
            f"| {_md(t['key'])} | {_md(_codes(t))} | {_md(leaf.get('issuer'))} "
            f"| {_md(leaf.get('not_after'))} | {_md(chain_text(t['chain']))} |"
        )
    lines += [
        "",
        "## CRLs",
        "",
        "| CRL | Findings | Number | Next update | Revoked |",
        "|---|---|---|---|---|",
    ]
    for c in doc["crls"]:
        lines.append(
            f"| {_md(c['url'])} | {_md(_codes(c))} | {_md(c['number'])} | {_md(c['next_update'])} | {_md(c['revoked_count'])} |"
        )
    details = [(t["key"], f) for t in doc["targets"] for f in t["findings"]] + [
        (c["url"], f) for c in doc["crls"] for f in c["findings"]
    ]
    if details:
        lines += ["", "## Details", ""]
        lines += [
            f"- **{_md(who)}** {f['code']} ({f['severity']}): {_md(f['message'])}"
            for who, f in details
        ]
    return "\n".join(lines) + "\n"


_ENV = Environment(
    loader=PackageLoader("tlslab.scan", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def to_html(doc: dict) -> str:
    return _ENV.get_template("scan.html.j2").render(
        doc=doc, severities=list(reversed(SEVERITIES)), chain_text=chain_text
    )


RENDER = {"json": to_json, "md": to_markdown, "html": to_html}


def parse_formats(text: str | None) -> list[str]:
    formats = [f.strip() for f in (text or "json,md,html").split(",") if f.strip()]
    bad = [f for f in formats if f not in FORMATS]
    if bad or not formats:
        raise ValueError(
            f"unknown format(s) {', '.join(bad) or '(none)'}; pick from {', '.join(FORMATS)}"
        )
    return list(dict.fromkeys(formats))
