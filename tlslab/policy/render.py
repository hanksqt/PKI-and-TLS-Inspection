"""Render a linted decryption policy into a Squid include (deterministic: no timestamps)."""

import hashlib
import os
from pathlib import Path

import jinja2

from tlslab.errors import TlslabError
from tlslab.policy.lint import lint_file, matches_nothing
from tlslab.policy.model import CERT_PROFILE_KEYS, Finding, Policy

VERBS = {"terminate": "terminate", "no-decrypt": "splice", "decrypt": "stare"}
PROFILE_ERRORS = {
    "expired": "ssl::certHasExpired",
    "not_yet_valid": "ssl::certNotYetValid",
    "revoked": "X509_V_ERR_CERT_REVOKED",
    "untrusted_issuer": "ssl::certUntrusted ssl::certSelfSigned",
    "hostname_mismatch": "ssl::certDomainMismatch",
    "revocation_unknown": "X509_V_ERR_UNABLE_TO_GET_CRL",
}
VALIDATOR = "/usr/local/bin/tlslab-validator"

_env = jinja2.Environment(
    loader=jinja2.PackageLoader("tlslab.policy", "templates"),
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
    undefined=jinja2.StrictUndefined,
    autoescape=False,  # Squid config, not HTML; every value is validated by the loader
)


def squid_host(host: str) -> str:
    """`*.a.test` means a.test and all subdomains, which Squid writes as `.a.test`."""
    return host[1:] if host.startswith("*.") else host


def _dedupe(values) -> list[str]:
    return list(dict.fromkeys(values))


def _rules(policy: Policy) -> tuple[list[dict], list[dict]]:
    acls, rules = [], []
    for i, rule in enumerate(policy.rules, 1):
        head = f"r{i} {rule.name} -> {rule.action}"
        verb = VERBS[rule.action]
        if rule.match.any:
            comment = f"{head}: {rule.reason}" if rule.reason else head
            rules.append({"comment": comment, "line": f"ssl_bump {verb} step2 all"})
            continue
        if matches_nothing(rule, policy):
            rules.append(
                {
                    "comment": f"{head}: skipped, every category it references is empty (W102)",
                    "line": None,
                }
            )
            continue
        base = f"r{i}_{rule.name.replace('-', '_')}"
        names = []
        if rule.match.zone:
            cidrs = _dedupe(c for z in rule.match.zone for c in policy.zones[z].cidrs)
            acls.append({"name": f"{base}_zone", "type": "src", "members": cidrs})
            names.append(f"{base}_zone")
        if rule.match.category:
            hosts = {squid_host(h) for c in rule.match.category for h in policy.categories[c].hosts}
            acls.append(
                {"name": f"{base}_category", "type": "ssl::server_name", "members": sorted(hosts)}
            )
            names.append(f"{base}_category")
        if rule.match.sni:
            hosts = {squid_host(h) for h in rule.match.sni}
            acls.append(
                {"name": f"{base}_sni", "type": "ssl::server_name", "members": sorted(hosts)}
            )
            names.append(f"{base}_sni")
        comment = f"{head}: {rule.reason}" if rule.reason else head
        rules.append({"comment": comment, "line": f"ssl_bump {verb} step2 {' '.join(names)}"})
    return acls, rules


def render(policy: Policy, source: str, raw: bytes) -> str:
    """Render a policy that linted with no errors. `raw` is hashed into the header."""
    acls, rules = _rules(policy)
    profile = [
        {
            "key": key,
            "errors": PROFILE_ERRORS[key],
            "verdict": "deny" if getattr(policy.profile, key) == "block" else "allow",
        }
        for key in CERT_PROFILE_KEYS
        if getattr(policy.profile, key) is not None
    ]
    method = policy.revocation.method
    outgoing = (
        f"tls_outgoing_options min-version={policy.profile.min_tls_version} default-ca=off"
        f" cafile={policy.trust.upstream_roots}"
    )
    if method in ("crl", "both"):
        outgoing += f" crlfile={policy.trust.crl_file}"
    validator = None
    if method in ("ocsp", "both"):
        ttl = int(policy.revocation.validator_ttl.total_seconds())
        validator = f"sslcrtvalidator_program ttl={ttl} cache=4194304 {VALIDATOR} --unknown report"
    return _env.get_template("policy.conf.j2").render(
        source=source,
        sha256=hashlib.sha256(raw).hexdigest(),
        acls=acls,
        rules=rules,
        profile=profile,
        method=method,
        outgoing=outgoing,
        intermediate_store=policy.trust.intermediate_store,
        validator=validator,
    )


def render_file(path: str) -> tuple[str | None, list[Finding]]:
    """Lint then render. Returns (None, findings) when there are errors."""
    policy, findings, raw = lint_file(path)
    if policy is None or any(f.is_error for f in findings):
        return None, findings
    return render(policy, Path(path).name, raw), findings


def write_atomic(path: str, text: str) -> None:
    """Write via a temp file and rename, so Squid never reads a half-written include."""
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError as exc:
        raise TlslabError(f"cannot write {path}: {exc.strerror or exc}") from exc
