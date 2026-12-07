"""Lint a decryption policy: load problems plus rulebase semantics."""

from pathlib import Path

from tlslab.errors import BadInputError
from tlslab.policy.loader import load_text
from tlslab.policy.model import Finding, Policy

__all__ = ["Finding", "lint", "lint_file", "matches_nothing", "read_policy", "summary"]

DANGEROUS_ALLOW = ("expired", "revoked", "untrusted_issuer")


def matches_nothing(rule, policy: Policy) -> bool:
    """True when the rule uses categories and every one it references is empty (W102)."""
    cats = [policy.categories[c] for c in rule.match.category if c in policy.categories]
    return (
        bool(rule.match.category)
        and len(cats) == len(rule.match.category)
        and not any(c.hosts for c in cats)
    )


def lint(policy: Policy) -> list[Finding]:
    findings = []
    add = findings.append

    seen: dict[str, int] = {}
    for i, rule in enumerate(policy.rules):
        path = f"rules[{i}]"
        if rule.name in seen:
            add(
                Finding(
                    "E003",
                    f"{path}.name",
                    f"duplicate rule name {rule.name!r}, first at rules[{seen[rule.name]}]",
                )
            )
        seen.setdefault(rule.name, i)
        for j, zone in enumerate(rule.match.zone):
            if zone not in policy.zones:
                add(Finding("E006", f"{path}.match.zone[{j}]", f"undefined zone {zone!r}"))
        for j, cat in enumerate(rule.match.category):
            if cat not in policy.categories:
                add(Finding("E007", f"{path}.match.category[{j}]", f"undefined category {cat!r}"))
        if matches_nothing(rule, policy):
            add(
                Finding(
                    "W102",
                    path,
                    f"{rule.name} matches nothing: every category it references is empty, render skips it",
                )
            )

    catch_alls = [i for i, r in enumerate(policy.rules) if r.match.any]
    if not policy.rules or not policy.rules[-1].match.any:
        add(Finding("E010", "rules", "the last rule must be a catch-all (match: {any: true})"))
    if catch_alls:
        for i in range(catch_alls[0] + 1, len(policy.rules)):
            add(
                Finding(
                    "E011",
                    f"rules[{i}]",
                    f"{policy.rules[i].name} comes after the catch-all and can never match",
                )
            )

    for name, cat in policy.categories.items():
        if not cat.hosts:
            add(Finding("W101", f"categories.{name}", f"{name} is empty"))

    for key in DANGEROUS_ALLOW:
        if getattr(policy.profile, key) == "allow":
            add(
                Finding(
                    "W103",
                    f"profile.{key}",
                    f"{key}: allow lets those certificates through silently; say why in the YAML",
                )
            )
    return findings


def read_policy(path: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise BadInputError(f"cannot read policy {path}: {exc.strerror or exc}") from exc


def lint_file(path: str) -> tuple[Policy | None, list[Finding], bytes]:
    """Load and lint. Returns the policy (None if it couldn't be built), findings and raw bytes."""
    raw = read_policy(path)
    policy, findings = load_text(raw)
    if policy is not None:
        findings += lint(policy)
    return policy, findings, raw


def _count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def summary(findings: list[Finding]) -> str:
    errors = sum(f.is_error for f in findings)
    text = f"{_count(errors, 'error')}, {_count(len(findings) - errors, 'warning')}"
    if findings:
        text += " (" + "; ".join(f"{f.code} {f.message}" for f in findings) + ")"
    return text
