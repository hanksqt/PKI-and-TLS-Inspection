"""Turn decryption policy YAML into the model, collecting every problem with its path.

Structural problems get their own lint codes where the spec defines one; anything
else malformed (wrong type, missing or unknown key, unsafe text) is E000.
Everything that ends up in Squid config is validated here, so a policy can never
inject extra Squid directives.
"""

import ipaddress
import re

import yaml

from tlslab.durations import parse_duration
from tlslab.policy.model import (
    ACTIONS,
    CERT_PROFILE_KEYS,
    CERT_VALUES,
    MATCH_KEYS,
    REVOCATION_METHODS,
    REVOCATION_UNKNOWN_VALUES,
    TLS_VERSIONS,
    Category,
    Finding,
    Match,
    Policy,
    Profile,
    Revocation,
    Rule,
    Trust,
    Zone,
)

TOP_KEYS = ("version", "zones", "categories", "rules", "profile", "revocation", "trust")
REQUIRED_TOP = ("version", "rules", "trust")
RULE_KEYS = ("name", "match", "action", "reason")
TRUST_KEYS = ("upstream_roots", "intermediate_store", "crl_file")
RULE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/+-]*")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def valid_hostname(name: object) -> bool:
    """RFC 1123 labels, at most 253 characters, optional leading `*.`."""
    if not isinstance(name, str):
        return False
    bare = name.removeprefix("*.")
    return 0 < len(bare) <= 253 and all(LABEL.fullmatch(label) for label in bare.split("."))


def valid_cidr(text: object) -> bool:
    if not isinstance(text, str) or "/" not in text:
        return False
    try:
        ipaddress.ip_network(text, strict=True)
    except ValueError:
        return False
    return True


class _Loader:
    def __init__(self):
        self.findings: list[Finding] = []

    def add(self, code: str, path: str, message: str) -> None:
        self.findings.append(Finding(code, path, message))

    def mapping(self, value, path: str) -> dict | None:
        if not isinstance(value, dict):
            self.add("E000", path, f"want a mapping, got {type(value).__name__}")
            return None
        return value

    def str_list(self, value, path: str) -> list[str]:
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            self.add("E000", path, "want a list of strings")
            return []
        return value

    def unknown_keys(self, data: dict, allowed, path: str, code: str = "E000") -> None:
        for key in data:
            if key not in allowed:
                self.add(code, f"{path}.{key}" if path else str(key), f"unknown key {key!r}")

    def load(self, data) -> Policy | None:
        top = self.mapping(data, "")
        if top is None:
            return None
        self.unknown_keys(top, TOP_KEYS, "", code="E001")
        for key in REQUIRED_TOP:
            if key not in top:
                self.add("E000", key, f"missing required key {key!r}")
        version = top.get("version")
        if "version" in top and (type(version) is not int or version != 1):
            self.add("E002", "version", f"version is {version!r}, want 1")
        revocation = self.revocation(top.get("revocation", {}))
        return Policy(
            version=1,
            zones=self.zones(top.get("zones", {})),
            categories=self.categories(top.get("categories", {})),
            rules=self.rules(top.get("rules", [])),
            profile=self.profile(top.get("profile", {})),
            revocation=revocation,
            trust=self.trust(top.get("trust", {}), revocation.method),
        )

    def zones(self, value) -> dict[str, Zone]:
        zones = {}
        for name, cidrs in (self.mapping(value, "zones") or {}).items():
            path = f"zones.{name}"
            good = []
            for i, cidr in enumerate(self.str_list(cidrs, path)):
                if valid_cidr(cidr):
                    good.append(cidr)
                else:
                    self.add("E008", f"{path}[{i}]", f"{cidr!r} is not a valid CIDR network")
            zones[str(name)] = Zone(str(name), tuple(good))
        return zones

    def categories(self, value) -> dict[str, Category]:
        categories = {}
        for name, hosts in (self.mapping(value, "categories") or {}).items():
            path = f"categories.{name}"
            categories[str(name)] = Category(str(name), tuple(self.hostnames(hosts, path)))
        return categories

    def hostnames(self, value, path: str) -> list[str]:
        good = []
        for i, host in enumerate(self.str_list(value, path)):
            if valid_hostname(host):
                good.append(host)
            else:
                self.add("E009", f"{path}[{i}]", f"{host!r} is not a valid hostname")
        return good

    def rules(self, value) -> tuple[Rule, ...]:
        if not isinstance(value, list):
            self.add("E000", "rules", f"want a list, got {type(value).__name__}")
            return ()
        rules = []
        for i, item in enumerate(value):
            rule = self.rule(item, f"rules[{i}]")
            if rule is not None:
                rules.append(rule)
        return tuple(rules)

    def rule(self, value, path: str) -> Rule | None:
        data = self.mapping(value, path)
        if data is None:
            return None
        self.unknown_keys(data, RULE_KEYS, path)
        name = data.get("name")
        if not isinstance(name, str) or not RULE_NAME.fullmatch(name):
            self.add(
                "E014", f"{path}.name", f"rule name {name!r} must match ^[a-z0-9][a-z0-9-]{{0,40}}$"
            )
            name = None
        action = data.get("action")
        if action not in ACTIONS:
            self.add(
                "E004",
                f"{path}.action",
                f"unknown action {action!r}, want one of {', '.join(ACTIONS)}",
            )
            action = None
        reason = data.get("reason")
        if reason is not None and (not isinstance(reason, str) or CONTROL.search(reason)):
            self.add("E000", f"{path}.reason", "reason must be one line of text")
            reason = None
        match = self.match(data.get("match"), f"{path}.match")
        if name is None or action is None or match is None:
            return None
        return Rule(name, match, action, reason)

    def match(self, value, path: str) -> Match | None:
        data = self.mapping(value, path)
        if data is None:
            return None
        bad = False
        for key in data:
            if key not in MATCH_KEYS:
                self.add("E005", f"{path}.{key}", f"unknown match key {key!r}")
                bad = True
        if not data:
            self.add("E005", path, "match is empty, use {any: true} for a catch-all")
            return None
        if "any" in data:
            if data["any"] is not True:
                self.add("E005", f"{path}.any", "any must be true")
                bad = True
            if len(data) > 1:
                self.add("E005", path, "any must be the only match key")
                bad = True
            return None if bad else Match(any=True)
        for key in ("zone", "category", "sni"):
            if data.get(key, None) == []:
                self.add(
                    "E005",
                    f"{path}.{key}",
                    f"{key} has no values, so the rule would match everything",
                )
                bad = True
        zone = self.str_list(data.get("zone", []), f"{path}.zone")
        category = self.str_list(data.get("category", []), f"{path}.category")
        sni = self.hostnames(data.get("sni", []), f"{path}.sni")
        return None if bad else Match(zone=tuple(zone), category=tuple(category), sni=tuple(sni))

    def profile(self, value) -> Profile:
        data = self.mapping(value, "profile") or {}
        fields = {}
        for key, val in data.items():
            path = f"profile.{key}"
            if key == "min_tls_version":
                text = (
                    str(val) if isinstance(val, str | float) and not isinstance(val, bool) else None
                )
                if text not in TLS_VERSIONS:
                    self.add("E012", path, f"{val!r} not in {', '.join(TLS_VERSIONS)}")
                    continue
                fields[key] = text
            elif key in CERT_PROFILE_KEYS:
                allowed = REVOCATION_UNKNOWN_VALUES if key == "revocation_unknown" else CERT_VALUES
                if val not in allowed:
                    self.add("E012", path, f"{val!r} not in {', '.join(allowed)}")
                    continue
                fields[key] = val
            else:
                self.add("E012", path, f"unknown profile key {key!r}")
        return Profile(**fields)

    def revocation(self, value) -> Revocation:
        data = self.mapping(value, "revocation") or {}
        self.unknown_keys(data, ("method", "validator_ttl"), "revocation")
        method = data.get("method", "crl")
        if method not in REVOCATION_METHODS:
            self.add(
                "E013", "revocation.method", f"{method!r} not in {', '.join(REVOCATION_METHODS)}"
            )
            method = "crl"
        ttl = Revocation.validator_ttl
        if "validator_ttl" in data:
            try:
                ttl = parse_duration(data["validator_ttl"])
            except ValueError as exc:
                self.add("E015", "revocation.validator_ttl", str(exc))
        return Revocation(method, ttl)

    def trust(self, value, method: str) -> Trust:
        data = self.mapping(value, "trust") or {}
        self.unknown_keys(data, TRUST_KEYS, "trust")
        needed = ["upstream_roots", "intermediate_store"] + (
            ["crl_file"] if method != "ocsp" else []
        )
        fields = {}
        for key in TRUST_KEYS:
            val = data.get(key)
            if val is None:
                if key in needed:
                    self.add("E000", f"trust.{key}", f"missing required key {key!r}")
                continue
            if not isinstance(val, str) or not SAFE_PATH.fullmatch(val):
                self.add("E000", f"trust.{key}", f"{val!r} must be an absolute path with no spaces")
                continue
            fields[key] = val
        return Trust(**fields)


def load_data(data) -> tuple[Policy | None, list[Finding]]:
    loader = _Loader()
    policy = loader.load(data)
    return policy, loader.findings


def load_text(text: str | bytes) -> tuple[Policy | None, list[Finding]]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return None, [Finding("E000", "", f"not valid YAML: {exc}".replace("\n", " "))]
    return load_data(data)
