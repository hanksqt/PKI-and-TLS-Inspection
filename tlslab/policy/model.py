"""Decryption policy data model: a first-match rulebase plus a decryption profile."""

from dataclasses import dataclass, field
from datetime import timedelta

ACTIONS = ("decrypt", "no-decrypt", "terminate")
MATCH_KEYS = ("zone", "category", "sni", "any")
# Fixed render order for the profile.
CERT_PROFILE_KEYS = (
    "expired",
    "not_yet_valid",
    "revoked",
    "untrusted_issuer",
    "hostname_mismatch",
    "revocation_unknown",
)
CERT_VALUES = ("block", "forward-untrust", "allow")
REVOCATION_UNKNOWN_VALUES = ("allow", "block")
TLS_VERSIONS = ("1.0", "1.1", "1.2", "1.3")
REVOCATION_METHODS = ("crl", "ocsp", "both")


@dataclass(frozen=True)
class Finding:
    """A lint or load problem. Codes starting with E are errors, W are warnings."""

    code: str
    path: str
    message: str

    @property
    def is_error(self) -> bool:
        return self.code.startswith("E")

    def line(self) -> str:
        return f"{self.code} {self.path or '<file>'}: {self.message}"


@dataclass(frozen=True)
class Zone:
    name: str
    cidrs: tuple[str, ...]


@dataclass(frozen=True)
class Category:
    name: str
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class Match:
    zone: tuple[str, ...] = ()
    category: tuple[str, ...] = ()
    sni: tuple[str, ...] = ()
    any: bool = False


@dataclass(frozen=True)
class Rule:
    name: str
    match: Match
    action: str
    reason: str | None = None


@dataclass(frozen=True)
class Profile:
    expired: str | None = None
    not_yet_valid: str | None = None
    revoked: str | None = None
    untrusted_issuer: str | None = None
    hostname_mismatch: str | None = None
    revocation_unknown: str | None = None
    min_tls_version: str = "1.2"


@dataclass(frozen=True)
class Revocation:
    method: str = "crl"
    validator_ttl: timedelta = timedelta(seconds=60)


@dataclass(frozen=True)
class Trust:
    upstream_roots: str = ""
    intermediate_store: str = ""
    crl_file: str = ""


@dataclass(frozen=True)
class Policy:
    version: int
    zones: dict[str, Zone] = field(default_factory=dict)
    categories: dict[str, Category] = field(default_factory=dict)
    rules: tuple[Rule, ...] = ()
    profile: Profile = Profile()
    revocation: Revocation = Revocation()
    trust: Trust = Trust()
