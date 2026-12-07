"""Scanner data models."""

from dataclasses import dataclass, field
from datetime import timedelta

SEVERITIES = ("low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Finding codes and their default severity (PROJECT_SPEC phase 12).
CODES = {
    "UNREACHABLE": "high",
    "CERT_EXPIRED": "critical",
    "CERT_NOT_YET_VALID": "critical",
    "CERT_EXPIRING": "medium",
    "HOSTNAME_MISMATCH": "critical",
    "NO_SAN": "high",
    "SELF_SIGNED": "high",
    "UNTRUSTED_CHAIN": "high",
    "INCOMPLETE_CHAIN": "medium",
    "REVOKED": "critical",
    "REVOCATION_UNKNOWN": "medium",
    "WEAK_KEY": "high",
    "WEAK_SIGNATURE": "high",
    "LONG_VALIDITY": "low",
    "CRL_STALE": "critical",
    "CRL_BAD_SIGNATURE": "critical",
    "CRL_UNREACHABLE": "high",
}


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    severity: str = ""

    def __post_init__(self):
        if self.code not in CODES:
            raise ValueError(f"unknown finding code {self.code}")
        if not self.severity:
            object.__setattr__(self, "severity", CODES[self.code])
        if self.severity not in RANK:
            raise ValueError(f"unknown severity {self.severity}")


@dataclass(frozen=True)
class Thresholds:
    warn_before: timedelta
    critical_before: timedelta


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    tags: tuple[str, ...]
    warn_before: timedelta
    critical_before: timedelta
    max_validity: timedelta

    @property
    def key(self) -> str:
        """How reports and expected_scan.yaml name the target: host, or host:port off 443."""
        return self.host if self.port == 443 else f"{self.host}:{self.port}"


@dataclass(frozen=True)
class CrlSpec:
    url: str
    issuer: str  # path to the issuer cert, PEM or DER
    warn_before: timedelta
    critical_before: timedelta


@dataclass(frozen=True)
class Inventory:
    path: str
    anchors: tuple[str, ...]
    intermediates: tuple[str, ...]
    fetch_aia: bool
    ocsp: bool
    crl: bool
    timeout: float
    targets: tuple[Target, ...]
    crls: tuple[CrlSpec, ...] = ()


@dataclass
class TargetResult:
    target: Target
    reachable: bool = False
    tls_version: str | None = None
    leaf: dict | None = None
    chain: dict | None = None
    revocation: dict | None = None
    findings: list[Finding] = field(default_factory=list)


@dataclass
class CrlResult:
    spec: CrlSpec
    number: int | None = None
    this_update: str | None = None
    next_update: str | None = None
    revoked_count: int | None = None
    findings: list[Finding] = field(default_factory=list)


def worst(findings: list[Finding]) -> str | None:
    return max((f.severity for f in findings), key=RANK.__getitem__, default=None)
