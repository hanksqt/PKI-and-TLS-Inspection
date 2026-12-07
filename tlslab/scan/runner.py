"""Run the scanner over an inventory. Network and clock are injected (see Net)."""

import http.client
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

from tlslab.errors import BadInputError
from tlslab.probe.tls import error_name, spki_sha256
from tlslab.scan import chain, checks, revocation
from tlslab.scan.models import CrlResult, Finding, Inventory, Target, TargetResult
from tlslab.validator import ocsp


@dataclass
class Net:
    tls: Callable[[str, int, float], tuple[list[bytes], str | None]]  # host, port, timeout
    get: Callable[[str, float], bytes]  # url, timeout
    post: ocsp.Fetcher  # url, body, timeout
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)


@dataclass
class Trust:
    anchors: list[x509.Certificate]
    intermediates: list[x509.Certificate]
    crl_issuers: dict[str, x509.Certificate]  # path -> cert


@dataclass
class ScanResult:
    generated_at: datetime
    targets: list[TargetResult] = field(default_factory=list)
    crls: list[CrlResult] = field(default_factory=list)


def read_certs(path: str) -> list[x509.Certificate]:
    try:
        return chain.load_certs(Path(path).read_bytes())
    except OSError as exc:
        raise BadInputError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise BadInputError(f"{path} is not a PEM or DER certificate") from exc


def load_trust(inv: Inventory) -> Trust:
    anchors = [c for p in inv.anchors for c in read_certs(p)]
    intermediates = [c for p in inv.intermediates for c in read_certs(p)]
    issuers = {c.issuer: read_certs(c.issuer)[0] for c in inv.crls}
    return Trust(anchors, intermediates, issuers)


def describe_leaf(leaf: x509.Certificate) -> dict:
    key, _ = checks.key_description(leaf)
    return {
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "serial": hex(leaf.serial_number),
        "not_before": f"{leaf.not_valid_before_utc:%Y-%m-%dT%H:%M:%SZ}",
        "not_after": f"{leaf.not_valid_after_utc:%Y-%m-%dT%H:%M:%SZ}",
        "sans": checks.dns_names(leaf),
        "key": key,
        "signature": checks.signature_name(leaf),
        "spki_sha256": spki_sha256(leaf),
    }


def scan_target(
    target: Target, inv: Inventory, trust: Trust, net: Net, now: datetime, cache: dict
) -> TargetResult:
    result = TargetResult(target)
    try:
        ders, result.tls_version = net.tls(target.host, target.port, inv.timeout)
        certs = [x509.load_der_x509_certificate(d) for d in ders]
    except (OSError, http.client.HTTPException) as exc:
        result.findings.append(Finding("UNREACHABLE", f"{target.key}: {error_name(exc)}"))
        return result
    except ValueError as exc:
        result.findings.append(
            Finding(
                "UNREACHABLE",
                f"{target.key}: the server sent a certificate that won't parse ({exc})",
            )
        )
        return result
    if not certs:
        result.findings.append(
            Finding("UNREACHABLE", f"{target.key}: the server sent no certificate")
        )
        return result
    result.reachable = True
    leaf, presented = certs[0], certs[1:]
    result.leaf = describe_leaf(leaf)
    result.findings += checks.leaf_findings(leaf, target, now)
    result.findings += checks.chain_findings(certs)

    get = (lambda url: net.get(url, inv.timeout)) if inv.fetch_aia else None
    built = chain.classify(
        leaf, presented, trust.anchors, trust.intermediates, get, cache.setdefault("aia", {})
    )
    result.chain = built.summary()
    result.findings += built.findings
    if len(built.path) > 1:  # revocation needs the issuer from a built path
        result.revocation, found = revocation.revocation(
            leaf,
            built.path[1],
            use_ocsp=inv.ocsp,
            use_crl=inv.crl,
            get=lambda url: net.get(url, inv.timeout),
            post=net.post,
            now=now,
            timeout=inv.timeout,
            cache=cache.setdefault("crl", {}),
        )
        result.findings += found
    return result


def scan(
    inv: Inventory, trust: Trust, net: Net, on_target: Callable[[TargetResult], None] | None = None
) -> ScanResult:
    now = net.clock()
    out = ScanResult(now)
    cache: dict = {}
    for target in inv.targets:
        result = scan_target(target, inv, trust, net, now, cache)
        out.targets.append(result)
        if on_target:
            on_target(result)
    for spec in inv.crls:
        out.crls.append(
            revocation.check_crl(
                spec, trust.crl_issuers[spec.issuer], lambda url: net.get(url, inv.timeout), now
            )
        )
    return out
