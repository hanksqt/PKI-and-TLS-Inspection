"""CRL and OCSP checks for the scanner. HTTP goes through injected fetchers.

OCSP reuses the validator's verified check (responder authorization, signature, freshness).
"""

import http.client
from collections.abc import Callable
from datetime import datetime, timedelta

from cryptography import x509

from tlslab.scan.models import CrlResult, CrlSpec, Finding
from tlslab.validator import ocsp

Getter = Callable[[str], bytes]  # url -> body
SKEW = ocsp.SKEW
FETCH_ERRORS = (OSError, ValueError, http.client.HTTPException, ocsp.Unknown)


def crl_urls(cert: x509.Certificate) -> list[str]:
    try:
        cdp = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []
    return [
        name.value
        for point in cdp
        for name in point.full_name or []
        if isinstance(name, x509.UniformResourceIdentifier)
        and name.value.lower().startswith("http://")
    ]


def has_ocsp(cert: x509.Certificate) -> bool:
    try:
        ocsp.ocsp_url(cert)
    except ocsp.Unknown:
        return False
    return True


def _reason(entry: x509.RevokedCertificate) -> str:
    try:
        return entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.value
    except x509.ExtensionNotFound:
        return "unspecified"


def load_crl(data: bytes) -> x509.CertificateRevocationList:
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_crl(data)
    return x509.load_der_x509_crl(data)


def crl_status(
    leaf: x509.Certificate, issuer: x509.Certificate, get: Getter, now: datetime, cache: dict
) -> ocsp.Status:
    """good, revoked or unknown from the leaf's CDP. Callers check crl_urls first."""
    problems = []
    for url in crl_urls(leaf):
        if url not in cache:
            try:
                cache[url] = load_crl(get(url))
            except FETCH_ERRORS as exc:
                cache[url] = f"{url}: {getattr(exc, 'reason', None) or exc}"
        crl = cache[url]
        if isinstance(crl, str):
            problems.append(crl)
            continue
        if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
            problems.append(
                f"{url}: signature does not verify against {issuer.subject.rfc4514_string()}"
            )
            continue
        if crl.next_update_utc is not None and crl.next_update_utc < now - SKEW:
            problems.append(f"{url}: stale, nextUpdate was {crl.next_update_utc:%Y-%m-%d %H:%M}Z")
            continue
        entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
        if entry is not None:
            return ocsp.Status("revoked", _reason(entry))
        return ocsp.Status("good")
    return ocsp.Status("unknown", "; ".join(problems) or "no CRL")


def revocation(
    leaf: x509.Certificate,
    issuer: x509.Certificate,
    *,
    use_ocsp: bool,
    use_crl: bool,
    get: Getter,
    post: ocsp.Fetcher,
    now: datetime,
    timeout: float,
    cache: dict,
) -> tuple[dict, list[Finding]]:
    states: dict[str, ocsp.Status] = {}
    if not use_ocsp:
        states["ocsp"] = ocsp.Status("off")
    elif not has_ocsp(leaf):
        states["ocsp"] = ocsp.Status("none")
    else:
        states["ocsp"] = ocsp.check(leaf, [issuer], post, now, timeout)
    if not use_crl:
        states["crl"] = ocsp.Status("off")
    elif not crl_urls(leaf):
        states["crl"] = ocsp.Status("none")
    else:
        states["crl"] = crl_status(leaf, issuer, get, now, cache)

    revoked = [k for k, s in states.items() if s.state == "revoked"]
    asked = [k for k, s in states.items() if s.state not in ("off", "none")]
    detail = next((states[k].detail for k in revoked), None)
    findings = []
    if revoked:
        who = "OCSP and CRL both report" if len(revoked) == 2 else f"{revoked[0].upper()} reports"
        findings.append(Finding("REVOKED", f"{who} revoked ({detail})"))
    elif asked and not any(states[k].state == "good" for k in asked):
        why = "; ".join(f"{k.upper()}: {states[k].detail}" for k in asked)
        findings.append(Finding("REVOCATION_UNKNOWN", f"no revocation answer ({why})"))
        detail = why
    summary = {"ocsp": states["ocsp"].state, "crl": states["crl"].state, "detail": detail}
    return summary, findings


def _ago(delta) -> str:
    hours = delta.total_seconds() / 3600
    return f"{hours / 24:.1f}d" if abs(hours) >= 24 else f"{hours:.1f}h"


def check_crl(spec: CrlSpec, issuer: x509.Certificate, get: Getter, now: datetime) -> CrlResult:
    result = CrlResult(spec)
    try:
        crl = load_crl(get(spec.url))
    except FETCH_ERRORS as exc:
        result.findings.append(
            Finding("CRL_UNREACHABLE", f"fetch failed: {getattr(exc, 'reason', None) or exc}")
        )
        return result
    try:
        result.number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        pass
    result.this_update = f"{crl.last_update_utc:%Y-%m-%dT%H:%M:%SZ}"
    result.next_update = (
        f"{crl.next_update_utc:%Y-%m-%dT%H:%M:%SZ}" if crl.next_update_utc else None
    )
    result.revoked_count = len(crl)
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
        result.findings.append(
            Finding(
                "CRL_BAD_SIGNATURE",
                f"signature does not verify against {issuer.subject.rfc4514_string()}",
            )
        )
        return result
    if crl.next_update_utc is None:
        return result
    left = crl.next_update_utc - now
    if left < timedelta(0):
        result.findings.append(
            Finding("CRL_STALE", f"nextUpdate passed {_ago(-left)} ago, clients will fail closed")
        )
    elif left < spec.critical_before:
        result.findings.append(Finding("CRL_STALE", f"nextUpdate in {_ago(left)}", "high"))
    elif left < spec.warn_before:
        result.findings.append(Finding("CRL_STALE", f"nextUpdate in {_ago(left)}", "medium"))
    return result
