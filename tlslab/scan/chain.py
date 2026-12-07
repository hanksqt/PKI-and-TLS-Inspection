"""Rebuild and classify certificate chains with cryptography's path builder.

The chain is judged apart from time and name: verification runs at a moment inside the
leaf's own validity, for the leaf's first SAN. Expiry and hostname are separate findings.
"""

import http.client
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta

from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from tlslab.scan.checks import is_self_signed, label, sans
from tlslab.scan.models import Finding

AIA_HOPS = 3

Getter = Callable[[str], bytes]  # url -> body


@dataclass
class ChainResult:
    presented: int
    trusted: bool | None  # None: not judged, the leaf has no SAN to judge it by
    completed_via: str | None = None  # "aia" or "store" when the server's chain was incomplete
    path: list[x509.Certificate] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "presented": self.presented,
            "trusted": self.trusted,
            "completed_via": self.completed_via,
            "path": [f"CN={label(c)}" for c in self.path],
        }


def load_certs(data: bytes) -> list[x509.Certificate]:
    """DER or PEM (one or more certs). Raises ValueError for anything else."""
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def ca_issuers_urls(cert: x509.Certificate) -> list[str]:
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    except x509.ExtensionNotFound:
        return []
    return [
        d.access_location.value
        for d in aia
        if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS
        and isinstance(d.access_location, x509.UniformResourceIdentifier)
        and d.access_location.value.lower().startswith("http://")
    ]


def aia_issuers(
    start: x509.Certificate, get: Getter, cache: dict[str, list]
) -> list[x509.Certificate]:
    """Follow caIssuers up to AIA_HOPS certs. Failures just end the walk."""
    found: list[x509.Certificate] = []
    cert = start
    for _ in range(AIA_HOPS):
        if is_self_signed(cert):
            break
        issuer = None
        for url in ca_issuers_urls(cert):
            if url not in cache:
                try:
                    cache[url] = load_certs(get(url))
                except (OSError, ValueError, http.client.HTTPException):
                    cache[url] = []
            if cache[url]:
                issuer = cache[url][0]
                break
        if issuer is None or issuer in found:
            break
        found.append(issuer)
        cert = issuer
    return found


def _name(leaf: x509.Certificate) -> x509.GeneralName | None:
    san = sans(leaf)
    if san is None:
        return None
    return next((g for g in san if isinstance(g, x509.DNSName | x509.IPAddress)), None)


def _first_line(exc: Exception) -> str:
    """The verifier's reason, without the cert dump it appends."""
    text = str(exc).strip().splitlines()
    line = text[0].split(" (encountered processing", 1)[0] if text else ""
    return line[:160] or type(exc).__name__


def classify(
    leaf: x509.Certificate,
    presented: Sequence[x509.Certificate],
    anchors: Sequence[x509.Certificate],
    store: Sequence[x509.Certificate] = (),
    get: Getter | None = None,
    cache: dict[str, list] | None = None,
) -> ChainResult:
    """presented: what the server sent after the leaf. store: configured intermediates.
    get: caIssuers fetcher, or None when AIA fetching is off."""
    result = ChainResult(presented=1 + len(presented), trusted=None)
    name = _name(leaf)
    if name is None:
        return result
    verifier = (
        PolicyBuilder()
        .store(Store(list(anchors)))
        .time(leaf.not_valid_before_utc + timedelta(seconds=1))
        .build_server_verifier(name)
    )
    try:
        result.path = verifier.verify(leaf, list(presented))
        result.trusted = True
        return result
    except VerificationError:
        pass
    fetched = aia_issuers(leaf, get, cache if cache is not None else {}) if get else []
    try:
        result.path = verifier.verify(leaf, [*presented, *fetched, *store])
    except VerificationError as exc:
        result.trusted = False
        result.findings.append(
            Finding(
                "UNTRUSTED_CHAIN",
                "no path to a trust anchor: "
                + ("the leaf is self-signed" if leaf.issuer == leaf.subject else _first_line(exc)),
            )
        )
        return result
    result.trusted = True
    result.completed_via = "aia" if any(c in fetched for c in result.path[1:]) else "store"
    how = "an AIA fetch" if result.completed_via == "aia" else "the local intermediate store"
    result.findings.append(
        Finding(
            "INCOMPLETE_CHAIN",
            f"the server sent {result.presented} cert(s); the path only builds with {how}",
        )
    )
    return result
