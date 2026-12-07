"""OCSP check of a server's leaf cert, with the response verified (RFC 6960 4.2.2.2).

Every failure short of a verified GOOD or REVOKED answer becomes Status("unknown", why),
and the profile's revocation_unknown decides what that means. The fetcher is injected.
"""

import http.client
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, ExtensionOID

SKEW = timedelta(minutes=5)
MAX_RESPONSE = 64 * 1024

Fetcher = Callable[[str, bytes, float], bytes]


@dataclass(frozen=True)
class Status:
    state: str  # good | revoked | unknown
    detail: str = ""  # revocation reason, or why the status is unknown


class Unknown(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a 3xx becomes an HTTPError: OCSP answers come from the URL in the cert


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def http_fetch(url: str, der: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(
        url, data=der, headers={"Content-Type": "application/ocsp-request"}
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        data = resp.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise Unknown(f"response over {MAX_RESPONSE} bytes")
    return data


def ocsp_url(leaf: x509.Certificate) -> str:
    try:
        aia = leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    except x509.ExtensionNotFound:
        aia = []
    for desc in aia:
        loc = desc.access_location
        if (
            desc.access_method == AuthorityInformationAccessOID.OCSP
            and isinstance(loc, x509.UniformResourceIdentifier)
            and loc.value.lower().startswith("http://")
        ):
            return loc.value
    raise Unknown("no http OCSP URL in the certificate")


def find_issuer(leaf: x509.Certificate, chain: Sequence[x509.Certificate]) -> x509.Certificate:
    """The chain cert that really signed the leaf. A name match alone isn't enough:
    a server could send a look-alike issuer whose key also signs a forged OCSP answer."""
    for cert in chain:
        if cert.subject != leaf.issuer:
            continue
        try:
            leaf.verify_directly_issued_by(cert)
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            continue
        return cert
    raise Unknown("issuer not in the chain")


def build_request(leaf: x509.Certificate, issuer: x509.Certificate) -> bytes:
    req = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, hashes.SHA1()).build()
    return req.public_bytes(serialization.Encoding.DER)


def _single(resp: ocsp.OCSPResponse, leaf: x509.Certificate, issuer: x509.Certificate):
    for single in resp.responses:
        if single.serial_number != leaf.serial_number:
            continue
        want = (
            ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, single.hash_algorithm).build()
        )
        if (single.issuer_name_hash, single.issuer_key_hash) == (
            want.issuer_name_hash,
            want.issuer_key_hash,
        ):
            return single
    raise Unknown("response does not cover this cert")


def _key_hash(cert: x509.Certificate) -> bytes:
    # ResponderID byKey: SHA-1 of the subjectPublicKey bits, the same as an RFC 5280 key id.
    return x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest


def _signer(resp: ocsp.OCSPResponse, issuer: x509.Certificate) -> x509.Certificate:
    for cert in (issuer, *resp.certificates):
        if resp.responder_key_hash is not None:
            if _key_hash(cert) == resp.responder_key_hash:
                return cert
        elif cert.subject == resp.responder_name:
            return cert
    raise Unknown("responder cert not found")


def _authorize(signer: x509.Certificate, issuer: x509.Certificate, now: datetime) -> None:
    """The issuer itself, or a delegate it issued directly with the OCSPSigning EKU."""
    if signer == issuer:
        return
    try:
        signer.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
        raise Unknown("responder cert not issued by the leaf's issuer") from exc
    try:
        eku = signer.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
    except x509.ExtensionNotFound:
        eku = []
    if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
        raise Unknown("responder cert lacks the OCSPSigning EKU")
    if not signer.not_valid_before_utc - SKEW <= now <= signer.not_valid_after_utc + SKEW:
        raise Unknown("responder cert is outside its validity")


def _verify_signature(signer: x509.Certificate, resp: ocsp.OCSPResponse) -> None:
    key = signer.public_key()
    try:
        algorithm = resp.signature_hash_algorithm
        if isinstance(key, rsa.RSAPublicKey) and algorithm:
            key.verify(resp.signature, resp.tbs_response_bytes, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm:
            key.verify(resp.signature, resp.tbs_response_bytes, ec.ECDSA(algorithm))
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(resp.signature, resp.tbs_response_bytes)
        else:
            raise Unknown(f"unsupported responder key {type(key).__name__}")
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError) as exc:
        raise Unknown("response signature does not verify") from exc


def _status(
    leaf: x509.Certificate,
    chain: Sequence[x509.Certificate],
    fetch: Fetcher,
    now: datetime,
    timeout: float,
) -> Status:
    url = ocsp_url(leaf)
    issuer = find_issuer(leaf, chain)
    try:
        body = fetch(url, build_request(leaf, issuer), timeout)
    except Unknown:
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:  # URLError, HTTPError, timeouts
        why = getattr(exc, "reason", None) or exc
        raise Unknown(f"responder unreachable: {why}") from exc
    try:
        resp = ocsp.load_der_ocsp_response(body)
    except ValueError as exc:
        raise Unknown("response is not valid OCSP") from exc
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise Unknown(f"responder said {resp.response_status.name.lower()}")
    try:
        single = _single(resp, leaf, issuer)
    except UnsupportedAlgorithm as exc:
        raise Unknown("response uses an unsupported cert id hash") from exc
    signer = _signer(resp, issuer)
    _authorize(signer, issuer, now)
    _verify_signature(signer, resp)
    if single.this_update_utc > now + SKEW:
        raise Unknown("this_update is in the future")
    if single.next_update_utc is not None and single.next_update_utc < now - SKEW:
        raise Unknown("response is stale, next_update has passed")
    if single.certificate_status == ocsp.OCSPCertStatus.GOOD:
        return Status("good")
    if single.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        reason = single.revocation_reason
        return Status("revoked", reason.value if reason else "unspecified")
    raise Unknown("responder does not know the cert")


def check(
    leaf: x509.Certificate,
    chain: Sequence[x509.Certificate],
    fetch: Fetcher,
    now: datetime,
    timeout: float = 3.0,
) -> Status:
    try:
        return _status(leaf, chain, fetch, now, timeout)
    except Unknown as exc:
        return Status("unknown", str(exc))
