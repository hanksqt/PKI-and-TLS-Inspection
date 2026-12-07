"""Checks on a server's own certificates that need no network (pure functions)."""

import ipaddress
from collections.abc import Sequence
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from tlslab.scan.models import Finding, Target

MIN_RSA = 2048
MIN_EC = 256
WEAK_HASHES = (hashes.MD5, hashes.SHA1)


def _human(delta: timedelta) -> str:
    """The two largest units, so a limit that's just exceeded still shows: 1d1m, not 1d."""
    left = abs(int(delta.total_seconds()))
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if left >= size:
            parts.append(f"{left // size}{unit}")
            left %= size
    return "".join(parts[:2]) or "0s"


def sans(cert: x509.Certificate) -> x509.SubjectAlternativeName | None:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None


def dns_names(cert: x509.Certificate) -> list[str]:
    san = sans(cert)
    return san.get_values_for_type(x509.DNSName) if san else []


def hostname_matches(pattern: str, host: str) -> bool:
    """RFC 6125 as browsers do it: case-insensitive, a wildcard covers one whole left-most label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern.startswith("*."):
        return pattern == host
    suffix = pattern[1:]  # ".a.test"
    if "*" in suffix or suffix.count(".") < 2:  # no "*.test": a wildcard needs two labels under it
        return False
    label, _, rest = host.partition(".")
    return bool(label) and "." + rest == suffix


def matches_host(cert: x509.Certificate, host: str) -> bool:
    san = sans(cert)
    if san is None:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return any(hostname_matches(name, host) for name in san.get_values_for_type(x509.DNSName))
    return ip in san.get_values_for_type(x509.IPAddress)


def signed_by(cert: x509.Certificate, key) -> bool:
    """Did `key` make this signature? Low level on purpose: verify_directly_issued_by
    refuses SHA-1 outright, and the scanner has to recognise old certs to report them."""
    try:
        params = cert.signature_algorithm_parameters
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(
                cert.signature, cert.tbs_certificate_bytes, params, cert.signature_hash_algorithm
            )
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, params)
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def is_self_signed(cert: x509.Certificate) -> bool:
    return cert.issuer == cert.subject and signed_by(cert, cert.public_key())


def key_description(cert: x509.Certificate) -> tuple[str, bool]:
    """('EC P-256', weak?)"""
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", key.key_size < MIN_RSA
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = {
            "secp256r1": "P-256",
            "secp384r1": "P-384",
            "secp521r1": "P-521",
            "secp224r1": "P-224",
        }
        return f"EC {curve.get(key.curve.name, key.curve.name)}", key.curve.key_size < MIN_EC
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", True
    return type(key).__name__.removesuffix("PublicKey").removeprefix("_"), False


def signature_name(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    return getattr(oid, "_name", None) or oid.dotted_string


def weak_signature(cert: x509.Certificate) -> bool:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return True  # nothing a client would accept
    return isinstance(algorithm, WEAK_HASHES)


def label(cert: x509.Certificate) -> str:
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(cn[0].value) if cn else cert.subject.rfc4514_string() or "(empty subject)"


def leaf_findings(leaf: x509.Certificate, target: Target, now: datetime) -> list[Finding]:
    out = []
    left = leaf.not_valid_after_utc - now
    if now > leaf.not_valid_after_utc:
        out.append(
            Finding(
                "CERT_EXPIRED",
                f"expired {_human(-left)} ago ({leaf.not_valid_after_utc:%Y-%m-%d %H:%M}Z)",
            )
        )
    elif now < leaf.not_valid_before_utc:
        out.append(
            Finding(
                "CERT_NOT_YET_VALID",
                f"valid from {leaf.not_valid_before_utc:%Y-%m-%d %H:%M}Z, check the clocks",
            )
        )
    elif left < target.critical_before:
        out.append(Finding("CERT_EXPIRING", f"expires in {_human(left)}", "high"))
    elif left < target.warn_before:
        out.append(Finding("CERT_EXPIRING", f"expires in {_human(left)}"))
    if sans(leaf) is None:
        out.append(
            Finding("NO_SAN", "no subjectAltName, so no browser will accept it for any name")
        )
    if not matches_host(leaf, target.host):
        names = ", ".join(dns_names(leaf)) or "none"
        out.append(Finding("HOSTNAME_MISMATCH", f"{target.host} is not in the SANs ({names})"))
    if is_self_signed(leaf):
        out.append(Finding("SELF_SIGNED", "the leaf is its own issuer"))
    lifetime = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    if lifetime > target.max_validity:
        out.append(
            Finding(
                "LONG_VALIDITY", f"valid for {_human(lifetime)}, over {_human(target.max_validity)}"
            )
        )
    return out


def chain_findings(certs: Sequence[x509.Certificate]) -> list[Finding]:
    """Weak keys and signatures on the leaf and intermediates. A root's self-signature
    isn't checked by anyone, so self-signed certs past the leaf are skipped."""
    weak_keys, weak_sigs = [], []
    for i, cert in enumerate(certs):
        if i > 0 and is_self_signed(cert):
            continue
        desc, weak = key_description(cert)
        if weak:
            weak_keys.append(f"{label(cert)} ({desc})")
        if weak_signature(cert):
            weak_sigs.append(f"{label(cert)} ({signature_name(cert)})")
    out = []
    if weak_keys:
        out.append(Finding("WEAK_KEY", "weak key on " + ", ".join(weak_keys)))
    if weak_sigs:
        out.append(Finding("WEAK_SIGNATURE", "weak signature on " + ", ".join(weak_sigs)))
    return out
