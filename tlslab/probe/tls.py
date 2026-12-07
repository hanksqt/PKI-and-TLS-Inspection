"""Probe a TLS server directly or through the proxy, and describe what it presented."""

import base64
import hashlib
import http.client
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

SQUID_BLOCK_TEXT = "Failed to establish a secure connection"
SQUID_TLS_CODE = re.compile(r"TLS code: ([A-Z0-9_]+)")
SNIPPET_BYTES = 80
ALERT_PREFIXES = ("sslv3_alert_", "tlsv1_alert_", "tlsv13_alert_")


@dataclass
class ProbeResult:
    host: str
    port: int
    via: str
    tls_version: str | None = None
    verified: bool = False
    verify_error: str | None = None
    verify_code: int | None = None
    subject_cn: str | None = None
    issuer_cn: str | None = None
    sans: list[str] = field(default_factory=list)
    serial: str | None = None
    not_after: str | None = None
    spki_sha256: str | None = None
    pin_ok: bool | None = None
    http_status: int | None = None
    body_snippet: str | None = None
    squid_block: bool = False
    squid_tls_code: str | None = None
    error: str | None = None


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def spki_sha256(cert: x509.Certificate) -> str:
    """Base64 SHA-256 of the SubjectPublicKeyInfo, the value HPKP-style pins use."""
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def describe_cert(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "subject_cn": _cn(cert.subject),
        "issuer_cn": _cn(cert.issuer),
        "sans": sans,
        "serial": hex(cert.serial_number),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "spki_sha256": spki_sha256(cert),
    }


def parse_squid_block(body: str) -> tuple[bool, str | None]:
    """Squid's ERR_SECURE_CONNECT_FAIL page: is it one, and which TLS code does it name."""
    match = SQUID_TLS_CODE.search(body)
    return SQUID_BLOCK_TEXT in body, match.group(1) if match else None


def error_name(exc: BaseException) -> str:
    """A short, stable name for a connection failure, e.g. handshake_failure."""
    reason = getattr(exc, "reason", None)  # set by OpenSSL, absent on a hand-made SSLError
    if isinstance(exc, ssl.SSLError) and isinstance(reason, str) and reason:
        reason = reason.lower()
        for prefix in ALERT_PREFIXES:
            if reason.startswith(prefix):
                return reason[len(prefix) :]
        return reason
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, TimeoutError):
        return "timeout"
    text = str(exc)
    if text.startswith("Tunnel connection failed:"):
        return "tunnel_failed: " + text.split(":", 1)[1].strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def split_proxy(proxy: str) -> tuple[str, int]:
    host, sep, port = proxy.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"bad proxy {proxy!r}: want HOST:PORT")
    return host, int(port)


def connection(
    host: str, port: int, proxy: str | None, ctx: ssl.SSLContext, timeout: float
) -> http.client.HTTPSConnection:
    """Direct, or a CONNECT tunnel through the proxy; SNI and Host are always `host`."""
    if proxy is None:
        return http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    phost, pport = split_proxy(proxy)
    conn = http.client.HTTPSConnection(phost, pport, context=ctx, timeout=timeout)
    conn.set_tunnel(host, port)
    return conn


Connect = Callable[[str, int, str | None, ssl.SSLContext, float], http.client.HTTPSConnection]
FAILURES = (OSError, http.client.HTTPException)


def make_context(cafile: str | None, client_cert: str | None, client_key: str | None, verify: bool):
    ctx = ssl.create_default_context(cafile=cafile)
    # Behave like curl and browsers. Python 3.13 turned on VERIFY_X509_STRICT by default,
    # which rejects Squid 6.14's error-page certs (no Authority Key Identifier) that
    # every ordinary client accepts.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if client_cert:
        ctx.load_cert_chain(client_cert, client_key)
    return ctx


def probe(
    host: str,
    port: int = 443,
    proxy: str | None = None,
    cafile: str | None = None,
    client_cert: str | None = None,
    client_key: str | None = None,
    pins: dict[str, str] | None = None,
    path: str = "/",
    timeout: float = 5,
    connect: Connect | None = None,
) -> ProbeResult:
    """Handshake, describe the presented cert, GET path.

    A verify failure is recorded, then the probe reconnects without verification so
    the presented certificate can still be described. Any other failure sets `error`.
    """
    connect = connect or connection
    result = ProbeResult(host, port, proxy or "direct")
    verified_ctx = make_context(cafile, client_cert, client_key, verify=True)
    try:
        conn = connect(host, port, proxy, verified_ctx, timeout)
        conn.connect()
        result.verified = True
    except ssl.SSLCertVerificationError as exc:
        result.verify_code = exc.verify_code
        result.verify_error = exc.verify_message
        insecure = make_context(cafile, client_cert, client_key, verify=False)
        try:
            conn = connect(host, port, proxy, insecure, timeout)
            conn.connect()
        except FAILURES as exc2:
            result.error = error_name(exc2)
            return result
    except FAILURES as exc:
        result.error = error_name(exc)
        return result

    try:
        result.tls_version = conn.sock.version()
        der = conn.sock.getpeercert(binary_form=True)
        if der:
            for key, value in describe_cert(der).items():
                setattr(result, key, value)
        if pins is not None and host in pins and result.spki_sha256:
            result.pin_ok = result.spki_sha256 == pins[host]
        conn.request("GET", path, headers={"User-Agent": "tlslab-probe"})
        resp = conn.getresponse()
        body = resp.read()
        result.http_status = resp.status
        result.body_snippet = body[:SNIPPET_BYTES].decode("utf-8", "replace").strip()
        result.squid_block, result.squid_tls_code = parse_squid_block(
            body.decode("utf-8", "replace")
        )
    except FAILURES as exc:
        result.error = error_name(exc)
    finally:
        conn.close()
    return result
