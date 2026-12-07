"""OCSP status mapping with responses built in the test. No network, except one
loopback HTTP server for the fetcher's redirect and size limits."""

import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as xocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

from tlslab.validator import ocsp

NOW = datetime.now(UTC)
URL = "http://ocsp.ext.test:2560/"


def aia(*urls):
    return x509.AuthorityInformationAccess(
        [
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(u)
            )
            for u in urls
        ]
    )


@pytest.fixture(scope="module")
def pki(certs):
    ca = certs.make("Test Issuing CA", ca=True)
    leaf = certs.make("victim.ext.test", issuer=ca, extensions=(aia(URL),))
    delegate = certs.make(
        "Test OCSP Responder",
        issuer=ca,
        extensions=(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]),),
    )
    no_eku = certs.make("Test Not A Responder", issuer=ca)
    rogue = certs.make(
        "Rogue Responder", extensions=(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]),)
    )
    lookalike = certs.make("Test Issuing CA", ca=True)
    return {
        "ca": ca,
        "leaf": leaf,
        "delegate": delegate,
        "no_eku": no_eku,
        "rogue": rogue,
        "lookalike": lookalike,
    }


def response(
    pki,
    status=xocsp.OCSPCertStatus.GOOD,
    signer="ca",
    reason=None,
    this_update=None,
    next_update=timedelta(days=1),
    cert=None,
    attach=None,
):
    leaf = cert or pki["leaf"][0]
    signer_cert, signer_key = pki[signer]
    revoked = status == xocsp.OCSPCertStatus.REVOKED
    builder = (
        xocsp.OCSPResponseBuilder()
        .add_response(
            cert=leaf,
            issuer=pki["ca"][0],
            algorithm=hashes.SHA1(),
            cert_status=status,
            this_update=this_update or NOW - timedelta(minutes=1),
            next_update=NOW + next_update if next_update is not None else None,
            revocation_time=NOW - timedelta(minutes=1) if revoked else None,
            revocation_reason=reason,
        )
        .responder_id(xocsp.OCSPResponderEncoding.HASH, signer_cert)
    )
    if attach if attach is not None else signer != "ca":
        builder = builder.certificates([signer_cert])
    return builder.sign(signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def check(pki, der=None, fetch=None, chain=None, leaf=None):
    calls = []

    def fake_fetch(url, req, timeout):
        calls.append((url, req, timeout))
        return der

    status = ocsp.check(
        leaf or pki["leaf"][0],
        chain if chain is not None else [pki["ca"][0]],
        fetch or fake_fetch,
        NOW,
        timeout=2,
    )
    return status, calls


def test_good_signed_by_the_issuer(pki):
    status, calls = check(pki, response(pki))
    assert status == ocsp.Status("good")
    url, req, timeout = calls[0]
    assert (url, timeout) == (URL, 2)
    assert xocsp.load_der_ocsp_request(req).serial_number == pki["leaf"][0].serial_number


def test_good_signed_by_a_delegate(pki):
    assert check(pki, response(pki, signer="delegate"))[0] == ocsp.Status("good")


def test_good_with_responder_by_name(pki):
    der = (
        xocsp.OCSPResponseBuilder()
        .add_response(
            cert=pki["leaf"][0],
            issuer=pki["ca"][0],
            algorithm=hashes.SHA256(),
            cert_status=xocsp.OCSPCertStatus.GOOD,
            this_update=NOW,
            next_update=None,
            revocation_time=None,
            revocation_reason=None,
        )
        .responder_id(xocsp.OCSPResponderEncoding.NAME, pki["ca"][0])
        .sign(pki["ca"][1], hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    assert check(pki, der)[0] == ocsp.Status("good")


def test_revoked_with_reason(pki):
    der = response(
        pki, xocsp.OCSPCertStatus.REVOKED, signer="delegate", reason=x509.ReasonFlags.key_compromise
    )
    assert check(pki, der)[0] == ocsp.Status("revoked", "keyCompromise")


def test_revoked_without_reason(pki):
    assert check(pki, response(pki, xocsp.OCSPCertStatus.REVOKED))[0] == ocsp.Status(
        "revoked", "unspecified"
    )


def unknown(status: ocsp.Status) -> str:
    assert status.state == "unknown"
    return status.detail


def test_unknown_status(pki):
    assert "does not know" in unknown(check(pki, response(pki, xocsp.OCSPCertStatus.UNKNOWN))[0])


def test_wrong_signer(pki):
    assert "not issued by the leaf's issuer" in unknown(
        check(pki, response(pki, signer="rogue"))[0]
    )


def test_delegate_without_ocsp_signing_eku(pki):
    assert "OCSPSigning" in unknown(check(pki, response(pki, signer="no_eku"))[0])


def test_responder_cert_missing(pki):
    der = response(pki, signer="delegate", attach=False)
    assert "responder cert not found" in unknown(check(pki, der)[0])


def test_tampered_signature(pki):
    der = bytearray(response(pki))  # no certs attached, so the signature is the last field
    der[-1] ^= 0x01
    assert "signature does not verify" in unknown(check(pki, bytes(der))[0])


def test_expired_next_update(pki):
    der = response(pki, this_update=NOW - timedelta(days=2), next_update=-timedelta(hours=1))
    assert "stale" in unknown(check(pki, der)[0])


def test_next_update_within_skew_is_fine(pki):
    der = response(pki, this_update=NOW - timedelta(days=1), next_update=-timedelta(minutes=2))
    assert check(pki, der)[0] == ocsp.Status("good")


def test_this_update_in_the_future(pki):
    assert "future" in unknown(check(pki, response(pki, this_update=NOW + timedelta(hours=1)))[0])


def test_response_for_another_cert(pki, certs):
    other = certs.make("other.ext.test", issuer=pki["ca"], extensions=(aia(URL),))[0]
    assert "does not cover" in unknown(check(pki, response(pki, cert=other))[0])


def test_unsuccessful_response(pki):
    der = xocsp.OCSPResponseBuilder.build_unsuccessful(
        xocsp.OCSPResponseStatus.UNAUTHORIZED
    ).public_bytes(serialization.Encoding.DER)
    assert unknown(check(pki, der)[0]) == "responder said unauthorized"


def test_garbage_response(pki):
    assert unknown(check(pki, b"<html>502 Bad Gateway</html>")[0]) == "response is not valid OCSP"


@pytest.mark.parametrize(
    "exc", [TimeoutError("timed out"), ConnectionRefusedError(111, "Connection refused")]
)
def test_responder_unreachable(pki, exc):
    def fetch(url, req, timeout):
        raise exc

    assert unknown(check(pki, fetch=fetch)[0]).startswith("responder unreachable:")


def test_url_error_reason_is_reported(pki):
    import urllib.error

    def fetch(url, req, timeout):
        raise urllib.error.URLError(TimeoutError("timed out"))

    assert unknown(check(pki, fetch=fetch)[0]) == "responder unreachable: timed out"


def test_no_ocsp_url(pki, certs):
    plain = certs.make("plain.ext.test", issuer=pki["ca"])[0]
    assert "no http OCSP URL" in unknown(check(pki, leaf=plain)[0])


def test_only_non_http_ocsp_urls_are_ignored(pki, certs):
    odd = certs.make(
        "odd.ext.test", issuer=pki["ca"], extensions=(aia("file:///etc/passwd", "ldap://x/"),)
    )[0]
    assert "no http OCSP URL" in unknown(check(pki, leaf=odd)[0])


def test_issuer_missing_from_chain(pki):
    assert unknown(check(pki, response(pki), chain=[])[0]) == "issuer not in the chain"


def test_lookalike_issuer_is_not_trusted(pki):
    assert (
        unknown(check(pki, response(pki), chain=[pki["lookalike"][0]])[0])
        == "issuer not in the chain"
    )


def test_issuer_found_further_up_the_chain(pki):
    assert check(pki, response(pki), chain=[pki["lookalike"][0], pki["ca"][0]])[0] == ocsp.Status(
        "good"
    )


# ---- the real fetcher, against a loopback server --------------------------------


class Handler(BaseHTTPRequestHandler):
    routes: ClassVar[dict] = {}

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        code, headers, body = self.routes[self.path]
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_fetch_returns_the_body(server):
    Handler.routes = {"/ok": (200, {}, b"answer")}
    assert ocsp.http_fetch(server + "/ok", b"req", 2) == b"answer"


def test_fetch_does_not_follow_redirects(server):
    Handler.routes = {"/moved": (302, {"Location": "/ok"}, b""), "/ok": (200, {}, b"answer")}
    with pytest.raises(OSError, match="302"):
        ocsp.http_fetch(server + "/moved", b"req", 2)


def test_fetch_caps_the_response_size(server):
    Handler.routes = {"/big": (200, {}, b"x" * (ocsp.MAX_RESPONSE + 10))}
    with pytest.raises(ocsp.Unknown, match="over"):
        ocsp.http_fetch(server + "/big", b"req", 2)
