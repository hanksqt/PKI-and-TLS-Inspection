"""Probe logic with fake connections: no sockets, no network."""

import base64
import hashlib
import http.client
import json
import ssl
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives import serialization

from tlslab import cli
from tlslab.errors import EXIT_BAD_INPUT, EXIT_FAILED, EXIT_OK
from tlslab.probe import tls

BLOCK_PAGE = (
    b"<html><body><h1>ERROR</h1><p>Failed to establish a secure connection to 203.0.113.10</p>"
    b"<p>(TLS code: X509_V_ERR_CERT_HAS_EXPIRED)</p></body></html>"
)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def verify_error(code, message):
    exc = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] {message}")
    exc.verify_code, exc.verify_message = code, message
    return exc


def ssl_error(reason):
    exc = ssl.SSLError(1, f"[SSL: {reason}] alert")
    exc.reason = reason
    return exc


class FakeSock:
    def __init__(self, cert_der, version="TLSv1.3"):
        self.cert_der, self._version = cert_der, version

    def version(self):
        return self._version

    def getpeercert(self, binary_form=False):
        assert binary_form
        return self.cert_der


class FakeResponse:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def read(self):
        return self.body


class FakeConn:
    def __init__(self, cert_der, status=200, body=b"hello\n", connect_exc=None, request_exc=None):
        self.sock = FakeSock(cert_der)
        self.status, self.body = status, body
        self.connect_exc, self.request_exc = connect_exc, request_exc
        self.requests, self.closed = [], False

    def connect(self):
        if self.connect_exc:
            raise self.connect_exc

    def request(self, method, path, headers=None):
        if self.request_exc:
            raise self.request_exc
        self.requests.append((method, path))

    def getresponse(self):
        return FakeResponse(self.status, self.body)

    def close(self):
        self.closed = True


class FakeNet:
    """connect() stand-in: the verifying attempt and the insecure retry each get a FakeConn."""

    def __init__(self, verified, insecure=None):
        self.conns = {True: verified, False: insecure}
        self.calls = []

    def __call__(self, host, port, proxy, ctx, timeout):
        verifying = ctx.verify_mode == ssl.CERT_REQUIRED
        self.calls.append((host, port, proxy, verifying, ctx.check_hostname, timeout))
        return self.conns[verifying]


@pytest.fixture
def leaf(certs):
    ca = certs.make("Lab Public Issuing CA 1", ca=True)
    cert, _ = certs.make(
        "good.ext.test",
        sans=["good.ext.test", "www.good.ext.test"],
        issuer=ca,
        not_after=datetime(2027, 3, 7, 4, 0, 44, tzinfo=UTC),
    )
    return cert


def spki(cert):
    raw = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(raw).digest()).decode()


def test_describe_cert(leaf):
    d = tls.describe_cert(der(leaf))
    assert d == {
        "subject_cn": "good.ext.test",
        "issuer_cn": "Lab Public Issuing CA 1",
        "sans": ["good.ext.test", "www.good.ext.test"],
        "serial": hex(leaf.serial_number),
        "not_after": "2027-03-07T04:00:44Z",
        "spki_sha256": spki(leaf),
    }


def test_describe_cert_without_san(certs):
    cert, _ = certs.make("nosan.ext.test")
    d = tls.describe_cert(der(cert))
    assert d["sans"] == []
    assert d["subject_cn"] == d["issuer_cn"] == "nosan.ext.test"


def test_squid_block_page():
    assert tls.parse_squid_block(BLOCK_PAGE.decode()) == (True, "X509_V_ERR_CERT_HAS_EXPIRED")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("hello from good.ext.test", (False, None)),
        ("Failed to establish a secure connection", (True, None)),
    ],
)
def test_squid_block_page_partial(body, expected):
    assert tls.parse_squid_block(body) == expected


@pytest.mark.parametrize(
    ("exc", "name"),
    [
        (ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE"), "handshake_failure"),
        (ssl_error("TLSV13_ALERT_CERTIFICATE_REQUIRED"), "certificate_required"),
        (ssl_error("TLSV1_ALERT_UNKNOWN_CA"), "unknown_ca"),
        (ssl_error("UNEXPECTED_EOF_WHILE_READING"), "unexpected_eof_while_reading"),
        (ConnectionResetError(104, "reset"), "connection_reset"),
        (ConnectionRefusedError(111, "refused"), "connection_refused"),
        (TimeoutError("timed out"), "timeout"),
        (OSError("Tunnel connection failed: 403 Forbidden"), "tunnel_failed: 403 Forbidden"),
        (http.client.RemoteDisconnected("gone"), "connection_reset"),
        (http.client.BadStatusLine("junk"), "BadStatusLine: junk"),
        (OSError(), "OSError"),
    ],
)
def test_error_names(exc, name):
    assert tls.error_name(exc) == name


@pytest.mark.parametrize(
    "proxy", ["proxy", "proxy:", ":3128", "proxy:abc", "proxy:0", "proxy:70000"]
)
def test_bad_proxy(proxy):
    with pytest.raises(ValueError, match="bad proxy"):
        tls.split_proxy(proxy)


def test_split_proxy():
    assert tls.split_proxy("proxy.corp.test:3128") == ("proxy.corp.test", 3128)


def test_verified_direct(leaf):
    conn = FakeConn(der(leaf), body=b"hello from good.ext.test\n")
    net = FakeNet(conn)
    r = tls.probe("good.ext.test", connect=net, path="/x", timeout=3)
    assert (r.via, r.verified, r.verify_code, r.error) == ("direct", True, None, None)
    assert (r.tls_version, r.http_status, r.body_snippet) == (
        "TLSv1.3",
        200,
        "hello from good.ext.test",
    )
    assert r.subject_cn == "good.ext.test"
    assert conn.requests == [("GET", "/x")]
    assert conn.closed
    assert net.calls == [("good.ext.test", 443, None, True, True, 3)]


def test_through_proxy(leaf):
    net = FakeNet(FakeConn(der(leaf)))
    r = tls.probe("good.ext.test", proxy="proxy.corp.test:3128", connect=net)
    assert r.via == "proxy.corp.test:3128"
    assert net.calls[0][2] == "proxy.corp.test:3128"


def test_verify_failure_reconnects_insecure_and_describes(leaf):
    bad = FakeConn(None, connect_exc=verify_error(10, "certificate has expired"))
    net = FakeNet(bad, FakeConn(der(leaf), status=200))
    r = tls.probe("expired.ext.test", connect=net)
    assert (r.verified, r.verify_code, r.verify_error) == (False, 10, "certificate has expired")
    assert r.subject_cn == "good.ext.test"
    assert r.http_status == 200
    assert r.error is None
    assert [c[3:5] for c in net.calls] == [(True, True), (False, False)]


def test_verify_failure_then_insecure_failure_sets_error():
    net = FakeNet(
        FakeConn(None, connect_exc=verify_error(18, "self-signed certificate")),
        FakeConn(None, connect_exc=ConnectionResetError()),
    )
    r = tls.probe("selfsigned.ext.test", connect=net)
    assert (r.verified, r.verify_code, r.error) == (False, 18, "connection_reset")


def test_handshake_failure_sets_error_and_no_http():
    net = FakeNet(FakeConn(None, connect_exc=ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE")))
    r = tls.probe("blocked.ext.test", connect=net)
    assert (r.verified, r.error, r.http_status, r.subject_cn) == (
        False,
        "handshake_failure",
        None,
        None,
    )
    assert len(net.calls) == 1


def test_failure_after_handshake_keeps_cert_details(leaf):
    net = FakeNet(FakeConn(der(leaf), request_exc=http.client.RemoteDisconnected("closed")))
    r = tls.probe("good.ext.test", connect=net)
    assert r.verified and r.subject_cn == "good.ext.test"
    assert r.error == "connection_reset"
    assert r.http_status is None


def test_squid_block_page_detected(leaf):
    net = FakeNet(FakeConn(der(leaf), status=503, body=BLOCK_PAGE))
    r = tls.probe("expired.ext.test", connect=net)
    assert (r.http_status, r.squid_block, r.squid_tls_code) == (
        503,
        True,
        "X509_V_ERR_CERT_HAS_EXPIRED",
    )
    assert len(r.body_snippet) <= 80


@pytest.mark.parametrize(
    ("pins", "expected"),
    [(None, None), ({}, None), ({"other": "x"}, None), ({"good.ext.test": "wrong"}, False)],
)
def test_pins(leaf, pins, expected):
    r = tls.probe("good.ext.test", pins=pins, connect=FakeNet(FakeConn(der(leaf))))
    assert r.pin_ok is expected


def test_pin_matches(leaf):
    pins = {"good.ext.test": spki(leaf)}
    assert tls.probe("good.ext.test", pins=pins, connect=FakeNet(FakeConn(der(leaf)))).pin_ok


def test_cli_probe_json_and_exit_codes(monkeypatch, capsys, leaf):
    monkeypatch.setattr(tls, "connection", FakeNet(FakeConn(der(leaf))))
    assert cli.main(["probe", "tls", "--host", "good.ext.test"]) == EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert list(out)[:3] == ["host", "port", "via"]
    assert out["verified"] is True

    bad = FakeNet(FakeConn(None, connect_exc=ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE")))
    monkeypatch.setattr(tls, "connection", bad)
    assert cli.main(["probe", "tls", "--host", "blocked.ext.test"]) == EXIT_FAILED
    assert json.loads(capsys.readouterr().out)["error"] == "handshake_failure"


@pytest.mark.parametrize(
    "extra",
    [
        ["--proxy", "nocolon"],
        ["--client-cert", "c.pem"],
        ["--client-key", "k.pem"],
        ["--pin-file", "/nonexistent/pins.json"],
        ["--cafile", "/nonexistent/ca.pem"],
    ],
)
def test_cli_probe_bad_input(extra, capsys):
    assert cli.main(["probe", "tls", "--host", "h", *extra]) == EXIT_BAD_INPUT
    assert capsys.readouterr().err.startswith("tlslab: ")


@pytest.mark.parametrize("content", ["not json", "[1]", '{"h": 1}'])
def test_cli_probe_bad_pin_file(tmp_path, content):
    pins = tmp_path / "pins.json"
    pins.write_text(content)
    assert cli.main(["probe", "tls", "--host", "h", "--pin-file", str(pins)]) == EXIT_BAD_INPUT
