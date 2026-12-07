from pathlib import Path

import pytest

from tlslab.squidlog.parse import CertError, parse_cert_errors, parse_line, parse_lines

SAMPLE = (Path(__file__).parent / "fixtures/access.sample.log").read_text()
LINES = SAMPLE.splitlines()


def test_sample_parses_completely():
    entries, bad = parse_lines(SAMPLE)
    assert len(entries) == 8 and bad == 0


def test_bumped_connect_line():
    e = parse_line(LINES[0])
    assert (e.ts, e.src, e.result, e.http_status) == (1796616130.978, "127.0.0.1", "NONE_NONE", 200)
    assert (e.method, e.url, e.bump, e.sni) == (
        "CONNECT",
        "good.ext.test:443",
        "bump",
        "good.ext.test",
    )
    assert e.srv_subject == "/CN=good.ext.test/O=Lab Web"
    assert e.srv_issuer == "/CN=Lab Public Issuing CA 1/O=Lab Public Trust"
    assert e.cert_errors == ()


def test_decrypted_session_has_full_url():
    e = parse_line(LINES[1])
    assert (e.method, e.url, e.result) == ("GET", "https://good.ext.test/", "TCP_MISS")


def test_spliced_line_has_dashes_as_none():
    e = parse_line(LINES[2])
    assert (e.bump, e.srv_subject, e.srv_issuer, e.result) == ("splice", None, None, "TCP_TUNNEL")


def test_blocked_line_bump_dash_and_openssl_depth():
    e = parse_line(LINES[4])
    assert e.bump is None
    assert e.http_status == 503
    assert e.cert_errors == (CertError("X509_V_ERR_CERT_REVOKED", 0),)


def test_multiple_errors_colon_separated():
    e = parse_line(LINES[6])
    assert e.error_names == (
        "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT",
        "X509_V_ERR_UNABLE_TO_GET_CRL",
    )
    assert [x.depth for x in e.cert_errors] == [0, 0]


def test_validator_error_has_no_depth():
    e = parse_line(LINES[7])
    assert e.cert_errors == (CertError("X509_V_ERR_CERT_REVOKED", None),)
    assert e.result == "NONE_NONE_ABORTED"


def test_zero_http_status_is_none():
    line = LINES[2].replace("TCP_TUNNEL/200", "NONE_NONE/000")
    assert parse_line(line).http_status is None


def test_real_lab_subject_order():
    line = LINES[0].replace('"/CN=good.ext.test/O=Lab Web"', '"/O=Lab Web/CN=good.ext.test"')
    assert parse_line(line).srv_subject == "/O=Lab Web/CN=good.ext.test"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "garbage",
        "1796616130.978 src=1.2.3.4",
        "notatime src=x status=y method=m url=u bump=b sni=s",
    ],
)
def test_bad_lines_raise(line):
    with pytest.raises(ValueError):
        parse_line(line)


def test_parse_lines_counts_bad_and_skips_blank():
    entries, bad = parse_lines(LINES[0] + "\n\ngarbage\n" + LINES[1] + "\n")
    assert len(entries) == 2 and bad == 1


@pytest.mark.parametrize(
    ("value", "names"),
    [("-", ()), ("", ()), ("A@depth=2", ("A",)), ("A:B@depth=1", ("A", "B"))],
)
def test_cert_errors(value, names):
    assert tuple(e.name for e in parse_cert_errors(value)) == names


def test_cert_errors_rejects_empty_name():
    with pytest.raises(ValueError):
        parse_cert_errors("A::B")
