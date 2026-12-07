"""Squid's validator protocol, against requests captured from Squid 6.14 in the lab.

The fixtures hold only public certificates. bad-length.txt is the first capture with
its length field broken by hand.
"""

import io
from pathlib import Path

import pytest
from cryptography import x509

from tlslab.validator.protocol import (
    CertError,
    ProtocolError,
    format_broken,
    format_response,
    parse_body,
    read_message,
)

FIX = Path(__file__).parent / "fixtures/validator"
NO_ERRORS = (FIX / "no-errors-chain-of-three.txt").read_bytes()
ONE_ERROR = (FIX / "one-error.txt").read_bytes()
TWO_ERRORS = (FIX / "two-errors-leaf-only.txt").read_bytes()
BAD_LENGTH = (FIX / "bad-length.txt").read_bytes()


def request(raw: bytes):
    channel, body = read_message(io.BytesIO(raw))
    return parse_body(channel, body)


def test_no_errors_chain_of_three():
    req = request(NO_ERRORS)
    assert req.channel == "1"
    assert req.fields == {
        "host": "good.ext.test",
        "proto_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    assert sorted(req.certs) == ["cert_0", "cert_1", "cert_2"]
    assert req.errors == []


def test_certs_are_complete_pem():
    req = request(NO_ERRORS)
    cns = [
        x509.load_pem_x509_certificate(req.certs[k].encode()).subject.rfc4514_string()
        for k in ("cert_0", "cert_1", "cert_2")
    ]
    assert "CN=good.ext.test" in cns[0]
    assert "CN=Lab Public Issuing CA 1" in cns[1]
    assert "CN=Lab Public Root CA" in cns[2]


def test_one_error_is_echoed_with_its_cert():
    req = request(ONE_ERROR)
    assert req.fields["host"] == "expired.ext.test"
    assert req.errors == [CertError("X509_V_ERR_CERT_HAS_EXPIRED", "cert_0", "from squid")]


def test_two_errors_in_order_for_a_leaf_only_chain():
    req = request(TWO_ERRORS)
    assert list(req.certs) == ["cert_0"]
    assert [(e.name, e.cert) for e in req.errors] == [
        ("X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT", "cert_0"),
        ("X509_V_ERR_UNABLE_TO_GET_CRL", "cert_0"),
    ]


def test_body_length_counts_bytes_exactly():
    _, _, rest = NO_ERRORS.partition(b" cert_validate ")
    length = int(rest.split(b" ", 1)[0])
    _, body = read_message(io.BytesIO(NO_ERRORS))
    assert len(body) == length and body.endswith(b"-----END CERTIFICATE-----")


def test_back_to_back_requests_then_eof():
    stream = io.BytesIO(NO_ERRORS + ONE_ERROR + b"\n\n" + TWO_ERRORS)
    hosts = []
    while (msg := read_message(stream)) is not None:
        hosts.append(parse_body(*msg).fields["host"])
    assert hosts == ["good.ext.test", "expired.ext.test", "selfsigned.ext.test"]


def test_malformed_length_names_the_channel():
    with pytest.raises(ProtocolError, match="bad body length") as exc:
        read_message(io.BytesIO(BAD_LENGTH))
    assert exc.value.channel == "1"


@pytest.mark.parametrize(
    ("raw", "message", "channel"),
    [
        (b"MIIBxyz\n", "not a request head", None),
        (b"-----BEGIN CERTIFICATE-----\n", "not a request head", None),
        (b"5 cert_check 3 a=b\n", "unknown request", "5"),
        (b"5 cert_validate\n", "bad body length", "5"),
        (b"5 cert_validate 99999999 host=x\n", "too big", "5"),
        (b"5 cert_validate 40 host=x\nproto", "ended after", "5"),
        (b"5 cert_validate 3 host=x\n", "longer than", "5"),
    ],
)
def test_framing_errors(raw, message, channel):
    with pytest.raises(ProtocolError, match=message) as exc:
        read_message(io.BytesIO(raw))
    assert exc.value.channel == channel


def test_single_line_body_with_trailing_newline():
    channel, body = read_message(io.BytesIO(b"9 cert_validate 6 host=x\n"))
    assert (channel, body) == ("9", b"host=x")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"host=x\njunk\n", "without '='"),
        (b"cert_0=-----BEGIN CERTIFICATE-----\nMIIB\n", "no END CERTIFICATE"),
        (b"error_name_0=\n", "is empty"),
        (b"error_name_0=A\nerror_cert_1=cert_0\n", "error_cert without error_name"),
        (b"host=\xff\n", "not UTF-8"),
    ],
)
def test_body_errors(body, message):
    with pytest.raises(ProtocolError, match=message) as exc:
        parse_body("4", body)
    assert exc.value.channel == "4"


def test_error_without_error_cert_defaults_to_the_leaf():
    assert parse_body("1", b"error_name_0=X\n").errors == [CertError("X", "cert_0", "from squid")]


def test_ok_response():
    assert format_response("7", []) == b"7 OK 0 \x01"


def test_err_response_byte_length_and_terminator():
    reply = format_response(
        "3", [CertError("X509_V_ERR_CERT_REVOKED", "cert_0", "OCSP: revoked (café)")]
    )
    head, body = reply.split(b" ", 3)[:3], reply.split(b" ", 3)[3]
    assert head == [b"3", b"ERR", str(len(body) - 1).encode()]
    assert body.endswith(b"\x01") and "café".encode() in body
    assert body[:-1].decode() == (
        "error_name_0=X509_V_ERR_CERT_REVOKED\nerror_reason_0=OCSP: revoked (café)\nerror_cert_0=cert_0\n"
    )


def test_reason_cannot_break_the_framing():
    reply = format_response("3", [CertError("E", "cert_0", "line one\nerror_name_1=X\x01")])
    body = reply.split(b" ", 3)[3][:-1].decode()
    assert body.count("\n") == 3 and "\x01" not in body
    assert "error_name_1" not in body.splitlines()[1].split("=", 1)[0]


def test_broken_helper_reply():
    assert format_broken("2", 'bad "length"\n') == b"2 BH message=\"bad 'length'\"\x01"
