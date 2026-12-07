"""The helper's decisions and its full stdin/stdout loop through BytesIO pipes."""

import io
import sys
from pathlib import Path

import pytest

from tlslab.errors import EXIT_OK
from tlslab.validator import helper, ocsp
from tlslab.validator.protocol import CertError, parse_body, read_message

FIX = Path(__file__).parent / "fixtures/validator"
NO_ERRORS = (FIX / "no-errors-chain-of-three.txt").read_bytes()
ONE_ERROR = (FIX / "one-error.txt").read_bytes()
TWO_ERRORS = (FIX / "two-errors-leaf-only.txt").read_bytes()
BAD_LENGTH = (FIX / "bad-length.txt").read_bytes()


def req(raw):
    return parse_body(*read_message(io.BytesIO(raw)))


class Checker:
    def __init__(self, status):
        self.status, self.calls = status, []

    def __call__(self, leaf, chain):
        self.calls.append((leaf, chain))
        return self.status


def decide(raw, status, unknown="report"):
    logs = []
    checker = Checker(status)
    out = helper.decide(req(raw), checker, unknown, logs.append)
    return out, checker, logs


def test_good_adds_nothing_and_logs_one_line():
    out, checker, logs = decide(NO_ERRORS, ocsp.Status("good"))
    assert out == []
    leaf, chain = checker.calls[0]
    assert "good.ext.test" in leaf.subject.rfc4514_string() and len(chain) == 2
    assert logs == ["host=good.ext.test serial=0x1000 ocsp=good errors=-"]


def test_revoked_adds_cert_revoked():
    out, _, logs = decide(NO_ERRORS, ocsp.Status("revoked", "keyCompromise"))
    assert out == [CertError("X509_V_ERR_CERT_REVOKED", "cert_0", "OCSP: revoked (keyCompromise)")]
    assert "ocsp=revoked (keyCompromise) errors=X509_V_ERR_CERT_REVOKED" in logs[0]


def test_unknown_is_reported_as_crl_unavailable():
    out, _, _ = decide(NO_ERRORS, ocsp.Status("unknown", "responder unreachable: timed out"))
    assert out == [
        CertError(
            "X509_V_ERR_UNABLE_TO_GET_CRL",
            "cert_0",
            "OCSP status unknown: responder unreachable: timed out",
        )
    ]


def test_unknown_ignored():
    out, _, _ = decide(NO_ERRORS, ocsp.Status("unknown", "x"), unknown="ignore")
    assert out == []


def test_squid_errors_are_echoed_first():
    out, _, _ = decide(ONE_ERROR, ocsp.Status("revoked", "unspecified"))
    assert [e.name for e in out] == ["X509_V_ERR_CERT_HAS_EXPIRED", "X509_V_ERR_CERT_REVOKED"]
    assert out[0].reason == "from squid"


def test_leaf_only_chain_skips_ocsp_and_keeps_both_errors():
    out, checker, logs = decide(TWO_ERRORS, ocsp.Status("good"))
    assert checker.calls == []
    assert [e.name for e in out] == [
        "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT",
        "X509_V_ERR_UNABLE_TO_GET_CRL",
    ]
    assert "ocsp=skipped" in logs[0]


def test_no_duplicate_when_squid_already_reported_it():
    r = req(NO_ERRORS)
    r.errors.append(CertError("X509_V_ERR_UNABLE_TO_GET_CRL", "cert_0", "from squid"))
    out = helper.decide(r, Checker(ocsp.Status("unknown", "x")), "report", lambda m: None)
    assert [e.name for e in out] == ["X509_V_ERR_UNABLE_TO_GET_CRL"]


def run_loop(data, handle=None):
    out, logs = io.BytesIO(), []
    handle = handle or (
        lambda r: helper.decide(r, Checker(ocsp.Status("good")), "report", logs.append)
    )
    helper.serve(io.BytesIO(data), out, handle, logs.append)
    return out.getvalue().split(b"\x01")[:-1], logs


def test_full_loop_answers_every_request_in_order():
    replies, _ = run_loop(NO_ERRORS + ONE_ERROR + TWO_ERRORS)
    assert replies[0] == b"1 OK 0 "
    assert (
        replies[1].startswith(b"2 ERR ")
        and b"error_name_0=X509_V_ERR_CERT_HAS_EXPIRED" in replies[1]
    )
    assert (
        replies[2].startswith(b"1 ERR ")
        and b"error_name_1=X509_V_ERR_UNABLE_TO_GET_CRL" in replies[2]
    )
    for r in replies[1:]:
        _, _, length, body = r.split(b" ", 3)
        assert int(length) == len(body)


def test_bad_request_gets_bh_and_the_loop_resyncs():
    replies, logs = run_loop(BAD_LENGTH + ONE_ERROR)
    assert replies[0].startswith(b'1 BH message="bad body length')
    assert replies[1].startswith(b"2 ERR ")
    assert len(replies) == 2
    assert any("not a request head" in m for m in logs)


def test_bad_certificate_gets_bh():
    broken = NO_ERRORS.replace(b"MIIC", b"MIIZ", 1)
    replies, _ = run_loop(broken)
    assert replies == [b'1 BH message="cert_0 is not a PEM certificate"']


def test_internal_error_gets_bh_and_the_loop_goes_on():
    calls = []

    def handle(r):
        calls.append(r.channel)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return []

    replies, logs = run_loop(NO_ERRORS + ONE_ERROR, handle)
    assert replies == [b'1 BH message="internal error: RuntimeError"', b"2 OK 0 "]
    assert "internal error: RuntimeError: boom" in logs[0]


def test_main_runs_the_loop_over_stdin(monkeypatch, capsys):
    monkeypatch.setattr(
        ocsp, "check", lambda leaf, chain, fetch, now, timeout: ocsp.Status("revoked", "superseded")
    )
    stdout = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(NO_ERRORS)))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(stdout))
    assert helper.main(["--debug"]) == EXIT_OK
    assert (
        stdout.getvalue().startswith(b"1 ERR ")
        and b"OCSP: revoked (superseded)" in stdout.getvalue()
    )
    err = capsys.readouterr().err
    assert "tlslab-validator: request 1:" in err and "ocsp=revoked" in err


def test_main_rejects_a_bad_timeout():
    with pytest.raises(SystemExit) as exc:
        helper.main(["--timeout", "0"])
    assert exc.value.code == 2
