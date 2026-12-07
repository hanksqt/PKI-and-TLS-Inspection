"""labctl web checks against a fake noc that answers like the real lab did."""

import json

import pytest

from tlslab import cli
from tlslab.errors import EXIT_FAILED, EXIT_OK
from tlslab.labctl import checks, docker
from tlslab.labctl.docker import ExecResult

SERIALS = {"good": "0x1000", "revoked": "0x1006"}
AIA = "curl -fsS http://pki.ext.test/pub-issuing.crt | openssl x509 -inform DER -noout -subject"
CRL = "curl -fsS http://pki.ext.test/pub-issuing.crl | openssl crl -inform DER -noout -text"


def probe_doc(name, **over):
    verified, code, status = checks.WEB_PERSONAS[name]
    doc = {
        "host": f"{name}.ext.test",
        "verified": verified,
        "verify_code": code,
        "http_status": status or 200,
        "subject_cn": f"{name}.ext.test",
        "issuer_cn": "Lab Public Issuing CA 1",
        "serial": SERIALS.get(name, "0x1001"),
        "error": None,
    }
    doc.update(over)
    return doc


class FakeNoc:
    def __init__(self):
        self.probes = {n: probe_doc(n) for n in checks.WEB_PERSONAS}
        self.shell = {
            AIA: ExecResult(0, "subject=O=Lab Public Trust, CN=Lab Public Issuing CA 1\n"),
            CRL: ExecResult(0, "Certificate Revocation List (CRL):\n    Serial Number: 1006\n"),
        }
        self.ocsp = {
            "0x1000": ExecResult(0, "0x1000: good\n", "Response verify OK\n"),
            "0x1006": ExecResult(0, "0x1006: revoked\n", "Response verify OK\n"),
        }

    def __call__(self, node, argv):
        assert node == "noc"
        if argv[:3] == ["tlslab", "probe", "tls"]:
            name = argv[argv.index("--host") + 1].removesuffix(".ext.test")
            doc = self.probes[name]
            return doc if isinstance(doc, ExecResult) else ExecResult(0, json.dumps(doc))
        if argv[:2] == ["sh", "-c"]:
            return self.shell[argv[2]]
        if argv[:2] == ["openssl", "ocsp"]:
            return self.ocsp[argv[argv.index("-serial") + 1]]
        raise AssertionError(argv)


def results(noc):
    return {c.name: c for c in checks.run_checks(noc, checks.WEB_CHECKS)}


def failed(noc):
    return {n for n, c in results(noc).items() if not c.ok}


def test_healthy_web_passes_twelve_personas_plus_four():
    res = results(FakeNoc())
    assert len(res) == 16
    assert all(c.ok for c in res.values()), [c.line() for c in res.values() if not c.ok]


@pytest.mark.parametrize(
    ("name", "over"),
    [
        ("good", {"verified": False, "verify_code": 20}),
        ("revoked", {"http_status": 503}),
        ("expired", {"verified": True, "verify_code": None}),
        ("wronghost", {"verify_code": 18}),
        ("mtls", {"http_status": 200}),
        ("bank", {"subject_cn": "good.ext.test"}),
        ("selfsigned", {"error": "connection_reset"}),
    ],
)
def test_persona_mismatch_fails_only_that_row(name, over):
    noc = FakeNoc()
    noc.probes[name] = probe_doc(name, **over)
    assert failed(noc) == {f"{name}.ext.test"}


def test_expired_status_is_not_checked():
    noc = FakeNoc()
    noc.probes["expired"] = probe_doc("expired", http_status=None)
    assert failed(noc) == set()


@pytest.mark.parametrize(
    "answer",
    [ExecResult(127, "", "tlslab: not found"), ExecResult(0, "garbage"), ExecResult(0, "[1]")],
)
def test_probe_not_runnable_fails_cleanly(answer):
    noc = FakeNoc()
    noc.probes["good"] = answer
    assert failed(noc) == {"good.ext.test", "OCSP good"}


def test_aia_in_pem_or_wrong_subject_fails():
    noc = FakeNoc()
    noc.shell[AIA] = ExecResult(1, "", "Could not read certificate")
    assert failed(noc) == {"AIA"}
    noc.shell[AIA] = ExecResult(0, "subject=CN=Someone Else\n")
    assert failed(noc) == {"AIA"}


@pytest.mark.parametrize("serials", [0, 2])
def test_crl_must_list_exactly_one_serial(serials):
    noc = FakeNoc()
    noc.shell[CRL] = ExecResult(0, "Serial Number: 1006\n" * serials)
    assert failed(noc) == {"CRL"}


@pytest.mark.parametrize(
    "answer",
    [
        ExecResult(0, "0x1006: good\n", "Response verify OK\n"),  # wrong status
        ExecResult(0, "0x1006: revoked\n", "Response Verify Failure\n"),  # bad signature
        ExecResult(1, "", "Error querying OCSP responder\n"),  # responder down
    ],
)
def test_ocsp_revoked_failures(answer):
    noc = FakeNoc()
    noc.ocsp["0x1006"] = answer
    assert failed(noc) == {"OCSP revoked"}


def test_ocsp_needs_a_serial_from_the_probe():
    noc = FakeNoc()
    noc.probes["good"] = probe_doc("good", serial=None)
    assert failed(noc) == {"OCSP good"}


def test_cli_check_web(monkeypatch, capsys):
    noc = FakeNoc()
    monkeypatch.setattr(docker, "exec_in", noc)
    assert cli.main(["lab", "check", "web"]) == EXIT_OK
    assert capsys.readouterr().out.count("PASS  ") == 16
    noc.probes["incomplete"] = probe_doc("incomplete", verified=True, verify_code=None)
    assert cli.main(["lab", "check", "web"]) == EXIT_FAILED
    assert "FAIL  incomplete.ext.test" in capsys.readouterr().out
