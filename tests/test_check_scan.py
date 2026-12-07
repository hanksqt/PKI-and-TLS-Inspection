"""check-scan's exact-set comparison, and B04's scan_expect step."""

import json
import re
from pathlib import Path

import pytest
import yaml

from tlslab import cli
from tlslab.errors import EXIT_BAD_INPUT, EXIT_FAILED, EXIT_OK, BadInputError
from tlslab.labctl import checkscan, runner
from tlslab.labctl.docker import ExecResult
from tlslab.labctl.scenarios import load_suite

REPO = Path(__file__).resolve().parent.parent
EXPECTED = (REPO / "verify/expected_scan.yaml").read_text()


def report_for(expected: dict) -> dict:
    def finding(code):
        return {"code": code, "severity": "high", "message": "m"}

    return {
        "targets": [
            {"key": k, "findings": [finding(c) for c in v]} for k, v in expected["targets"].items()
        ],
        "crls": [
            {"url": u, "findings": [finding(c) for c in v]} for u, v in expected["crls"].items()
        ],
    }


def test_real_expected_file_matches_a_matching_report():
    want = checkscan.load_expected(EXPECTED, "expected")
    assert len(want["targets"]) == 11 and len(want["crls"]) == 2
    results = checkscan.compare(
        checkscan.report_codes(report_for(yaml.safe_load(EXPECTED)), "r"), want
    )
    assert len(results) == 13 and all(ok for ok, _ in results)
    assert (True, "selfsigned.ext.test: SELF_SIGNED, UNTRUSTED_CHAIN") in results


def test_extra_and_missing_codes():
    want = {"targets": {"a.test": {"REVOKED"}}, "crls": {}}
    got = {"targets": {"a.test": {"CERT_EXPIRED", "LONG_VALIDITY"}}, "crls": {}}
    ((ok, text),) = checkscan.compare(got, want)
    assert not ok
    assert (
        text
        == "a.test: got CERT_EXPIRED, LONG_VALIDITY, want REVOKED (missing REVOKED; extra CERT_EXPIRED, LONG_VALIDITY)"
    )


def test_targets_missing_from_either_side():
    want = {"targets": {"a.test": set()}, "crls": {"http://x/crl": set()}}
    got = {"targets": {"b.test": set()}, "crls": {}}
    lines = [text for ok, text in checkscan.compare(got, want) if not ok]
    assert lines == [
        "a.test: missing from the scan, want none",
        "b.test: not in the expected file, got none",
        "http://x/crl: missing from the scan, want none",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("targets: {a.test: [NOPE]}", "want a list of finding codes"),
        ("targets: [a]", "want a mapping"),
        ("- 1", "want a mapping with targets and crls"),
        ("targets: {}\nextra: 1", "want a mapping with targets and crls"),
        ("targets: [", "not valid YAML"),
    ],
)
def test_bad_expected_files(text, message):
    with pytest.raises(BadInputError, match=message):
        checkscan.load_expected(text, "x")


def test_report_that_isnt_a_scan():
    with pytest.raises(BadInputError, match="not a tlslab scan report"):
        checkscan.report_codes({"targets": [{"host": "a"}]}, "r.json")


def test_cli_check_scan(tmp_path, capsys):
    report = tmp_path / "scan.json"
    expected = tmp_path / "expected.yaml"
    expected.write_text(EXPECTED)
    report.write_text(json.dumps(report_for(yaml.safe_load(EXPECTED))))
    assert cli.main(["lab", "check-scan", str(report), str(expected)]) == EXIT_OK
    assert "check-scan: 13/13 match" in capsys.readouterr().out

    doc = report_for(yaml.safe_load(EXPECTED))
    doc["targets"][0]["findings"].append(
        {"code": "LONG_VALIDITY", "severity": "low", "message": "m"}
    )
    report.write_text(json.dumps(doc))
    assert cli.main(["lab", "check-scan", str(report), str(expected)]) == EXIT_FAILED
    out = capsys.readouterr().out
    assert "FAIL  good.ext.test: got LONG_VALIDITY, want none (extra LONG_VALIDITY)" in out

    report.write_text("{not json")
    assert cli.main(["lab", "check-scan", str(report), str(expected)]) == EXIT_BAD_INPUT
    assert (
        cli.main(["lab", "check-scan", str(tmp_path / "nope.json"), str(expected)])
        == EXIT_BAD_INPUT
    )


# ---- scan_expect in scenarios (B04) ----------------------------------------------

STALE = {
    "targets": [{"key": "good.ext.test", "findings": []}],
    "crls": [
        {
            "url": "http://pki.ext.test/pub-issuing.crl",
            "findings": [
                {"code": "CRL_STALE", "severity": "critical", "message": "nextUpdate passed"}
            ],
        }
    ],
}
WANT = {"crl": "http://pki.ext.test/pub-issuing.crl", "code": "CRL_STALE", "severity": "critical"}


def test_scan_expect_passes():
    assert (
        runner.scan_check(json.dumps(STALE), WANT)
        == "scan http://pki.ext.test/pub-issuing.crl: CRL_STALE (critical)"
    )


@pytest.mark.parametrize(
    ("want", "message"),
    [
        ({**WANT, "severity": "high"}, "want CRL_STALE (high)"),
        ({**WANT, "code": "CRL_BAD_SIGNATURE"}, "has CRL_STALE (critical), want CRL_BAD_SIGNATURE"),
        (
            {**WANT, "crl": "http://pki.ext.test/pub-root.crl"},
            "has no http://pki.ext.test/pub-root.crl",
        ),
        (
            {"target": "good.ext.test", "code": "REVOKED"},
            "good.ext.test has no findings, want REVOKED",
        ),
    ],
)
def test_scan_expect_fails(want, message):
    with pytest.raises(runner.StepFailed, match=re.escape(message)):
        runner.scan_check(json.dumps(STALE), want)


def test_scan_expect_needs_a_report():
    with pytest.raises(runner.StepFailed, match="not a scan report"):
        runner.scan_check("scan: good.ext.test: ok", WANT)


def test_b04_carries_the_scan_check():
    suite = load_suite((REPO / "verify/scenarios.yaml").read_text())
    b04 = next(s for s in suite.scenarios if s.id == "B04")
    step = next(s for s in b04.steps if s.scan_expect)
    assert step.node == "noc" and step.scan_expect == WANT


@pytest.mark.parametrize(
    ("scan_expect", "message"),
    [
        ({"code": "CRL_STALE"}, "exactly one of crl or target"),
        ({"crl": "u", "target": "t", "code": "CRL_STALE"}, "exactly one of crl or target"),
        ({"crl": "u", "code": "STALE"}, "unknown finding code"),
        ({"crl": "u", "code": "CRL_STALE", "severity": "urgent"}, "want one of"),
    ],
)
def test_scan_expect_schema(scan_expect, message):
    doc = {
        "scenarios": [
            {
                "id": "B99",
                "title": "t",
                "group": "break",
                "modes": ["explicit"],
                "steps": [
                    {"node": {"name": "noc", "cmd": "tlslab scan"}, "scan_expect": scan_expect}
                ],
            }
        ]
    }
    with pytest.raises(BadInputError, match=message):
        load_suite(yaml.safe_dump(doc))


class Lab:
    def __init__(self, rc, out):
        self.rc, self.out = rc, out

    def exec(self, node, argv):
        return ExecResult(self.rc, self.out, "scan: good.ext.test: ok")


@pytest.mark.parametrize(("rc", "ok"), [(0, True), (1, True), (2, False)])
def test_node_step_accepts_a_scan_with_findings(rc, ok):
    suite = load_suite((REPO / "verify/scenarios.yaml").read_text())
    b04 = next(s for s in suite.scenarios if s.id == "B04")
    step = next(s for s in b04.steps if s.scan_expect)
    fake = Lab(rc, json.dumps(STALE))
    run = runner._Run(runner.Lab(fake.exec, None, None), "explicit", "p:1")
    if ok:
        runner.run_step(run, step)
        assert "CRL_STALE" in run.observed
    else:
        with pytest.raises(runner.StepFailed, match="exited 2"):
            runner.run_step(run, step)
