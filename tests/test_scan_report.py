"""Reports from a fixed fake run: golden JSON and Markdown, HTML escaping, exit codes."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tlslab.scan import report
from tlslab.scan.models import CrlResult, CrlSpec, Finding, Target, TargetResult
from tlslab.scan.runner import ScanResult

GOLDEN = Path(__file__).parent / "golden"
DAY = timedelta(days=1)


def target(host, port=443, tags=("external",)):
    return Target(host, port, tags, 30 * DAY, 7 * DAY, 200 * DAY)


def leaf(host, issuer="O=Lab Public Trust,CN=Lab Public Issuing CA 1"):
    return {
        "subject": f"O=Lab Web,CN={host}",
        "issuer": issuer,
        "serial": "0x1006",
        "not_before": "2026-12-07T04:00:44Z",
        "not_after": "2027-03-07T04:00:44Z",
        "sans": [host],
        "key": "EC P-256",
        "signature": "ecdsa-with-SHA256",
        "spki_sha256": "0" * 64,
    }


def fixed_run() -> ScanResult:
    path = ["CN=revoked.ext.test", "CN=Lab Public Issuing CA 1", "CN=Lab Public Root CA"]
    return ScanResult(
        generated_at=datetime(2026, 12, 7, 12, 0, tzinfo=UTC),
        targets=[
            TargetResult(
                target("good.ext.test"),
                True,
                "TLSv1.3",
                leaf("good.ext.test"),
                {"presented": 2, "trusted": True, "completed_via": None, "path": path},
                {"ocsp": "good", "crl": "good", "detail": None},
            ),
            TargetResult(
                target("revoked.ext.test"),
                True,
                "TLSv1.3",
                leaf("revoked.ext.test"),
                {"presented": 2, "trusted": True, "completed_via": None, "path": path},
                {"ocsp": "revoked", "crl": "revoked", "detail": "keyCompromise"},
                [Finding("REVOKED", "OCSP and CRL both report revoked (keyCompromise)")],
            ),
            TargetResult(
                target("incomplete.ext.test"),
                True,
                "TLSv1.3",
                leaf("incomplete.ext.test"),
                {"presented": 1, "trusted": True, "completed_via": "aia", "path": path},
                {"ocsp": "good", "crl": "good", "detail": None},
                [
                    Finding(
                        "INCOMPLETE_CHAIN",
                        "the server sent 1 cert(s); the path only builds with an AIA fetch",
                    )
                ],
            ),
            TargetResult(
                target("ca.corp.test", 9000, ("internal",)),
                findings=[Finding("UNREACHABLE", "ca.corp.test:9000: timeout")],
            ),
        ],
        crls=[
            CrlResult(
                CrlSpec(
                    "http://pki.ext.test/pub-issuing.crl",
                    "/lab/pki/pub-issuing.crt",
                    2 * DAY,
                    DAY / 2,
                ),
                4099,
                "2026-12-07T04:00:44Z",
                "2026-12-07T10:00:44Z",
                1,
                [Finding("CRL_STALE", "nextUpdate passed 2.0h ago, clients will fail closed")],
            )
        ],
    )


def test_golden_json():
    doc = report.document(fixed_run(), "/lab/noc/inventory.yaml")
    assert report.to_json(doc) == (GOLDEN / "scan.json").read_text()


def test_golden_markdown():
    doc = report.document(fixed_run(), "/lab/noc/inventory.yaml")
    assert report.to_markdown(doc) == (GOLDEN / "scan.md").read_text()


def test_summary_counts_and_order():
    doc = report.document(fixed_run(), "inv.yaml")
    assert doc["summary"] == {
        "targets": 4,
        "crls": 1,
        "findings": {"critical": 2, "high": 1, "medium": 1, "low": 0},
        "fail_on": "low",
        "exit_code": 1,
    }
    assert [t["key"] for t in doc["targets"]][-1] == "ca.corp.test:9000"


@pytest.mark.parametrize(
    ("fail_on", "code"),
    [("low", 1), ("medium", 1), ("high", 1), ("critical", 1)],
)
def test_exit_codes_with_findings(fail_on, code):
    assert report.document(fixed_run(), "inv.yaml", fail_on)["summary"]["exit_code"] == code


def test_fail_on_threshold():
    run = fixed_run()
    run.targets = run.targets[2:3]  # INCOMPLETE_CHAIN (medium) only
    run.crls = []
    assert report.document(run, "i", "medium")["summary"]["exit_code"] == 1
    assert report.document(run, "i", "high")["summary"]["exit_code"] == 0
    run.targets = []
    assert report.document(run, "i", "low")["summary"]["exit_code"] == 0


def test_findings_sorted_worst_first():
    run = fixed_run()
    run.targets[0].findings = [
        Finding("LONG_VALIDITY", "x"),
        Finding("CERT_EXPIRED", "y"),
        Finding("NO_SAN", "z"),
    ]
    codes = [f["code"] for f in report.document(run, "i")["targets"][0]["findings"]]
    assert codes == ["CERT_EXPIRED", "NO_SAN", "LONG_VALIDITY"]


def test_html_escapes_certificate_fields():
    run = fixed_run()
    run.targets[0].leaf["issuer"] = "CN=<script>alert(1)</script>"
    run.targets[0].findings = [
        Finding("HOSTNAME_MISMATCH", "<img src=x onerror=alert(1)> is not in the SANs")
    ]
    html = report.to_html(report.document(run, "i"))
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "<img" not in html
    assert html.startswith("<!DOCTYPE html>") and "http://" not in html.split("<style>")[0]


def test_html_shows_every_finding():
    html = report.to_html(report.document(fixed_run(), "i"))
    for code in ("REVOKED", "INCOMPLETE_CHAIN", "UNREACHABLE", "CRL_STALE"):
        assert code in html
    assert "ca.corp.test:9000" in html and "via aia" in html


def test_markdown_escapes_pipes():
    run = fixed_run()
    run.targets[0].leaf["issuer"] = "CN=a|b"
    assert "CN=a\\|b" in report.to_markdown(report.document(run, "i"))


@pytest.mark.parametrize(
    ("text", "want"),
    [(None, ["json", "md", "html"]), ("json", ["json"]), ("md, json,md", ["md", "json"])],
)
def test_parse_formats(text, want):
    assert report.parse_formats(text) == want


@pytest.mark.parametrize("text", ["pdf", "json,xml", ","])
def test_parse_formats_rejects(text):
    with pytest.raises(ValueError):
        report.parse_formats(text)


def test_json_round_trips():
    doc = report.document(fixed_run(), "i")
    assert json.loads(report.to_json(doc)) == doc
