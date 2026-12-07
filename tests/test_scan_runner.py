"""The scanner end to end over a fake network, and the `tlslab scan` command."""

import json
import ssl
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from conftest import CRL_URL, INTER_URL, OCSP_URL
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as xocsp

from tlslab import cli
from tlslab.errors import (
    EXIT_BAD_INPUT,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_RUNTIME,
    BadInputError,
    TlslabError,
)
from tlslab.scan import fetch, runner
from tlslab.scan.inventory import load_inventory
from tlslab.validator import ocsp

NOW = datetime.now(UTC).replace(microsecond=0)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def lab(scan_pki):
    """Servers by host, HTTP by URL, OCSP answers signed per request by the issuing CA."""
    good, _ = scan_pki.leaf("good.scan.test")
    revoked, _ = scan_pki.leaf("revoked.scan.test")
    incomplete, _ = scan_pki.leaf("incomplete.scan.test")
    inter, root = scan_pki.inter[0], scan_pki.root[0]
    revoked_serials = {revoked.serial_number}
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(inter.subject)
        .last_update(NOW - timedelta(hours=1))
        .next_update(NOW + timedelta(days=7))
        .add_extension(x509.CRLNumber(7), critical=False)
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked.serial_number)
            .revocation_date(NOW)
            .build()
        )
        .sign(scan_pki.inter[1], hashes.SHA256())
    )
    servers = {
        ("good.scan.test", 443): [der(good), der(inter)],
        ("revoked.scan.test", 443): [der(revoked), der(inter)],
        ("incomplete.scan.test", 443): [der(incomplete)],
    }
    http = {INTER_URL: der(inter), CRL_URL: crl.public_bytes(serialization.Encoding.DER)}

    def tls(host, port, timeout):
        if (host, port) not in servers:
            raise ConnectionRefusedError(111, "Connection refused")
        return servers[(host, port)], "TLSv1.3"

    def get(url, timeout):
        return http[url]

    def post(url, body, timeout):
        assert url == OCSP_URL
        req = xocsp.load_der_ocsp_request(body)
        leaf = next(c for c in (good, revoked, incomplete) if c.serial_number == req.serial_number)
        status = (
            xocsp.OCSPCertStatus.REVOKED
            if leaf.serial_number in revoked_serials
            else xocsp.OCSPCertStatus.GOOD
        )
        return (
            xocsp.OCSPResponseBuilder()
            .add_response(
                cert=leaf,
                issuer=inter,
                algorithm=hashes.SHA1(),
                cert_status=status,
                this_update=NOW,
                next_update=NOW + timedelta(hours=1),
                revocation_time=NOW if status == xocsp.OCSPCertStatus.REVOKED else None,
                revocation_reason=None,
            )
            .responder_id(xocsp.OCSPResponderEncoding.HASH, inter)
            .sign(scan_pki.inter[1], hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )

    net = runner.Net(tls=tls, get=get, post=post, clock=lambda: NOW)
    return {"net": net, "root": root, "inter": inter, "servers": servers, "http": http}


def inventory_text(tmp_path, lab, fetch_aia=True, targets=None):
    (tmp_path / "root.crt").write_bytes(pem(lab["root"]))
    (tmp_path / "inter.crt").write_bytes(pem(lab["inter"]))
    return yaml.safe_dump(
        {
            "trust": {"anchors": [str(tmp_path / "root.crt")], "fetch_aia": fetch_aia},
            "targets": targets
            or [
                {"host": h}
                for h in (
                    "good.scan.test",
                    "revoked.scan.test",
                    "incomplete.scan.test",
                    "down.scan.test",
                )
            ],
            "crls": [
                {
                    "url": CRL_URL,
                    "issuer": str(tmp_path / "inter.crt"),
                    "warn_before": "2d",
                    "critical_before": "12h",
                }
            ],
        }
    )


def scan(tmp_path, lab, **kw):
    inv = load_inventory(inventory_text(tmp_path, lab, **kw))
    result = runner.scan(inv, runner.load_trust(inv), lab["net"])
    return {r.target.key: r for r in result.targets}, result


def codes(r):
    return sorted(f.code for f in r.findings)


def test_end_to_end_findings(tmp_path, lab):
    by_key, result = scan(tmp_path, lab)
    assert codes(by_key["good.scan.test"]) == []
    assert codes(by_key["revoked.scan.test"]) == ["REVOKED"]
    assert codes(by_key["incomplete.scan.test"]) == ["INCOMPLETE_CHAIN"]
    assert codes(by_key["down.scan.test"]) == ["UNREACHABLE"]
    assert by_key["down.scan.test"].findings[0].message == "down.scan.test: connection_refused"
    assert result.crls[0].findings == [] and result.crls[0].number == 7


def test_good_target_details(tmp_path, lab):
    good = scan(tmp_path, lab)[0]["good.scan.test"]
    assert good.reachable and good.tls_version == "TLSv1.3"
    assert good.leaf["subject"] == "CN=good.scan.test" and good.leaf["key"] == "EC P-256"
    assert good.chain["path"] == ["CN=good.scan.test", "CN=Scan Issuing CA", "CN=Scan Root CA"]
    assert good.revocation == {"ocsp": "good", "crl": "good", "detail": None}


def test_without_aia_the_incomplete_chain_is_untrusted(tmp_path, lab):
    by_key, _ = scan(tmp_path, lab, fetch_aia=False)
    assert codes(by_key["incomplete.scan.test"]) == ["UNTRUSTED_CHAIN"]
    assert by_key["incomplete.scan.test"].revocation is None


def openssl_error(reason):
    exc = ssl.SSLError(1, f"[SSL: {reason}] alert")
    exc.reason = reason  # what OpenSSL sets on the errors it raises
    return exc


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ([], "the server sent no certificate"),
        ([b"\x30\x03junk"], "won't parse"),
        (openssl_error("TLSV1_ALERT_INTERNAL_ERROR"), "odd.scan.test: internal_error"),
        (ssl.SSLError(1, "made by hand"), "SSLError"),
        (TimeoutError("timed out"), "timeout"),
    ],
)
def test_unreachable_variants(tmp_path, lab, answer, message):
    def tls(host, port, timeout):
        if isinstance(answer, Exception):
            raise answer
        return answer, "TLSv1.3"

    lab["net"].tls = tls
    by_key, _ = scan(tmp_path, lab, targets=[{"host": "odd.scan.test"}])
    r = by_key["odd.scan.test"]
    assert codes(r) == ["UNREACHABLE"] and message in r.findings[0].message and not r.reachable


def test_load_trust_errors(tmp_path, lab):
    inv = load_inventory(inventory_text(tmp_path, lab))
    (tmp_path / "root.crt").write_text("not a cert")
    with pytest.raises(BadInputError, match="not a PEM or DER"):
        runner.load_trust(inv)
    (tmp_path / "root.crt").unlink()
    with pytest.raises(BadInputError, match="cannot read"):
        runner.load_trust(inv)


# ---- tlslab scan -------------------------------------------------------------------


@pytest.fixture
def cli_lab(tmp_path, lab, monkeypatch):
    path = tmp_path / "inventory.yaml"
    path.write_text(inventory_text(tmp_path, lab, targets=[{"host": "good.scan.test"}]))
    net = lab["net"]
    monkeypatch.setattr(fetch, "tls_chain", net.tls)
    monkeypatch.setattr(fetch, "http_get", net.get)
    monkeypatch.setattr(ocsp, "http_fetch", net.post)
    # The network is fake, and CI runs these on 3.12 too, which lacks get_unverified_chain.
    monkeypatch.setattr(fetch, "require_unverified_chain", lambda: None)
    return path


def test_cli_scan_writes_all_formats(cli_lab, tmp_path, capsys):
    out = tmp_path / "reports"
    assert cli.main(["scan", "--inventory", str(cli_lab), "--out-dir", str(out)]) == EXIT_OK
    assert sorted(p.name for p in out.iterdir()) == ["scan.html", "scan.json", "scan.md"]
    doc = json.loads((out / "scan.json").read_text())
    assert doc["summary"]["exit_code"] == 0 and doc["targets"][0]["key"] == "good.scan.test"
    captured = capsys.readouterr()
    assert "wrote scan.json, scan.md, scan.html" in captured.out
    assert "scan: good.scan.test: ok" in captured.err


def test_cli_scan_prints_json_without_out_dir(cli_lab, capsys):
    assert cli.main(["scan", "--inventory", str(cli_lab)]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["summary"]["targets"] == 1


def test_cli_scan_fail_on(cli_lab, lab, capsys):
    lab["servers"][("good.scan.test", 443)] = lab["servers"][("good.scan.test", 443)][
        :1
    ]  # incomplete: medium
    assert cli.main(["scan", "--inventory", str(cli_lab)]) == EXIT_FAILED
    assert cli.main(["scan", "--inventory", str(cli_lab), "--fail-on", "high"]) == EXIT_OK


@pytest.mark.parametrize(
    ("extra", "message"),
    [(["--format", "json,md"], "needs --out-dir"), (["--format", "pdf"], "unknown format")],
)
def test_cli_scan_bad_arguments(cli_lab, capsys, extra, message):
    assert cli.main(["scan", "--inventory", str(cli_lab), *extra]) == EXIT_BAD_INPUT
    assert message in capsys.readouterr().err


def test_cli_scan_needs_python_313(cli_lab, monkeypatch, capsys):
    def old_python():
        raise TlslabError("the scanner needs Python 3.13 or newer")

    monkeypatch.setattr(fetch, "require_unverified_chain", old_python)
    assert cli.main(["scan", "--inventory", str(cli_lab)]) == EXIT_RUNTIME
    assert "3.13" in capsys.readouterr().err


def test_http_get_refuses_other_schemes():
    with pytest.raises(ValueError, match="only http"):
        fetch.http_get("file:///etc/passwd", 1)
