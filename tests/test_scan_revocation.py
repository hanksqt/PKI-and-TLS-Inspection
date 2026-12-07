"""OCSP and CRL mapping with injected fetchers, and the inventory CRL thresholds."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import CRL_URL, OCSP_URL, cdp_ext
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as xocsp

from tlslab.durations import parse_duration
from tlslab.scan import revocation
from tlslab.scan.models import CrlSpec

NOW = datetime.now(UTC).replace(microsecond=0)


def make_crl(
    issuer, revoked=(), next_update=timedelta(days=7), last_update=None, number=4099, reason=None
):
    cert, key = issuer
    b = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(last_update or NOW - timedelta(hours=1))
        .next_update(NOW + next_update)
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for serial in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - timedelta(hours=2))
        )
        if reason:
            entry = entry.add_extension(x509.CRLReason(reason), critical=False)
        b = b.add_revoked_certificate(entry.build())
    return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def ocsp_answer(leaf, issuer, status):
    cert, key = issuer
    revoked = status == xocsp.OCSPCertStatus.REVOKED
    return (
        xocsp.OCSPResponseBuilder()
        .add_response(
            cert=leaf,
            issuer=cert,
            algorithm=hashes.SHA1(),
            cert_status=status,
            this_update=NOW - timedelta(minutes=1),
            next_update=NOW + timedelta(hours=1),
            revocation_time=NOW - timedelta(hours=1) if revoked else None,
            revocation_reason=x509.ReasonFlags.key_compromise if revoked else None,
        )
        .responder_id(xocsp.OCSPResponderEncoding.HASH, cert)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def run(leaf, scan_pki, crl=None, ocsp=None, use_ocsp=True, use_crl=True):
    calls = {"get": [], "post": []}

    def get(url):
        calls["get"].append(url)
        if isinstance(crl, Exception):
            raise crl
        return crl

    def post(url, body, timeout):
        calls["post"].append(url)
        if isinstance(ocsp, Exception):
            raise ocsp
        return ocsp

    summary, findings = revocation.revocation(
        leaf,
        scan_pki.inter[0],
        use_ocsp=use_ocsp,
        use_crl=use_crl,
        get=get,
        post=post,
        now=NOW,
        timeout=2,
        cache={},
    )
    return summary, {f.code: f for f in findings}, calls


GOOD, REVOKED, UNKNOWN = (
    xocsp.OCSPCertStatus.GOOD,
    xocsp.OCSPCertStatus.REVOKED,
    xocsp.OCSPCertStatus.UNKNOWN,
)


def test_both_good(scan_pki):
    leaf, _ = scan_pki.leaf()
    summary, found, calls = run(
        leaf, scan_pki, make_crl(scan_pki.inter), ocsp_answer(leaf, scan_pki.inter, GOOD)
    )
    assert summary == {"ocsp": "good", "crl": "good", "detail": None} and found == {}
    assert calls == {"get": [CRL_URL], "post": [OCSP_URL]}


def test_both_revoked(scan_pki):
    leaf, _ = scan_pki.leaf()
    crl = make_crl(scan_pki.inter, [leaf.serial_number], reason=x509.ReasonFlags.key_compromise)
    summary, found, _ = run(leaf, scan_pki, crl, ocsp_answer(leaf, scan_pki.inter, REVOKED))
    assert summary == {"ocsp": "revoked", "crl": "revoked", "detail": "keyCompromise"}
    assert found["REVOKED"].message == "OCSP and CRL both report revoked (keyCompromise)"
    assert found["REVOKED"].severity == "critical"


def test_crl_alone_revoked_without_reason(scan_pki):
    leaf, _ = scan_pki.leaf()
    _, found, _ = run(
        leaf,
        scan_pki,
        make_crl(scan_pki.inter, [leaf.serial_number]),
        ocsp_answer(leaf, scan_pki.inter, GOOD),
    )
    assert found["REVOKED"].message == "CRL reports revoked (unspecified)"


def test_ocsp_alone_revoked(scan_pki):
    leaf, _ = scan_pki.leaf()
    _, found, _ = run(
        leaf, scan_pki, make_crl(scan_pki.inter), ocsp_answer(leaf, scan_pki.inter, REVOKED)
    )
    assert found["REVOKED"].message == "OCSP reports revoked (keyCompromise)"


def test_one_good_answer_is_enough(scan_pki):
    leaf, _ = scan_pki.leaf()
    summary, found, _ = run(
        leaf, scan_pki, OSError("refused"), ocsp_answer(leaf, scan_pki.inter, GOOD)
    )
    assert summary["crl"] == "unknown" and found == {}


def test_no_answer_at_all_is_revocation_unknown(scan_pki):
    leaf, _ = scan_pki.leaf()
    summary, found, _ = run(leaf, scan_pki, TimeoutError("timed out"), TimeoutError("timed out"))
    assert (summary["ocsp"], summary["crl"]) == ("unknown", "unknown")
    f = found["REVOCATION_UNKNOWN"]
    assert (
        f.severity == "medium"
        and "OCSP: responder unreachable" in f.message
        and "CRL:" in f.message
    )


def test_ocsp_unknown_status_and_no_crl_pointer(scan_pki):
    leaf, _ = scan_pki.leaf(crl=None)
    summary, found, calls = run(leaf, scan_pki, None, ocsp_answer(leaf, scan_pki.inter, UNKNOWN))
    assert summary["crl"] == "none" and calls["get"] == []
    assert "REVOCATION_UNKNOWN" in found


def test_no_pointers_means_no_finding(scan_pki):
    leaf, _ = scan_pki.leaf(ocsp=None, crl=None)
    summary, found, calls = run(leaf, scan_pki)
    assert summary == {"ocsp": "none", "crl": "none", "detail": None} and found == {}
    assert calls == {"get": [], "post": []}


def test_checks_turned_off(scan_pki):
    leaf, _ = scan_pki.leaf()
    summary, found, calls = run(leaf, scan_pki, use_ocsp=False, use_crl=False)
    assert (
        (summary["ocsp"], summary["crl"]) == ("off", "off")
        and found == {}
        and calls == {"get": [], "post": []}
    )


def test_crl_from_the_wrong_issuer_is_not_trusted(certs, scan_pki):
    impostor = certs.make("Scan Issuing CA", ca=True)  # same name, other key
    leaf, _ = scan_pki.leaf()
    status = revocation.crl_status(
        leaf, scan_pki.inter[0], lambda url: make_crl(impostor, [leaf.serial_number]), NOW, {}
    )
    assert status.state == "unknown" and "signature does not verify" in status.detail


def test_stale_crl_cannot_vouch(scan_pki):
    leaf, _ = scan_pki.leaf()
    crl = make_crl(
        scan_pki.inter, next_update=-timedelta(hours=1), last_update=NOW - timedelta(days=8)
    )
    status = revocation.crl_status(leaf, scan_pki.inter[0], lambda url: crl, NOW, {})
    assert status.state == "unknown" and "stale" in status.detail


def test_crl_cache_is_per_url(scan_pki):
    calls = []
    crl = make_crl(scan_pki.inter)

    def get(url):
        calls.append(url)
        return crl

    cache = {}
    for host in ("a.scan.test", "b.scan.test"):
        leaf, _ = scan_pki.leaf(host)
        assert revocation.crl_status(leaf, scan_pki.inter[0], get, NOW, cache).state == "good"
    assert calls == [CRL_URL]


def test_pem_crl_is_accepted(scan_pki):
    leaf, _ = scan_pki.leaf()
    pem = x509.load_der_x509_crl(make_crl(scan_pki.inter)).public_bytes(serialization.Encoding.PEM)
    assert revocation.crl_status(leaf, scan_pki.inter[0], lambda url: pem, NOW, {}).state == "good"


# ---- CRLs listed in the inventory -------------------------------------------------


def spec(warn="2d", critical="12h"):
    return CrlSpec(CRL_URL, "/lab/pki/inter.crt", parse_duration(warn), parse_duration(critical))


@pytest.mark.parametrize(
    ("left", "severity"),
    [
        (timedelta(days=7), None),
        (timedelta(days=1), "medium"),
        (timedelta(hours=6), "high"),
        (-timedelta(hours=1), "critical"),
    ],
)
def test_crl_staleness_thresholds(scan_pki, left, severity):
    data = make_crl(scan_pki.inter, [5, 6], next_update=left, last_update=NOW - timedelta(days=8))
    r = revocation.check_crl(spec(), scan_pki.inter[0], lambda url: data, NOW)
    assert [(f.code, f.severity) for f in r.findings] == (
        [("CRL_STALE", severity)] if severity else []
    )
    assert (r.number, r.revoked_count) == (4099, 2)
    assert r.next_update == f"{NOW + left:%Y-%m-%dT%H:%M:%SZ}"


def test_crl_bad_signature(certs, scan_pki):
    impostor = certs.make("Scan Issuing CA", ca=True)
    r = revocation.check_crl(spec(), scan_pki.inter[0], lambda url: make_crl(impostor), NOW)
    assert [(f.code, f.severity) for f in r.findings] == [("CRL_BAD_SIGNATURE", "critical")]


@pytest.mark.parametrize("answer", [OSError("Connection refused"), b"<html>not a crl</html>"])
def test_crl_unreachable(scan_pki, answer):
    def get(url):
        if isinstance(answer, Exception):
            raise answer
        return answer

    r = revocation.check_crl(spec(), scan_pki.inter[0], get, NOW)
    assert [(f.code, f.severity) for f in r.findings] == [("CRL_UNREACHABLE", "high")]
    assert r.number is None


def test_crl_urls_only_http(certs, scan_pki):
    leaf, _ = certs.make(
        "x.scan.test",
        sans=["x.scan.test"],
        issuer=scan_pki.inter,
        extensions=(cdp_ext("ldap://dir/crl"),),
    )
    assert revocation.crl_urls(leaf) == []
