"""Pure leaf and chain checks, every finding code in both directions."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from tlslab.durations import parse_duration
from tlslab.scan import checks
from tlslab.scan.models import Finding, Target

NOW = datetime.now(UTC).replace(microsecond=0)  # certs keep whole seconds
SHA1 = x509.load_pem_x509_certificate((Path(__file__).parent / "fixtures/sha1.crt").read_bytes())


def target(host="www.scan.test", warn="30d", critical="7d", max_validity="200d"):
    return Target(
        host, 443, (), parse_duration(warn), parse_duration(critical), parse_duration(max_validity)
    )


def codes(findings: list[Finding]) -> dict[str, str]:
    return {f.code: f.severity for f in findings}


@pytest.mark.parametrize(
    ("pattern", "host", "ok"),
    [
        ("*.a.test", "b.a.test", True),
        ("*.a.test", "a.test", False),
        ("*.a.test", "c.b.a.test", False),
        ("*.A.Test", "B.a.TEST", True),
        ("www.a.test", "www.a.test.", True),
        ("www.a.test", "ww.a.test", False),
        ("*.test", "a.test", False),
        ("b*.a.test", "bb.a.test", False),
        ("*.*.a.test", "c.b.a.test", False),
    ],
)
def test_hostname_wildcard_rules(pattern, host, ok):
    assert checks.hostname_matches(pattern, host) is ok


def test_clean_leaf_has_no_findings(scan_pki):
    leaf, _ = scan_pki.leaf()
    assert checks.leaf_findings(leaf, target(), NOW) == []


def test_expired(scan_pki):
    leaf, _ = scan_pki.leaf(not_before=NOW - timedelta(days=100), not_after=NOW - timedelta(days=2))
    found = checks.leaf_findings(leaf, target(), NOW)
    assert codes(found) == {"CERT_EXPIRED": "critical"}
    assert "expired 2d ago" in found[0].message


def test_not_yet_valid(scan_pki):
    leaf, _ = scan_pki.leaf(not_before=NOW + timedelta(hours=3), not_after=NOW + timedelta(days=30))
    assert codes(checks.leaf_findings(leaf, target(), NOW)) == {"CERT_NOT_YET_VALID": "critical"}


@pytest.mark.parametrize(
    ("left", "severity"),
    [(timedelta(days=20), "medium"), (timedelta(days=3), "high"), (timedelta(days=45), None)],
)
def test_expiring_thresholds(scan_pki, left, severity):
    leaf, _ = scan_pki.leaf(not_after=NOW + left)
    want = {"CERT_EXPIRING": severity} if severity else {}
    assert codes(checks.leaf_findings(leaf, target(), NOW)) == want


def test_short_lived_thresholds(scan_pki):
    leaf, _ = scan_pki.leaf(
        not_before=NOW - timedelta(minutes=4), not_after=NOW + timedelta(seconds=50)
    )
    found = checks.leaf_findings(leaf, target(warn="1m", critical="30s", max_validity="1d"), NOW)
    assert codes(found) == {"CERT_EXPIRING": "medium"}
    assert found[0].message == "expires in 50s"


def test_hostname_mismatch(scan_pki):
    leaf, _ = scan_pki.leaf(sans=["other.scan.test"])
    found = checks.leaf_findings(leaf, target(), NOW)
    assert codes(found) == {"HOSTNAME_MISMATCH": "critical"}
    assert "(other.scan.test)" in found[0].message


def test_wildcard_san_matches(scan_pki):
    leaf, _ = scan_pki.leaf(sans=["*.scan.test"])
    assert checks.leaf_findings(leaf, target(), NOW) == []


def test_no_cn_fallback(scan_pki):
    leaf, _ = scan_pki.leaf(sans=[])  # CN is www.scan.test, but there's no SAN
    assert codes(checks.leaf_findings(leaf, target(), NOW)) == {
        "NO_SAN": "high",
        "HOSTNAME_MISMATCH": "critical",
    }


def test_ip_target_matches_ip_san(certs):
    import ipaddress

    ext = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("192.0.2.7"))])
    leaf, _ = certs.make("ip", extensions=(ext,))
    assert checks.matches_host(leaf, "192.0.2.7")
    assert not checks.matches_host(leaf, "192.0.2.8")


def test_self_signed(certs):
    leaf, _ = certs.make("www.scan.test", sans=["www.scan.test"])
    assert "SELF_SIGNED" in codes(checks.leaf_findings(leaf, target(), NOW))


def test_same_name_but_other_signer_is_not_self_signed(certs):
    impostor = certs.make("www.scan.test", ca=True)
    leaf, _ = certs.make("www.scan.test", sans=["www.scan.test"], issuer=impostor)
    assert leaf.issuer == leaf.subject
    assert not checks.is_self_signed(leaf)


def test_long_validity(scan_pki):
    leaf, _ = scan_pki.leaf(not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=397))
    found = checks.leaf_findings(leaf, target(), NOW)
    assert codes(found) == {"LONG_VALIDITY": "low"}
    assert "valid for 398d, over 200d" in found[0].message


def test_just_over_the_limit_says_by_how_much(scan_pki):
    # step-ca's own TLS cert: 24h, backdated a minute.
    leaf, _ = scan_pki.leaf(
        not_before=NOW - timedelta(minutes=1), not_after=NOW + timedelta(hours=24)
    )
    found = checks.leaf_findings(leaf, target(warn="1m", critical="30s", max_validity="1d"), NOW)
    assert [f.message for f in found] == ["valid for 1d1m, over 1d"]


def test_validity_at_the_limit_is_fine(scan_pki):
    leaf, _ = scan_pki.leaf(
        not_before=NOW - timedelta(days=100), not_after=NOW + timedelta(days=100)
    )
    assert checks.leaf_findings(leaf, target(), NOW) == []


@pytest.mark.parametrize(
    ("key", "desc", "weak"),
    [
        (lambda: rsa.generate_private_key(65537, 1024), "RSA 1024", True),
        (lambda: rsa.generate_private_key(65537, 2048), "RSA 2048", False),
        (lambda: ec.generate_private_key(ec.SECP224R1()), "EC P-224", True),
        (lambda: ec.generate_private_key(ec.SECP384R1()), "EC P-384", False),
    ],
)
def test_key_strength(scan_pki, key, desc, weak):
    leaf, _ = scan_pki.leaf(key=key())
    assert checks.key_description(leaf) == (desc, weak)
    found = codes(checks.chain_findings([leaf, scan_pki.inter[0]]))
    assert ("WEAK_KEY" in found) is weak


def test_weak_key_on_an_intermediate(certs, scan_pki):
    weak_inter = certs.make(
        "Weak Issuing CA", issuer=scan_pki.root, ca=True, key=rsa.generate_private_key(65537, 1024)
    )
    leaf, _ = scan_pki.leaf(issuer=weak_inter)
    found = checks.chain_findings([leaf, weak_inter[0]])
    assert codes(found) == {"WEAK_KEY": "high"} and "Weak Issuing CA (RSA 1024)" in found[0].message


def test_sha1_signature_from_openssl():
    assert checks.weak_signature(SHA1)
    assert checks.is_self_signed(SHA1)  # verify_directly_issued_by would refuse SHA-1
    found = checks.chain_findings([SHA1])
    assert codes(found) == {"WEAK_SIGNATURE": "high"}
    assert "sha1WithRSAEncryption" in found[0].message


def test_sha256_signature_is_fine(scan_pki):
    leaf, _ = scan_pki.leaf()
    assert not checks.weak_signature(leaf)
    assert checks.chain_findings([leaf, scan_pki.inter[0], scan_pki.root[0]]) == []


def test_root_self_signature_is_not_judged():
    # A SHA-1 self-signed cert past the leaf is a root: nobody checks its signature.
    found = checks.chain_findings([SHA1, SHA1])
    assert [f.code for f in found] == ["WEAK_SIGNATURE"]
    assert found[0].message.count("sha1.example.test") == 1


def test_finding_rejects_unknown_codes_and_severities():
    with pytest.raises(ValueError):
        Finding("NOPE", "x")
    with pytest.raises(ValueError):
        Finding("REVOKED", "x", "urgent")
    assert Finding("CRL_STALE", "x", "medium").severity == "medium"
