"""Chain classification: complete, incomplete via AIA, incomplete via the store, untrusted."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import INTER_URL, aia_ext
from cryptography.hazmat.primitives import serialization

from tlslab.scan import chain


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


class Getter:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url):
        self.calls.append(url)
        answer = self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_complete_chain(scan_pki):
    leaf, _ = scan_pki.leaf()
    r = chain.classify(leaf, [scan_pki.inter[0]], [scan_pki.root[0]])
    assert (r.trusted, r.completed_via, r.findings) == (True, None, [])
    assert r.summary() == {
        "presented": 2,
        "trusted": True,
        "completed_via": None,
        "path": ["CN=www.scan.test", "CN=Scan Issuing CA", "CN=Scan Root CA"],
    }


def test_incomplete_completed_by_aia(scan_pki):
    leaf, _ = scan_pki.leaf()
    get = Getter({INTER_URL: der(scan_pki.inter[0])})
    r = chain.classify(leaf, [], [scan_pki.root[0]], get=get, cache={})
    assert (r.trusted, r.completed_via) == (True, "aia")
    assert [f.code for f in r.findings] == ["INCOMPLETE_CHAIN"]
    assert "AIA fetch" in r.findings[0].message and "sent 1 cert" in r.findings[0].message


def test_incomplete_completed_by_the_store(scan_pki):
    leaf, _ = scan_pki.leaf(ca_issuers=None)
    r = chain.classify(leaf, [], [scan_pki.root[0]], store=[scan_pki.inter[0]])
    assert (r.trusted, r.completed_via) == (True, "store")
    assert "local intermediate store" in r.findings[0].message


def test_aia_off_means_untrusted(scan_pki):
    leaf, _ = scan_pki.leaf()
    r = chain.classify(leaf, [], [scan_pki.root[0]], get=None)
    assert r.trusted is False
    assert [f.code for f in r.findings] == ["UNTRUSTED_CHAIN"]


def test_untrusted_root(certs, scan_pki):
    other_root = certs.make("Other Root CA", ca=True)
    leaf, _ = scan_pki.leaf()
    r = chain.classify(leaf, [scan_pki.inter[0]], [other_root[0]])
    assert r.trusted is False and r.path == []
    assert r.findings[0].message.startswith("no path to a trust anchor")


def test_self_signed_leaf_is_untrusted(certs, scan_pki):
    leaf, _ = certs.make("self.scan.test", sans=["self.scan.test"])
    r = chain.classify(leaf, [], [scan_pki.root[0]], get=Getter({}), cache={})
    assert r.trusted is False and [f.code for f in r.findings] == ["UNTRUSTED_CHAIN"]
    assert r.findings[0].message == "no path to a trust anchor: the leaf is self-signed"


def test_verifier_reason_drops_the_cert_dump():
    exc = ValueError(
        "validation failed: no issuer (encountered processing <Certificate(subject=x)>)"
    )
    assert chain._first_line(exc) == "validation failed: no issuer"
    assert chain._first_line(ValueError("")) == "ValueError"


def test_chain_is_judged_apart_from_expiry_and_name(scan_pki):
    now = datetime.now(UTC)
    leaf, _ = scan_pki.leaf(
        sans=["other.scan.test"],
        not_before=now - timedelta(days=60),
        not_after=now - timedelta(days=1),
    )
    r = chain.classify(leaf, [scan_pki.inter[0]], [scan_pki.root[0]])
    assert r.trusted is True and r.findings == []


def test_no_san_is_not_judged(scan_pki):
    leaf, _ = scan_pki.leaf(sans=[])
    r = chain.classify(leaf, [scan_pki.inter[0]], [scan_pki.root[0]])
    assert r.trusted is None and r.findings == [] and r.summary()["path"] == []


def test_aia_fetch_failure_ends_the_walk(scan_pki):
    leaf, _ = scan_pki.leaf()
    get = Getter({INTER_URL: OSError("connection refused")})
    cache = {}
    r = chain.classify(leaf, [], [scan_pki.root[0]], get=get, cache=cache)
    assert r.trusted is False and cache == {INTER_URL: []}


def test_aia_garbage_ends_the_walk(scan_pki):
    leaf, _ = scan_pki.leaf()
    r = chain.classify(
        leaf, [], [scan_pki.root[0]], get=Getter({INTER_URL: b"<html>404</html>"}), cache={}
    )
    assert r.trusted is False


def test_aia_cache_fetches_each_url_once(scan_pki):
    get = Getter({INTER_URL: der(scan_pki.inter[0])})
    cache = {}
    for host in ("a.scan.test", "b.scan.test"):
        leaf, _ = scan_pki.leaf(host)
        assert (
            chain.classify(leaf, [], [scan_pki.root[0]], get=get, cache=cache).completed_via
            == "aia"
        )
    assert get.calls == [INTER_URL]


def test_aia_walk_stops_after_three_hops(certs):
    root = certs.make("Deep Root", ca=True)
    cas, issuer = [], root
    for i in range(5):
        url = f"http://pki.scan.test/ca{i}.der"
        ca = certs.make(
            f"Deep CA {i}",
            issuer=issuer,
            ca=True,
            extensions=(aia_ext(ca_issuers=cas[-1][1] if cas else None),),
        )
        cas.append((ca, url))
        issuer = ca
    leaf, _ = certs.make(
        "deep.scan.test",
        sans=["deep.scan.test"],
        issuer=issuer,
        extensions=(aia_ext(ca_issuers=cas[-1][1]),),
    )
    get = Getter({url: der(ca[0]) for ca, url in cas})
    found = chain.aia_issuers(leaf, get, {})
    assert len(found) == chain.AIA_HOPS


def test_non_http_ca_issuers_are_ignored(scan_pki):
    leaf, _ = scan_pki.leaf(ca_issuers="ldap://pki.scan.test/inter")
    assert chain.ca_issuers_urls(leaf) == []


@pytest.mark.parametrize("form", ["der", "pem"])
def test_load_certs(scan_pki, form):
    cert = scan_pki.inter[0]
    data = der(cert) if form == "der" else cert.public_bytes(serialization.Encoding.PEM) * 2
    loaded = chain.load_certs(data)
    assert loaded[0] == cert and len(loaded) == (1 if form == "der" else 2)


def test_load_certs_rejects_garbage():
    with pytest.raises(ValueError):
        chain.load_certs(b"not a cert")
