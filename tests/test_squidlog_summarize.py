"""Sessions and counts from Squid access logs: a real lab run, the sample, synthetic lines."""

from pathlib import Path

import pytest

from tlslab.squidlog.parse import parse_lines
from tlslab.squidlog.summarize import host_of, sessions_of, summarize

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    entries, bad = parse_lines((FIXTURES / name).read_text())
    assert bad == 0
    return entries


def line(ts, status, method, url, bump="-", sni="-", errors="-", src="10.10.10.10"):
    return (
        f"{ts} src={src} status={status} method={method} url={url} bump={bump} sni={sni} "
        f'srv_subject="-" srv_issuer="-" cert_errors={errors}'
    )


def summary(*lines):
    entries, bad = parse_lines("\n".join(lines))
    assert bad == 0
    return summarize(entries)


def outcomes(s):
    return {k: v for k, v in s["outcomes"].items() if v}


# ---- a real lab run: B04, then core in both modes --------------------------------


def test_lab_log_totals():
    s = summarize(load("access.lab.log"))
    assert s["sessions"] == 44
    assert s["decisions"] == {"bump": 34, "splice": 8, "terminate": 2, "other": 0}
    assert outcomes(s) == {
        "decrypted": 20,
        "not_decrypted": 8,
        "terminated": 2,
        "blocked_by_profile": 14,
        "forward_untrust": 4,
    }
    assert s["decrypted_requests"]["count"] == 30 and s["plain_http_requests"] == 0


def test_lab_log_every_tunnel_finds_its_session():
    entries = load("access.lab.log")
    sessions, _ = sessions_of(entries)
    tunnels = sum(e.result == "TCP_TUNNEL" for e in entries)
    spliced = [s for s in sessions if s.decision == "splice"]
    assert len(spliced) == tunnels == 8 and all(s.tunnel for s in spliced)


def test_lab_log_per_sni():
    rows = {r["sni"]: r for r in summarize(load("access.lab.log"))["by_sni"]}
    assert rows["blocked.ext.test"]["terminated"] == 2
    assert rows["expired.ext.test"]["blocked_by_profile"] == 2
    assert rows["mtls.ext.test"]["not_decrypted"] == 2
    # The probe retries without verification, so each mode has two sessions.
    assert rows["selfsigned.ext.test"]["forward_untrust"] == 4
    assert rows["good.ext.test"]["blocked_by_profile"] == 10  # B04's stale CRL


def test_lab_log_error_histogram():
    errors = summarize(load("access.lab.log"))["cert_errors"]
    assert errors[0] == {"error": "X509_V_ERR_CRL_HAS_EXPIRED", "sessions": 10}
    assert [e["sessions"] for e in errors] == sorted((e["sessions"] for e in errors), reverse=True)


# ---- the sample lines from the prototype -----------------------------------------


def test_sample_log():
    s = summarize(load("access.sample.log"))
    assert s["sessions"] == 7
    assert s["decisions"] == {"bump": 5, "splice": 1, "terminate": 1, "other": 0}
    assert outcomes(s) == {
        "decrypted": 2,
        "not_decrypted": 1,
        "terminated": 1,
        "blocked_by_profile": 3,
        "forward_untrust": 1,
    }
    assert s["decrypted_requests"] == {
        "count": 4,
        "distinct_urls": [
            "https://good.ext.test/",
            "https://revoked.ext.test/",
            "https://selfsigned.ext.test/",
        ],
    }
    assert s["cert_errors"][0] == {"error": "X509_V_ERR_CERT_REVOKED", "sessions": 2}


# ---- synthetic ---------------------------------------------------------------------


def test_explicit_splice_is_one_session():
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "bank.ext.test:443", "splice", "bank.ext.test"),
        line(2, "TCP_TUNNEL/200", "CONNECT", "bank.ext.test:443", "splice", "bank.ext.test"),
    )
    assert s["sessions"] == 1 and outcomes(s) == {"not_decrypted": 1}


def test_transparent_splice_joins_by_sni_not_url():
    s = summary(
        line(1, "NONE_NONE/000", "CONNECT", "203.0.113.10:443", "splice", "bank.ext.test"),
        line(2, "TCP_TUNNEL/200", "CONNECT", "bank.ext.test:443", "splice", "bank.ext.test"),
    )
    assert s["sessions"] == 1 and s["by_sni"][0]["sni"] == "bank.ext.test"


def test_interleaved_clients_keep_their_own_sessions():
    sessions, _ = sessions_of(
        parse_lines(
            "\n".join(
                [
                    line(1, "NONE_NONE/200", "CONNECT", "b.test:443", "splice", "b.test", src="a"),
                    line(2, "NONE_NONE/200", "CONNECT", "b.test:443", "splice", "b.test", src="b"),
                    line(3, "TCP_TUNNEL/200", "CONNECT", "b.test:443", "splice", "b.test", src="a"),
                    line(4, "TCP_TUNNEL/200", "CONNECT", "b.test:443", "splice", "b.test", src="b"),
                ]
            )
        )[0]
    )
    assert [(s.src, s.tunnel) for s in sessions] == [("a", True), ("b", True)]


def test_a_tunnel_without_its_start_is_its_own_session():
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "b.test:443", "splice", "b.test"),
        line(2, "TCP_TUNNEL/200", "CONNECT", "b.test:443", "splice", "b.test"),
        line(3, "TCP_TUNNEL/200", "CONNECT", "b.test:443", "splice", "b.test"),
    )
    assert s["sessions"] == 2 and s["decisions"]["splice"] == 2


def test_bumped_session_collects_its_requests():
    sessions, _ = sessions_of(
        parse_lines(
            "\n".join(
                [
                    line(1, "NONE_NONE/200", "CONNECT", "g.test:443", "bump", "g.test"),
                    line(2, "TCP_MISS/200", "GET", "https://g.test/", "bump", "g.test"),
                    line(3, "TCP_MISS/404", "GET", "https://g.test/x?q=1", "bump", "g.test"),
                ]
            )
        )[0]
    )
    assert len(sessions) == 1
    assert [r.url for r in sessions[0].requests] == ["https://g.test/", "https://g.test/x?q=1"]


def test_stare_then_error_page_is_blocked_by_profile():
    err = "X509_V_ERR_CERT_HAS_EXPIRED@depth=0"
    s = summary(
        line(1, "NONE_NONE_ABORTED/200", "CONNECT", "e.test:443", "stare", "e.test", err),
        line(2, "NONE_NONE/503", "GET", "https://e.test/", "-", "e.test", err),
    )
    assert outcomes(s) == {"blocked_by_profile": 1}
    assert s["decisions"]["bump"] == 1
    assert s["cert_errors"] == [{"error": "X509_V_ERR_CERT_HAS_EXPIRED", "sessions": 1}]


def test_allowed_errors_are_forward_untrust():
    err = "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT@depth=0"
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "s.test:443", "bump", "s.test", err),
        line(2, "TCP_MISS/200", "GET", "https://s.test/", "bump", "s.test", err),
    )
    assert outcomes(s) == {"decrypted": 1, "forward_untrust": 1}


def test_a_503_without_cert_errors_is_not_a_block():
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "g.test:443", "bump", "g.test"),
        line(2, "TCP_MISS/503", "GET", "https://g.test/", "bump", "g.test"),
    )
    assert outcomes(s) == {"decrypted": 1}


def test_requests_join_the_latest_session():
    sessions, _ = sessions_of(
        parse_lines(
            "\n".join(
                [
                    line(1, "NONE_NONE/200", "CONNECT", "w.test:443", "bump", "w.test"),
                    line(2, "NONE_NONE/200", "CONNECT", "w.test:443", "bump", "w.test"),
                    line(3, "TCP_MISS/200", "GET", "https://w.test/", "bump", "w.test"),
                ]
            )
        )[0]
    )
    assert [len(s.requests) for s in sessions] == [0, 1]


def test_error_page_after_a_served_request_is_a_new_connection():
    err = "X509_V_ERR_CRL_HAS_EXPIRED@depth=0"
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "g.test:443", "bump", "g.test"),
        line(2, "TCP_MISS/200", "GET", "https://g.test/", "bump", "g.test"),
        line(9, "NONE_NONE/503", "GET", "https://g.test/", "-", "g.test", err),
    )
    assert outcomes(s) == {"decrypted": 1, "blocked_by_profile": 1}


def test_request_without_its_connect_opens_a_bump_session():
    s = summary(line(5, "TCP_MISS/200", "GET", "https://g.test/a", "bump", "g.test"))
    assert outcomes(s) == {"decrypted": 1} and s["decrypted_requests"]["count"] == 1


def test_terminate_and_unknown_decisions():
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "x.test:443", "terminate", "x.test"),
        line(2, "NONE_NONE_ABORTED/200", "CONNECT", "y.test:443", "peek", "y.test"),
        line(3, "NONE_NONE_ABORTED/000", "CONNECT", "198.51.100.7:443", "-", "-"),
    )
    assert s["decisions"] == {"bump": 0, "splice": 0, "terminate": 1, "other": 2}
    assert outcomes(s) == {"terminated": 1, "other": 2}
    assert [r["sni"] for r in s["by_sni"]] == ["198.51.100.7", "x.test", "y.test"]


def test_plain_http_is_counted_apart():
    s = summary(line(1, "TCP_MISS/200", "GET", "http://pki.ext.test/pub-root.crl"))
    assert s["sessions"] == 0 and s["plain_http_requests"] == 1


def test_missing_sni_falls_back_to_the_connect_host():
    s = summary(
        line(1, "NONE_NONE/200", "CONNECT", "g.test:443", "bump", "-"),
        line(2, "TCP_MISS/200", "GET", "https://g.test/", "bump", "-"),
    )
    assert s["sessions"] == 1 and s["by_sni"][0]["sni"] == "g.test"


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("good.ext.test:443", "good.ext.test"),
        ("https://a.test/x:1", "a.test"),
        ("https://a.test:8443/", "a.test"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("203.0.113.10:443", "203.0.113.10"),
        ("", "(none)"),
    ],
)
def test_host_of(url, host):
    assert host_of(url) == host


def test_empty_log():
    s = summarize([])
    assert s["sessions"] == 0 and s["by_sni"] == [] and s["cert_errors"] == []
    assert set(s["outcomes"].values()) == {0}
