"""The scenario engine against a fake lab: no Docker, no network, fake clock."""

import json
from pathlib import Path

import pytest
import yaml

from tlslab import cli
from tlslab.errors import EXIT_BAD_INPUT, EXIT_FAILED, EXIT_OK, BadInputError, TlslabError
from tlslab.labctl import docker, report, runner
from tlslab.labctl.docker import ExecResult
from tlslab.labctl.scenarios import load_suite

REPO = Path(__file__).resolve().parent.parent
PROXY = "proxy.corp.test:3128"


def doc(host, **kw):
    base = {
        "host": host,
        "verified": True,
        "verify_code": None,
        "issuer_cn": "Corp TLS Inspection CA",
        "http_status": 200,
        "serial": "0x1000",
        "pin_ok": None,
        "squid_block": False,
        "squid_tls_code": None,
        "body_snippet": f"hello from {host}",
        "error": None,
    }
    return {**base, **kw}


def logline(ts, host, bump, errors=None):
    return (
        f"{ts:.3f} src=10.10.10.10 status=NONE_NONE/200 method=CONNECT url={host}:443 bump={bump} "
        f'sni={host} srv_subject="-" srv_issuer="-" cert_errors={errors or "-"}'
    )


class FakeLab:
    def __init__(self):
        self.now = 1000.0
        self.responses = {}  # (node, host, via) -> doc | callable(now) -> doc | ExecResult
        self.squid = {}  # (host, via) -> [(bump, errors)] logged on every probe
        self.log = []
        self.counters = {"guest_to_services_drop": 0, "quic_drop": 0}
        self.net = {}  # (node, host) -> (rc, counter to bump or None)
        self.host_calls, self.node_calls, self.policies, self.probes = [], [], [], []
        self.host_rc = {}
        self.policy_error = None

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def exec(self, node, argv):
        if argv[:3] == ["tlslab", "probe", "tls"]:
            host = argv[argv.index("--host") + 1]
            via = argv[argv.index("--proxy") + 1] if "--proxy" in argv else "direct"
            self.probes.append((node, host, via, argv))
            resp = self.responses[(node, host, via)]
            resp = resp(self.now) if callable(resp) else resp
            if isinstance(resp, ExecResult):
                return resp
            for bump, errors in self.squid.get((host, via), []):
                self.log.append(logline(self.now, host, bump, errors))
            self.now += 0.2
            return ExecResult(1 if resp.get("error") else 0, json.dumps(resp))
        if argv[:2] == ["tail", "-n"]:
            return ExecResult(0, "\n".join(self.log) + "\n")
        if argv[:3] == ["nft", "-j", "list"]:
            name = argv[-1]
            out = {
                "nftables": [
                    {"metainfo": {}},
                    {"counter": {"name": name, "packets": self.counters[name]}},
                ]
            }
            return ExecResult(0, json.dumps(out))
        if argv[0] == "python3":
            rc, name = self.net[(node, argv[3])]
            if name:
                self.counters[name] += 1
            return ExecResult(rc)
        if argv[:2] == ["sh", "-c"]:
            self.node_calls.append((node, argv[2]))
            return ExecResult(0)
        raise AssertionError((node, argv))

    def host(self, argv):
        self.host_calls.append(argv)
        return ExecResult(self.host_rc.get(" ".join(argv), 0), "", "boom")

    def apply_policy(self, path):
        self.policies.append(path)
        if self.policy_error:
            raise TlslabError(self.policy_error)

    def lab(self):
        return runner.Lab(self.exec, self.host, self.apply_policy, self.clock, self.sleep)


def suite(*scenarios):
    return load_suite(yaml.safe_dump({"defaults": {"proxy": PROXY}, "scenarios": list(scenarios)}))


def probe_scenario(sid="S01", host="good.ext.test", modes=("explicit",), expect=None, **probe):
    return {
        "id": sid,
        "title": f"scenario {sid}",
        "group": "core",
        "modes": list(modes),
        "probe": {"from": "client1", "host": host, **probe},
        "expect": expect or {"http_status": 200},
    }


def run(fake, s, mode="explicit"):
    return runner.run_scenario(fake.lab(), s, mode, PROXY)


# ---- selection and argv --------------------------------------------------


REAL = load_suite((REPO / "verify/scenarios.yaml").read_text())


def ids(picked):
    return [f"{s.id}/{m}" for s, m in picked]


def test_select_group_and_mode():
    picked = runner.select(REAL, "core", "both", None)
    assert len(picked) == 22
    assert ids(runner.select(REAL, "core", "intercept", None))[:2] == [
        "S01/intercept",
        "S02/intercept",
    ]
    assert ids(runner.select(REAL, "routing", "explicit", None)) == ["S12/-", "S13/-", "S14/-"]
    assert len(runner.select(REAL, "all", "both", None)) == 22 + 3 + 7 + 2


def test_select_only_overrides_group_and_rejects_unknown():
    assert ids(runner.select(REAL, "core", "explicit", ["B01", "S12"])) == ["S12/-", "B01/explicit"]
    assert runner.select(REAL, "core", "intercept", ["B01"]) == []
    with pytest.raises(BadInputError, match="S99"):
        runner.select(REAL, "core", "both", ["S01", "S99"])


def test_probe_argv_by_mode():
    s = suite(
        probe_scenario(pin_file="/lab/pki/pins.json", client_cert="/c", client_key="/k")
    ).scenarios[0]
    step = s.steps[0]
    explicit = runner.probe_argv(step, "explicit", PROXY)
    assert explicit[explicit.index("--proxy") + 1] == PROXY
    assert ["--pin-file", "/lab/pki/pins.json"] == explicit[explicit.index("--pin-file") :][:2]
    assert explicit[-4:] == ["--client-cert", "/c", "--client-key", "/k"]
    assert "--proxy" not in runner.probe_argv(step, "intercept", PROXY)
    direct = suite(probe_scenario(direct=True)).scenarios[0].steps[0]
    assert "--proxy" not in runner.probe_argv(direct, "explicit", PROXY)


# ---- probe expectations and the squid log ---------------------------------


def test_probe_pass_with_squid_bump():
    fake = FakeLab()
    fake.responses[("client1", "good.ext.test", PROXY)] = doc("good.ext.test")
    fake.squid[("good.ext.test", PROXY)] = [("bump", None)]
    s = suite(
        probe_scenario(expect={"issuer_cn": "Corp TLS Inspection CA", "squid": {"bump": "bump"}})
    )
    out = run(fake, s.scenarios[0])
    assert out.ok, out.problems
    assert "issuer=Corp TLS Inspection CA" in out.observed


def test_probe_field_mismatch_fails():
    fake = FakeLab()
    fake.responses[("client1", "good.ext.test", PROXY)] = doc(
        "good.ext.test", issuer_cn="Lab Public Issuing CA 1"
    )
    out = run(
        fake, suite(probe_scenario(expect={"issuer_cn": "Corp TLS Inspection CA"})).scenarios[0]
    )
    assert not out.ok
    assert "issuer_cn='Lab Public Issuing CA 1', want 'Corp TLS Inspection CA'" in out.problems[0]


def test_squid_wrong_bump_fails_after_waiting():
    fake = FakeLab()
    fake.responses[("client1", "good.ext.test", PROXY)] = doc("good.ext.test")
    fake.squid[("good.ext.test", PROXY)] = [("splice", None)]
    out = run(fake, suite(probe_scenario(expect={"squid": {"bump": "bump"}})).scenarios[0])
    assert not out.ok
    assert "squid bump splice, want bump" in out.problems[0]


def test_squid_ignores_old_lines_and_other_hosts():
    fake = FakeLab()
    fake.log = [logline(900.0, "good.ext.test", "bump"), logline(1000.5, "bank.ext.test", "bump")]
    fake.responses[("client1", "good.ext.test", PROXY)] = doc("good.ext.test")
    out = run(fake, suite(probe_scenario(expect={"squid": {"bump": "bump"}})).scenarios[0])
    assert not out.ok
    assert "no lines" in out.problems[0]


def test_squid_cert_errors_contains():
    fake = FakeLab()
    fake.responses[("client1", "revoked.ext.test", PROXY)] = doc(
        "revoked.ext.test", http_status=503
    )
    fake.squid[("revoked.ext.test", PROXY)] = [
        ("stare", "X509_V_ERR_CERT_REVOKED@depth=0:X509_V_ERR_UNABLE_TO_GET_CRL")
    ]
    s = probe_scenario(
        host="revoked.ext.test",
        expect={"squid": {"cert_errors_contains": "X509_V_ERR_CERT_REVOKED"}},
    )
    assert run(fake, suite(s).scenarios[0]).ok


def test_squid_absent():
    fake = FakeLab()
    fake.responses[("client1", "intranet.corp.test", "direct")] = doc("intranet.corp.test")
    s = probe_scenario(
        host="intranet.corp.test", modes=(), direct=True, expect={"squid": {"absent": True}}
    )
    sc = suite(s).scenarios[0]
    assert run(fake, sc, "-").ok
    fake.squid[("intranet.corp.test", "direct")] = [("splice", None)]
    out = run(fake, sc, "-")
    assert not out.ok and "want none" in out.problems[0]


def test_body_contains():
    fake = FakeLab()
    fake.responses[("client1", "mtls.ext.test", PROXY)] = doc(
        "mtls.ext.test", body_snippet="hello CN=mtls-client,O=x"
    )
    s = suite(
        probe_scenario(host="mtls.ext.test", expect={"body_contains": "CN=mtls-client"})
    ).scenarios[0]
    assert run(fake, s).ok
    fake.responses[("client1", "mtls.ext.test", PROXY)] = doc(
        "mtls.ext.test", body_snippet="400 Bad Request"
    )
    assert not run(fake, s).ok


@pytest.mark.parametrize(
    "answer",
    [
        ExecResult(126, "", "OCI runtime exec failed"),
        ExecResult(0, "not json"),
        ExecResult(0, "[1]"),
    ],
)
def test_probe_that_cannot_run_fails_the_scenario(answer):
    fake = FakeLab()
    fake.responses[("client1", "good.ext.test", PROXY)] = answer
    out = run(fake, suite(probe_scenario()).scenarios[0])
    assert not out.ok and "probe from client1 failed" in out.problems[0]


# ---- steps, eventually, save_as, cleanup ----------------------------------


def steps_scenario(steps, cleanup=None, sid="B99"):
    s = {"id": sid, "title": "steps", "group": "break", "modes": ["explicit"], "steps": steps}
    if cleanup:
        s["cleanup"] = cleanup
    return suite(s).scenarios[0]


def test_eventually_records_seconds_to_block():
    fake = FakeLab()
    fake.responses[("client1", "victim-a.ext.test", PROXY)] = lambda now: doc(
        "victim-a.ext.test",
        http_status=503 if now >= 1012 else 200,
        squid_tls_code="X509_V_ERR_CERT_REVOKED" if now >= 1012 else None,
    )
    s = steps_scenario(
        [
            {"host": "scripts/revoke.sh victim-a.ext.test"},
            {
                "probe": {"from": "client1", "host": "victim-a.ext.test"},
                "eventually": {"timeout": 60, "interval": 2, "record": "seconds_to_block"},
                "expect": {"http_status": 503, "squid_tls_code": "X509_V_ERR_CERT_REVOKED"},
            },
        ]
    )
    out = run(fake, s)
    assert out.ok, out.problems
    assert fake.host_calls == [["scripts/revoke.sh", "victim-a.ext.test"]]
    assert 12 <= out.timings["seconds_to_block"] <= 15


def test_eventually_times_out():
    fake = FakeLab()
    fake.responses[("client1", "good.ext.test", PROXY)] = doc("good.ext.test")
    s = steps_scenario(
        [
            {
                "probe": {"from": "client1", "host": "good.ext.test"},
                "eventually": {"timeout": 10, "interval": 3, "record": "x"},
                "expect": {"http_status": 503},
            }
        ]
    )
    out = run(fake, s)
    assert not out.ok
    assert "not within 10s" in out.problems[0]
    assert out.timings == {}


def test_save_as_and_serial_differs_from():
    fake = FakeLab()
    serials = iter(["0x1", "0x2"])
    fake.responses[("client1", "intranet.corp.test", "direct")] = lambda now: doc(
        "intranet.corp.test", serial=next(serials)
    )
    probe = {"from": "client1", "host": "intranet.corp.test", "direct": True}
    s = steps_scenario(
        [
            {"probe": {**probe, "save_as": "before"}},
            {"node": {"name": "intranet", "cmd": "nginx -s reload"}},
            {"probe": probe, "expect": {"serial_differs_from": "before", "verified": True}},
        ]
    )
    assert run(fake, s).ok
    assert fake.node_calls == [("intranet", "nginx -s reload")]


def test_same_serial_fails():
    fake = FakeLab()
    fake.responses[("client1", "intranet.corp.test", "direct")] = doc(
        "intranet.corp.test", serial="0x1"
    )
    probe = {"from": "client1", "host": "intranet.corp.test", "direct": True}
    s = steps_scenario(
        [
            {"probe": {**probe, "save_as": "before"}},
            {"probe": probe, "expect": {"serial_differs_from": "before"}},
        ]
    )
    out = run(fake, s)
    assert not out.ok and "same as before" in out.problems[0]


def test_failure_stops_steps_but_cleanup_always_runs():
    fake = FakeLab()
    fake.host_rc["scripts/publish_crl.sh --stale"] = 1
    s = steps_scenario(
        [{"host": "scripts/publish_crl.sh --stale"}, {"host": "never"}],
        cleanup=[{"host": "scripts/publish_crl.sh"}, {"apply_policy": "policy/decryption.yaml"}],
    )
    out = run(fake, s)
    assert not out.ok
    assert "exited 1: boom" in out.problems[0]
    assert ["never"] not in fake.host_calls
    assert fake.host_calls[-1] == ["scripts/publish_crl.sh"]
    assert fake.policies == ["policy/decryption.yaml"]


def test_apply_policy_failure_and_cleanup_failure_are_reported():
    fake = FakeLab()
    fake.policy_error = "squid rejected it"
    s = steps_scenario(
        [{"apply_policy": "policy/demos/break-pinning.yaml"}],
        cleanup=[{"apply_policy": "policy/decryption.yaml"}],
    )
    out = run(fake, s)
    assert not out.ok
    assert out.problems[0].startswith(
        "apply_policy policy/demos/break-pinning.yaml: squid rejected it"
    )
    assert out.problems[1].startswith("cleanup: apply_policy policy/decryption.yaml")


# ---- tcp_connect and udp_send ---------------------------------------------


def net_scenario(kind, expect, sid="S12"):
    s = {
        "id": sid,
        "title": kind,
        "group": "routing",
        kind: {"from": "guest1", "host": "intranet.corp.test", "port": 443},
        "expect": expect,
    }
    return suite(s).scenarios[0]


def test_tcp_connect_blocked_and_counted():
    fake = FakeLab()
    fake.net[("guest1", "intranet.corp.test")] = (1, "guest_to_services_drop")
    out = run(
        fake,
        net_scenario(
            "tcp_connect", {"connected": False, "counter_increases": "guest_to_services_drop"}
        ),
        "-",
    )
    assert out.ok, out.problems
    assert "guest_to_services_drop 0->1" in out.observed


def test_tcp_connect_that_connects_fails():
    fake = FakeLab()
    fake.net[("guest1", "intranet.corp.test")] = (0, None)
    out = run(
        fake,
        net_scenario(
            "tcp_connect", {"connected": False, "counter_increases": "guest_to_services_drop"}
        ),
        "-",
    )
    assert not out.ok
    assert "connected=True, want False" in out.problems[0]
    assert "stayed at 0" in out.problems[0]


def test_udp_send_counter():
    fake = FakeLab()
    fake.net[("guest1", "intranet.corp.test")] = (0, "quic_drop")
    assert run(fake, net_scenario("udp_send", {"counter_increases": "quic_drop"}, "S14"), "-").ok


# ---- the real scenarios file, core group, against a lab that behaves -------


def healthy_core(fake):
    pub = "Lab Public Issuing CA 1"
    table = {
        ("client1", "good.ext.test"): (doc("good.ext.test"), "bump", None),
        ("client1", "bank.ext.test"): (doc("bank.ext.test", issuer_cn=pub), "splice", None),
        ("client1", "blocked.ext.test"): (
            doc("blocked.ext.test", verified=False, error="unexpected_eof_while_reading"),
            "terminate",
            None,
        ),
        ("client1", "expired.ext.test"): (
            doc("expired.ext.test", http_status=503, squid_block=True),
            "stare",
            "X509_V_ERR_CERT_HAS_EXPIRED@depth=0",
        ),
        ("client1", "revoked.ext.test"): (
            doc("revoked.ext.test", http_status=503, squid_block=True),
            "stare",
            "X509_V_ERR_CERT_REVOKED@depth=0",
        ),
        ("client1", "selfsigned.ext.test"): (
            doc(
                "selfsigned.ext.test",
                verified=False,
                verify_code=18,
                issuer_cn="selfsigned.ext.test",
            ),
            "bump",
            "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT@depth=0",
        ),
        ("client1", "wronghost.ext.test"): (
            doc("wronghost.ext.test", verified=False, verify_code=62),
            "bump",
            None,
        ),
        ("client1", "incomplete.ext.test"): (doc("incomplete.ext.test"), "bump", None),
        ("client1", "pinned.ext.test"): (
            doc("pinned.ext.test", issuer_cn=pub, pin_ok=True),
            "splice",
            None,
        ),
        ("client1", "mtls.ext.test"): (
            doc("mtls.ext.test", issuer_cn=pub, body_snippet="hello CN=mtls-client,O=Lab Web"),
            "splice",
            None,
        ),
        ("guest1", "good.ext.test"): (doc("good.ext.test", issuer_cn=pub), "splice", None),
    }
    for (node, host), (answer, bump, errors) in table.items():
        for via in (PROXY, "direct"):
            fake.responses[(node, host, via)] = answer
    for host in {h for _, h in table}:
        for via in (PROXY, "direct"):
            fake.squid[(host, via)] = [(b, e) for (n, h), (_, b, e) in table.items() if h == host][
                :1
            ]
    # good.ext.test is bumped for client1 and spliced for guest1: log by who asked.
    return fake


def test_real_core_group_passes_against_a_healthy_fake_lab():
    fake = healthy_core(FakeLab())
    fake.squid[("good.ext.test", PROXY)] = [("bump", None), ("splice", None)]
    fake.squid[("good.ext.test", "direct")] = [("bump", None), ("splice", None)]
    picked = runner.select(REAL, "core", "both", None)
    outcomes = runner.run_all(fake.lab(), REAL, picked)
    failed = [(o.id, o.mode, o.problems) for o in outcomes if not o.ok]
    assert failed == []
    assert len(outcomes) == 22
    md = report.markdown(outcomes, "group core, mode both")
    assert md.count("| PASS |") == 22
    assert "22 passed, 0 failed." in md


# ---- report ---------------------------------------------------------------


def test_report_lists_failures_and_escapes_pipes():
    outcomes = [
        runner.Outcome(
            "S01", "a|b", "explicit", True, [], "verified=True", {"seconds_to_block": 4.0}
        ),
        runner.Outcome("S02", "c", "intercept", False, ["x | y"], "verified=False", {}),
    ]
    md = report.markdown(outcomes, "t")
    assert "| S01 | explicit | a\\|b | PASS | verified=True | seconds_to_block 4 s |" in md
    assert "## Failures" in md and "- **S02 intercept**: x \\| y" in md
    assert report.line(outcomes[0]) == "PASS  S01 explicit: verified=True [seconds_to_block=4s]"
    assert report.line(outcomes[1]).endswith("-- x | y")


# ---- policy_apply against a fake fw ----------------------------------------


class FakeFw:
    def __init__(self, parse_rc=0, reconfigures_after=1):
        self.count, self.parse_rc, self.calls = 3, parse_rc, []
        self.pending = reconfigures_after

    def __call__(self, node, argv):
        assert node == "fw"
        self.calls.append(argv[:3])
        if argv[:3] == ["squid", "-k", "parse"]:
            return ExecResult(self.parse_rc, "", "FATAL: Bungled policy.conf line 3")
        if argv[:3] == ["squid", "-k", "reconfigure"]:
            return ExecResult(0)
        if argv[0] == "grep":
            if self.pending is not None and self.calls.count(["squid", "-k", "reconfigure"]):
                self.pending -= 1
                if self.pending <= 0:
                    self.count += 1
                    self.pending = None
            return ExecResult(0, f"{self.count}\n")
        raise AssertionError(argv)


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.now += s


def test_policy_apply_renders_parses_and_waits(tmp_path):
    out = tmp_path / "policy.conf"
    fw, clock = FakeFw(reconfigures_after=3), Clock()
    took = runner.policy_apply(
        str(REPO / "policy/demos/ocsp-only.yaml"), fw, str(out), clock, clock.sleep
    )
    assert "sslcrtvalidator_program ttl=5" in out.read_text()
    assert ["squid", "-k", "parse"] in fw.calls and ["squid", "-k", "reconfigure"] in fw.calls
    assert took > 0


def test_policy_apply_restores_old_policy_when_squid_rejects(tmp_path):
    out = tmp_path / "policy.conf"
    out.write_text("old policy\n")
    with pytest.raises(TlslabError, match="previous policy restored: FATAL: Bungled"):
        runner.policy_apply(str(REPO / "policy/decryption.yaml"), FakeFw(parse_rc=1), str(out))
    assert out.read_text() == "old policy\n"


def test_policy_apply_times_out_without_reconfigure(tmp_path):
    clock = Clock()
    with pytest.raises(TlslabError, match="no reconfigure"):
        runner.policy_apply(
            str(REPO / "policy/decryption.yaml"),
            FakeFw(reconfigures_after=None),
            str(tmp_path / "p.conf"),
            clock,
            clock.sleep,
        )


def test_policy_apply_refuses_lint_errors(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 2\n")
    with pytest.raises(BadInputError, match="error"):
        runner.policy_apply(str(bad), FakeFw(), str(tmp_path / "p.conf"))


# ---- CLI ------------------------------------------------------------------


def test_cli_scenarios_writes_report(monkeypatch, tmp_path, capsys):
    fake = healthy_core(FakeLab())
    fake.squid[("good.ext.test", PROXY)] = [("bump", None)]
    monkeypatch.chdir(REPO)
    real_lab = runner.Lab
    monkeypatch.setattr(
        runner,
        "Lab",
        lambda **kw: real_lab(kw["exec"], fake.host, fake.apply_policy, fake.clock, fake.sleep),
    )
    monkeypatch.setattr(docker, "exec_in", fake.exec)
    out = tmp_path / "r.md"
    code = cli.main(
        ["lab", "scenarios", "--mode", "explicit", "--only", "S01,S02", "--report", str(out)]
    )
    assert code == EXIT_OK, capsys.readouterr().out
    assert out.read_text().count("| PASS |") == 2
    fake.responses[("client1", "bank.ext.test", PROXY)] = doc("bank.ext.test")
    assert cli.main(["lab", "scenarios", "--mode", "explicit", "--only", "S02"]) == EXIT_FAILED


def test_cli_scenarios_unknown_id(monkeypatch, capsys):
    monkeypatch.chdir(REPO)
    assert cli.main(["lab", "scenarios", "--only", "Z99"]) == EXIT_BAD_INPUT
    assert "unknown scenario" in capsys.readouterr().err
