"""Routing scenarios (S12 to S14) from verify/scenarios.yaml against a fake fw and nodes,
plus the in-node socket snippets run for real against loopback."""

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from tlslab.labctl import runner
from tlslab.labctl.docker import ExecResult
from tlslab.labctl.scenarios import load_suite

REPO = Path(__file__).resolve().parent.parent
SUITE = load_suite((REPO / "verify/scenarios.yaml").read_text())
BY_ID = {s.id: s for s in SUITE.scenarios}


class Lab:
    """fw answers nft counter reads; node commands bump counters like the real drop rules."""

    def __init__(self, connect_rc=1, drops=None, nft_out=None):
        self.counters = {"guest_to_services_drop": 7, "quic_drop": 2}
        self.connect_rc, self.drops, self.nft_out = connect_rc, drops or {}, nft_out
        self.calls = []
        self.now = 0.0

    def exec(self, node, argv):
        self.calls.append((node, argv))
        if argv[:2] == ["nft", "-j"]:
            if self.nft_out is not None:
                return self.nft_out
            name = argv[-1]
            doc = {
                "nftables": [
                    {"metainfo": {"json_schema_version": 1}},
                    {"counter": {"name": name, "packets": self.counters[name], "bytes": 0}},
                ]
            }
            return ExecResult(0, json.dumps(doc))
        if argv[0] == "python3":
            for name, n in self.drops.items():
                self.counters[name] += n
            return ExecResult(self.connect_rc if "create_connection" in argv[2] else 0)
        if argv[:3] == ["tail", "-n", "5000"]:
            return ExecResult(0, "")
        if argv[:3] == ["tlslab", "probe", "tls"]:
            doc = {
                "verified": True,
                "issuer_cn": "Corp Issuing CA 1",
                "http_status": 200,
                "error": None,
            }
            return ExecResult(0, json.dumps(doc))
        raise AssertionError((node, argv))

    def lab(self):
        def sleep(s):
            self.now += s

        return runner.Lab(
            self.exec, lambda argv: ExecResult(0), lambda p: None, lambda: self.now, sleep
        )


def run(lab, sid, mode="-"):
    return runner.run_scenario(lab.lab(), BY_ID[sid], mode, SUITE.proxy)


def test_routing_scenarios_have_no_modes():
    picked = runner.select(SUITE, "routing", "both", None)
    assert [(s.id, m) for s, m in picked] == [("S12", "-"), ("S13", "-"), ("S14", "-")]


def test_s12_blocked_and_counted():
    lab = Lab(connect_rc=1, drops={"guest_to_services_drop": 3})
    out = run(lab, "S12")
    assert out.ok, out.problems
    assert out.observed == "tcp_connect intranet.corp.test:443 rc=1 guest_to_services_drop 7->10"
    node, argv = lab.calls[1]
    assert node == "guest1"
    assert argv[:2] == ["python3", "-c"] and argv[3:] == ["intranet.corp.test", "443", "3.0"]


def test_s12_fails_when_the_guest_gets_through():
    out = run(Lab(connect_rc=0, drops={"guest_to_services_drop": 0}), "S12")
    assert not out.ok
    assert "connected=True, want False" in out.problems[0]
    assert "guest_to_services_drop stayed at 7" in out.problems[0]


def test_s12_fails_when_blocked_by_something_else():
    out = run(Lab(connect_rc=1), "S12")
    assert not out.ok and "stayed at 7" in out.problems[0]


def test_s14_udp_counted():
    lab = Lab(drops={"quic_drop": 1})
    out = run(lab, "S14")
    assert out.ok, out.problems
    node, argv = lab.calls[1]
    assert node == "client1" and "sendto" in argv[2] and argv[3:5] == ["203.0.113.10", "443"]


def test_s14_fails_when_quic_is_not_dropped():
    out = run(Lab(), "S14")
    assert not out.ok and "quic_drop stayed at 2" in out.problems[0]


@pytest.mark.parametrize(
    "answer",
    [
        ExecResult(1, "", "Error: No such file or directory"),
        ExecResult(0, "not json"),
        ExecResult(0, json.dumps({"nftables": [{"metainfo": {}}]})),
    ],
)
def test_unreadable_counter_fails_the_scenario(answer):
    out = run(Lab(nft_out=answer), "S14")
    assert not out.ok and "cannot read nft counter quic_drop" in out.problems[0]


def test_s13_probes_direct_even_in_explicit_mode():
    lab = Lab()
    out = run(lab, "S13", "explicit")
    assert out.ok, out.problems
    probe = next(argv for node, argv in lab.calls if argv[:2] == ["tlslab", "probe"])
    assert "--proxy" not in probe


# ---- the snippets the runner runs inside a node, run here against loopback ------


def snippet(code, *args):
    return subprocess.run(
        [sys.executable, "-c", code, *args], capture_output=True, timeout=10, check=False
    )


def test_tcp_connect_snippet_succeeds_on_an_open_port():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        assert (
            snippet(runner.TCP_CONNECT, "127.0.0.1", str(srv.getsockname()[1]), "2").returncode == 0
        )


def test_tcp_connect_snippet_fails_on_a_closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # bound but not listening: refused
        assert snippet(runner.TCP_CONNECT, "127.0.0.1", str(port), "2").returncode != 0


def test_udp_send_snippet_sends_one_datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(5)
        assert snippet(runner.UDP_SEND, "127.0.0.1", str(srv.getsockname()[1]), "2").returncode == 0
        assert srv.recv(64) == b"tlslab"
