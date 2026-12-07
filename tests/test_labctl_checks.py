"""labctl net checks and wait, against a fake lab built from real command output."""

import json

import pytest

from tlslab import cli
from tlslab.errors import EXIT_FAILED, EXIT_OK, EXIT_RUNTIME, TlslabError
from tlslab.labctl import checks, docker
from tlslab.labctl.docker import ExecResult

BRIDGE = [
    {"ifname": "eth1", "vlans": [{"vlan": 10}, {"vlan": 20}, {"vlan": 30}]},
    *[
        {"ifname": port, "vlans": [{"vlan": vid, "flags": ["PVID", "Egress Untagged"]}]}
        for port, vid in [("eth2", 10), ("eth3", 20), ("eth4", 30), ("eth5", 30), ("eth6", 30)]
    ],
]


def _iface(name, addr=None, state="UP"):
    info = []
    if addr:
        ip, plen = addr.split("/")
        info = [{"family": "inet", "local": ip, "prefixlen": int(plen)}]
    return {"ifname": name, "operstate": state, "addr_info": info}


FW_ADDR = [
    _iface("lo", "127.0.0.1/8", "UNKNOWN"),
    _iface("eth0", "172.20.23.4/24"),
    _iface("eth1"),
    *[_iface(n, a) for n, a in checks.FW_ADDRS.items()],
]


def _counter(packets):
    return {
        "nftables": [
            {"metainfo": {"version": "1.0.9"}},
            {"counter": {"family": "inet", "name": "guest_to_services_drop", "packets": packets}},
        ]
    }


RULESET = (
    'iifname { "eth1.10", "eth1.20" } ip daddr 203.0.113.0/24 tcp dport 443 redirect to :3129\n'
)


class FakeLab:
    """Answers (node, argv) from a table; anything unknown fails like a missing command."""

    def __init__(self):
        self.answers = {
            ("sw1", "bridge -j vlan show"): ExecResult(0, json.dumps(BRIDGE)),
            ("fw", "ip -j addr show"): ExecResult(0, json.dumps(FW_ADDR)),
            ("fw", "nft -j list counter inet filter guest_to_services_drop"): ExecResult(
                0, json.dumps(_counter(3))
            ),
            ("fw", "nft list ruleset"): ExecResult(0, RULESET),
            ("client1", "getent ahostsv4 good.ext.test"): ExecResult(
                0, "203.0.113.10    STREAM good.ext.test\n"
            ),
        }
        for node, gw in checks.GATEWAYS.items():
            route = [{"dst": "default", "gateway": gw, "dev": "eth1", "flags": []}]
            self.answers[(node, "ip -j route show default")] = ExecResult(0, json.dumps(route))
        for node, ip in checks.PINGS_OK:
            self.ping(node, ip, ok=True)
        self.ping(*checks.PING_BLOCKED, ok=False)
        self.calls = []

    def ping(self, node, ip, ok):
        self.answers[(node, f"ping -c 1 -W 2 {ip}")] = ExecResult(0 if ok else 1)

    def set(self, node, cmd, out, rc=0):
        self.answers[(node, cmd)] = ExecResult(rc, out if isinstance(out, str) else json.dumps(out))

    def __call__(self, node, argv):
        self.calls.append((node, argv))
        return self.answers.get((node, " ".join(argv)), ExecResult(127, "", "not found"))


def run(lab):
    return {c.name.split()[0]: c for c in checks.run_checks(lab, checks.NET_CHECKS)}


def failed(lab):
    return {n for n, c in run(lab).items() if not c.ok}


def test_healthy_lab_passes_all_seven():
    results = checks.run_checks(FakeLab(), checks.NET_CHECKS)
    assert [c.ok for c in results] == [True] * 7
    assert all(c.line().startswith("PASS  ") for c in results)


def test_trunk_missing_vlan_fails_check_1():
    lab = FakeLab()
    lab.set(
        "sw1", "bridge -j vlan show", [{"ifname": "eth1", "vlans": [{"vlan": 10}]}, *BRIDGE[1:]]
    )
    assert failed(lab) == {"1"}
    assert "eth1" in run(lab)["1"].detail


def test_access_port_tagged_fails_check_1():
    lab = FakeLab()
    bridge = [
        *BRIDGE[:1],
        {"ifname": "eth2", "vlans": [{"vlan": 10, "flags": ["PVID"]}]},
        *BRIDGE[2:],
    ]
    lab.set("sw1", "bridge -j vlan show", bridge)
    assert failed(lab) == {"1"}


def test_trunk_with_pvid_fails_check_1():
    lab = FakeLab()
    trunk = {
        "ifname": "eth1",
        "vlans": [{"vlan": 10, "flags": ["PVID"]}, {"vlan": 20}, {"vlan": 30}],
    }
    lab.set("sw1", "bridge -j vlan show", [trunk, *BRIDGE[1:]])
    assert failed(lab) == {"1"}


def test_fw_subinterface_down_fails_check_2():
    lab = FakeLab()
    lab.set(
        "fw",
        "ip -j addr show",
        [*FW_ADDR[:3], _iface("eth1.10", "10.10.10.1/24", "DOWN"), *FW_ADDR[4:]],
    )
    assert failed(lab) == {"2"}
    assert "eth1.10" in run(lab)["2"].detail


def test_fw_wrong_address_fails_check_2():
    lab = FakeLab()
    lab.set("fw", "ip -j addr show", [*FW_ADDR[:-1], _iface("eth2", "203.0.113.2/24")])
    assert failed(lab) == {"2"}


def test_fw_missing_interface_fails_check_2():
    lab = FakeLab()
    lab.set("fw", "ip -j addr show", FW_ADDR[:-1])
    assert "eth2 missing" in run(lab)["2"].detail


@pytest.mark.parametrize(
    "routes",
    [
        [{"dst": "default", "gateway": "172.20.23.1", "dev": "eth0"}],
        [{"dst": "default", "gateway": "10.10.10.254", "dev": "eth1"}],
        [],
        [
            {"dst": "default", "gateway": "10.10.10.1", "dev": "eth1"},
            {"dst": "default", "gateway": "172.20.23.1", "dev": "eth0"},
        ],
    ],
)
def test_bad_default_route_fails_check_3(routes):
    lab = FakeLab()
    lab.set("client1", "ip -j route show default", routes)
    assert failed(lab) == {"3"}
    assert "client1" in run(lab)["3"].detail


def test_node_down_fails_check_3_without_crashing():
    lab = FakeLab()
    lab.set("noc", "ip -j route show default", "", rc=1)
    assert failed(lab) == {"3"}
    assert "noc" in run(lab)["3"].detail


def test_unanswered_ping_fails_check_4():
    lab = FakeLab()
    lab.ping("guest1", "203.0.113.10", ok=False)
    assert failed(lab) == {"4"}
    assert "guest1 -> 203.0.113.10" in run(lab)["4"].detail


def test_guest_reaching_services_fails_check_5():
    lab = FakeLab()
    lab.ping(*checks.PING_BLOCKED, ok=True)
    assert failed(lab) == {"5"}


def test_zero_drop_counter_fails_check_5():
    lab = FakeLab()
    lab.set("fw", "nft -j list counter inet filter guest_to_services_drop", _counter(0))
    assert failed(lab) == {"5"}


def test_missing_redirect_fails_check_6():
    lab = FakeLab()
    lab.set("fw", "nft list ruleset", "table inet filter {}\n")
    assert failed(lab) == {"6"}


def test_wrong_resolution_fails_check_7():
    lab = FakeLab()
    lab.set("client1", "getent ahostsv4 good.ext.test", "172.20.23.9  STREAM good.ext.test\n")
    assert failed(lab) == {"7"}


def test_unresolvable_fails_check_7():
    lab = FakeLab()
    lab.set("client1", "getent ahostsv4 good.ext.test", "", rc=2)
    assert failed(lab) == {"7"}


@pytest.mark.parametrize("garbage", ["not json", "{}", '[{"no": "ifname"}]', "[1, 2]"])
def test_unexpected_output_fails_instead_of_crashing(garbage):
    lab = FakeLab()
    lab.set("sw1", "bridge -j vlan show", garbage)
    lab.set("fw", "ip -j addr show", garbage)
    lab.set("fw", "nft -j list counter inet filter guest_to_services_drop", garbage)
    assert {"1", "2", "5"} <= failed(lab)


def test_everything_down_reports_seven_failures():
    results = checks.run_checks(
        lambda node, argv: ExecResult(1, "", "No such container"), checks.NET_CHECKS
    )
    assert len(results) == 7
    assert not any(c.ok for c in results)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def test_wait_ready_all_ready_at_once():
    lab, clock = FakeLab(), FakeClock()
    lab.answers.update({(n, "test -f /tmp/ready"): ExecResult(0) for n in checks.NODES})
    assert checks.wait_ready(lab, 10, sleep=clock.sleep, clock=clock) == []
    assert clock.now == 0


def test_wait_ready_polls_until_ready_and_skips_ready_nodes():
    clock = FakeClock()
    calls = []

    def lab(node, argv):
        calls.append(node)
        return ExecResult(0 if node != "fw" or clock.now >= 6 else 1)

    assert checks.wait_ready(lab, 30, sleep=clock.sleep, clock=clock, interval=2) == []
    assert clock.now == 6
    assert calls.count("sw1") == 1
    assert calls.count("fw") == 4


def test_wait_ready_times_out_with_pending_nodes():
    clock = FakeClock()
    lab = FakeLab()
    lab.answers[("sw1", "test -f /tmp/ready")] = ExecResult(0)
    pending = checks.wait_ready(lab, 10, sleep=clock.sleep, clock=clock, interval=2)
    assert pending == [n for n in checks.NODES if n != "sw1"]
    assert clock.now == 10


def test_cli_check_net_exit_codes(monkeypatch, capsys):
    lab = FakeLab()
    monkeypatch.setattr(docker, "exec_in", lab)
    assert cli.main(["lab", "check", "net"]) == EXIT_OK
    assert capsys.readouterr().out.count("PASS  ") == 7
    lab.ping("client1", "10.10.10.1", ok=False)
    assert cli.main(["lab", "check", "net"]) == EXIT_FAILED
    assert "FAIL  4 reachability" in capsys.readouterr().out


def test_cli_wait_exit_codes(monkeypatch, capsys):
    monkeypatch.setattr(docker, "exec_in", lambda node, argv: ExecResult(0))
    assert cli.main(["lab", "wait", "--timeout", "1"]) == EXIT_OK
    assert "all 8 nodes ready" in capsys.readouterr().out
    monkeypatch.setattr(docker, "exec_in", lambda node, argv: ExecResult(1))
    assert cli.main(["lab", "wait", "--timeout", "0"]) == EXIT_FAILED
    assert "not ready" in capsys.readouterr().out


def test_cli_docker_missing_is_runtime_error(monkeypatch, capsys):
    def no_docker(node, argv):
        raise TlslabError("docker not found on PATH")

    monkeypatch.setattr(docker, "exec_in", no_docker)
    assert cli.main(["lab", "check", "net"]) == EXIT_RUNTIME
    assert "docker not found" in capsys.readouterr().err


def test_exec_in_without_docker_raises(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(TlslabError, match="docker not found"):
        docker.exec_in("sw1", ["true"])
