"""Scenario runner: probes, laptop and node commands, policy swaps, and expectations.

All I/O goes through an injected Lab, so tests drive the whole engine with a fake.
"""

import json
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from tlslab.errors import BadInputError, TlslabError
from tlslab.labctl.docker import ExecResult
from tlslab.labctl.scenarios import Scenario, Step, Suite
from tlslab.policy import lint, render
from tlslab.squidlog.parse import LogEntry, parse_lines

ACCESS_LOG = "/var/log/squid/access.log"
CACHE_LOG = "/var/log/squid/cache.log"
SQUID_CONF = "/etc/squid/squid.conf"
POLICY_OUT = "build/squid/policy.conf"
SQUID_LOG_WAIT = 5.0  # Squid logs a transaction when it ends, so give it a moment
RECONFIGURE_TIMEOUT = 15.0
RECONFIGURED = "Accepting SSL bumped HTTP Socket connections"

Executor = Callable[[str, list[str]], ExecResult]


@dataclass
class Lab:
    exec: Executor  # (node, argv) inside a lab container
    host: Callable[[list[str]], ExecResult]  # a command on the laptop, from the repo root
    apply_policy: Callable[[str], None]
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Outcome:
    id: str
    title: str
    mode: str
    ok: bool
    problems: list[str] = field(default_factory=list)
    observed: str = ""
    timings: dict[str, float] = field(default_factory=dict)


class StepFailed(Exception):
    pass


@dataclass
class _Run:
    lab: Lab
    mode: str
    proxy: str
    saved: dict[str, dict] = field(default_factory=dict)
    timings: dict[str, float] = field(default_factory=dict)
    observed: str = ""


def select(
    suite: Suite, group: str, mode: str, only: list[str] | None
) -> list[tuple[Scenario, str]]:
    """Scenario and mode pairs to run. --only picks IDs and overrides --group."""
    wanted = ("explicit", "intercept") if mode == "both" else (mode,)
    if only:
        unknown = sorted(set(only) - {s.id for s in suite.scenarios})
        if unknown:
            raise BadInputError(f"unknown scenario id(s): {', '.join(unknown)}")
    picked = []
    for s in suite.scenarios:
        if only and s.id not in only:
            continue
        if not only and group != "all" and s.group != group:
            continue
        if s.modes:
            picked += [(s, m) for m in s.modes if m in wanted]
        else:
            picked.append((s, "-"))
    return picked


def probe_argv(step: Step, mode: str, proxy: str) -> list[str]:
    p = step.probe
    argv = ["tlslab", "probe", "tls", "--host", p.host, "--port", str(p.port), "--path", p.path]
    if mode == "explicit" and not p.direct:
        argv += ["--proxy", proxy]
    if p.pin_file:
        argv += ["--pin-file", p.pin_file]
    if p.client_cert:
        argv += ["--client-cert", p.client_cert, "--client-key", p.client_key]
    return argv


def _first_line(res: ExecResult) -> str:
    lines = (res.err or res.out).strip().splitlines()
    return lines[-1] if lines else f"exit {res.rc}"


def run_probe(run: _Run, step: Step) -> dict:
    res = run.lab.exec(step.probe.node, probe_argv(step, run.mode, run.proxy))
    try:
        doc = json.loads(res.out)
    except json.JSONDecodeError:
        doc = None
    if res.rc not in (0, 1) or not isinstance(doc, dict):
        raise StepFailed(f"probe from {step.probe.node} failed: {_first_line(res)}")
    return doc


def observe(r: dict) -> str:
    parts = [f"verified={r.get('verified')}"]
    for key, label in (("verify_code", "code"), ("issuer_cn", "issuer"), ("http_status", "status")):
        if r.get(key) is not None:
            parts.append(f"{label}={r[key]}")
    for key in ("pin_ok", "squid_tls_code", "error"):
        if r.get(key) is not None:
            parts.append(f"{key}={r[key]}")
    return " ".join(parts)


def probe_problems(r: dict, expect: dict, saved: dict[str, dict]) -> list[str]:
    problems = []
    for key, want in expect.items():
        if key == "squid":
            continue
        if key == "body_contains":
            if want not in (r.get("body_snippet") or ""):
                problems.append(f"body {r.get('body_snippet')!r} lacks {want!r}")
        elif key == "serial_differs_from":
            before = saved.get(want, {}).get("serial")
            if before is None or r.get("serial") == before:
                problems.append(f"serial {r.get('serial')} same as {want} ({before})")
        elif r.get(key) != want:
            problems.append(f"{key}={r.get(key)!r}, want {want!r}")
    return problems


def squid_entries(lab: Lab, since: float, host: str) -> list[LogEntry]:
    res = lab.exec("fw", ["tail", "-n", "5000", ACCESS_LOG])
    if res.rc != 0:
        raise StepFailed(f"cannot read fw {ACCESS_LOG}: {_first_line(res)}")
    entries, _ = parse_lines(res.out)
    # Squid logs millisecond timestamps, so allow a second of rounding before `since`.
    return [e for e in entries if e.ts >= since - 1.0 and e.sni == host]


def squid_problems(entries: list[LogEntry], host: str, want: dict) -> list[str]:
    if want.get("absent"):
        return [f"squid logged {len(entries)} line(s) for {host}, want none"] if entries else []
    problems = []
    if "bump" in want and not any(e.bump == want["bump"] for e in entries):
        seen = sorted({str(e.bump) for e in entries}) or ["no lines"]
        problems.append(f"squid bump {', '.join(seen)}, want {want['bump']}")
    err = want.get("cert_errors_contains")
    if err and not any(err in e.error_names for e in entries):
        seen = sorted({n for e in entries for n in e.error_names}) or ["none"]
        problems.append(f"squid cert_errors {', '.join(seen)}, want {err}")
    return problems


def check_squid(run: _Run, since: float, host: str, want: dict) -> list[str]:
    """Poll the access log briefly: absent is checked once the wait is over."""
    lab = run.lab
    deadline = lab.clock() + SQUID_LOG_WAIT
    while True:
        problems = squid_problems(squid_entries(lab, since, host), host, want)
        if want.get("absent"):
            if problems or lab.clock() >= deadline:
                return problems
        elif not problems or lab.clock() >= deadline:
            return problems
        lab.sleep(0.5)


def probe_step(run: _Run, step: Step) -> None:
    lab = run.lab

    def attempt() -> tuple[dict | None, list[str]]:
        since = lab.clock()
        try:
            r = run_probe(run, step)
        except StepFailed as exc:
            return None, [str(exc)]
        run.observed = observe(r)
        problems = probe_problems(r, step.expect, run.saved)
        if not problems and "squid" in step.expect:
            problems = check_squid(run, since, step.probe.host, step.expect["squid"])
        return r, problems

    if step.eventually:
        ev = step.eventually
        t0 = lab.clock()
        while True:
            r, problems = attempt()
            elapsed = lab.clock() - t0
            if not problems:
                if ev.record:
                    run.timings[ev.record] = round(elapsed, 1)
                break
            if elapsed >= ev.timeout:
                raise StepFailed(
                    f"{step.probe.host} not within {ev.timeout:g}s: {'; '.join(problems)}"
                )
            lab.sleep(ev.interval)
    else:
        r, problems = attempt()
        if problems:
            raise StepFailed(f"{step.probe.host}: {'; '.join(problems)}")
    if step.probe.save_as:
        run.saved[step.probe.save_as] = r


def counter(lab: Lab, name: str) -> int:
    res = lab.exec("fw", ["nft", "-j", "list", "counter", "inet", "filter", name])
    try:
        items = json.loads(res.out)["nftables"]
        return next(i["counter"]["packets"] for i in items if "counter" in i)
    except (json.JSONDecodeError, KeyError, TypeError, StopIteration) as exc:
        raise StepFailed(f"cannot read nft counter {name}: {_first_line(res)}") from exc


TCP_CONNECT = "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), float(sys.argv[3]))"
UDP_SEND = (
    "import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM)"
    ".sendto(b'tlslab', (sys.argv[1], int(sys.argv[2])))"
)


def net_step(run: _Run, step: Step) -> None:
    lab, net, expect = run.lab, step.net, step.expect
    name = expect.get("counter_increases")
    before = counter(lab, name) if name else None
    code = TCP_CONNECT if step.kind == "tcp_connect" else UDP_SEND
    res = lab.exec(net.node, ["python3", "-c", code, net.host, str(net.port), str(net.timeout)])
    problems = []
    run.observed = f"{step.kind} {net.host}:{net.port} rc={res.rc}"
    if "connected" in expect and (res.rc == 0) != expect["connected"]:
        problems.append(f"connected={res.rc == 0}, want {expect['connected']}")
    if name:
        after = counter(lab, name)
        run.observed += f" {name} {before}->{after}"
        if after <= before:
            problems.append(f"{name} stayed at {after}")
    if problems:
        raise StepFailed(f"{net.host}:{net.port}: {'; '.join(problems)}")


def scan_check(out: str, want: dict) -> str:
    """The finding named in scan_expect must be in the scan report the step printed."""
    try:
        doc = json.loads(out)
        if "crl" in want:
            name = want["crl"]
            items = {c["url"]: c["findings"] for c in doc["crls"]}
        else:
            name = want["target"]
            items = {t["key"]: t["findings"] for t in doc["targets"]}
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise StepFailed(f"scan output is not a scan report ({exc})") from exc
    if name not in items:
        raise StepFailed(f"scan report has no {name}")
    found = [f for f in items[name] if f.get("code") == want["code"]]
    seen = ", ".join(f"{f.get('code')} ({f.get('severity')})" for f in items[name]) or "no findings"
    if not found or (
        "severity" in want and all(f.get("severity") != want["severity"] for f in found)
    ):
        wanted = want["code"] + (f" ({want['severity']})" if "severity" in want else "")
        raise StepFailed(f"scan: {name} has {seen}, want {wanted}")
    return f"scan {name}: {seen}"


def run_step(run: _Run, step: Step) -> None:
    lab = run.lab
    if step.kind == "probe":
        probe_step(run, step)
    elif step.kind in ("tcp_connect", "udp_send"):
        net_step(run, step)
    elif step.kind == "host":
        res = lab.host(shlex.split(step.command))
        if res.rc != 0:
            raise StepFailed(f"host `{step.command}` exited {res.rc}: {_first_line(res)}")
    elif step.kind == "node":
        res = lab.exec(step.node, ["sh", "-c", step.command])
        if step.scan_expect is not None:
            if res.rc not in (0, 1):  # a scan with findings exits 1
                raise StepFailed(
                    f"{step.node} `{step.command}` exited {res.rc}: {_first_line(res)}"
                )
            run.observed = scan_check(res.out, step.scan_expect)
        elif res.rc != 0:
            raise StepFailed(f"{step.node} `{step.command}` exited {res.rc}: {_first_line(res)}")
    elif step.kind == "apply_policy":
        try:
            lab.apply_policy(step.policy)
        except TlslabError as exc:
            raise StepFailed(f"apply_policy {step.policy}: {exc}") from exc


def run_scenario(lab: Lab, scenario: Scenario, mode: str, proxy: str) -> Outcome:
    run = _Run(lab, mode, proxy)
    problems = []
    try:
        for step in scenario.steps:
            run_step(run, step)
    except StepFailed as exc:
        problems.append(str(exc))
    for step in scenario.cleanup:  # always, even after a failure
        try:
            run_step(run, step)
        except StepFailed as exc:
            problems.append(f"cleanup: {exc}")
    return Outcome(
        scenario.id, scenario.title, mode, not problems, problems, run.observed, run.timings
    )


def run_all(lab: Lab, suite: Suite, picked, on_result=None) -> list[Outcome]:
    outcomes = []
    for scenario, mode in picked:
        outcome = run_scenario(lab, scenario, mode, suite.proxy)
        outcomes.append(outcome)
        if on_result:
            on_result(outcome)
    return outcomes


def policy_apply(
    path: str,
    exec_: Executor,
    out: str = POLICY_OUT,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> float:
    """Lint, render into build/squid, check Squid parses it, reconfigure, wait for it.

    Restores the previous include if Squid rejects the new one. Returns seconds taken.
    """
    text, findings = render.render_file(path)
    if text is None:
        raise BadInputError(f"{path}: {lint.summary(findings)}")
    target = Path(out)
    old = target.read_text(encoding="utf-8") if target.exists() else None
    render.write_atomic(out, text)
    parsed = exec_("fw", ["squid", "-k", "parse", "-f", SQUID_CONF])
    if parsed.rc != 0:
        if old is not None:
            render.write_atomic(out, old)
        raise TlslabError(f"squid rejected {path}, previous policy restored: {_first_line(parsed)}")
    start = clock()
    before = _reconfigure_count(exec_)
    res = exec_("fw", ["squid", "-k", "reconfigure", "-f", SQUID_CONF])
    if res.rc != 0:
        raise TlslabError(f"squid -k reconfigure failed: {_first_line(res)}")
    while _reconfigure_count(exec_) <= before:
        if clock() - start >= RECONFIGURE_TIMEOUT:
            raise TlslabError(f"no reconfigure in {CACHE_LOG} after {RECONFIGURE_TIMEOUT:g}s")
        sleep(0.25)
    return clock() - start


def _reconfigure_count(exec_: Executor) -> int:
    res = exec_("fw", ["grep", "-c", RECONFIGURED, CACHE_LOG])
    out = res.out.strip()
    if res.rc not in (0, 1) or not out.isdigit():
        raise TlslabError(f"cannot read fw {CACHE_LOG}: {_first_line(res)}")
    return int(out)
