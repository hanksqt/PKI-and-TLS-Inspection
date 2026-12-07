"""The tlslab command line. Subcommands are wired up phase by phase."""

import argparse
import json
import math
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from tlslab.errors import (
    EXIT_BAD_INPUT,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_RUNTIME,
    BadInputError,
    TlslabError,
)
from tlslab.labctl import checks, checkscan, docker, report, runner, scenarios
from tlslab.policy import lint, render
from tlslab.probe import tls
from tlslab.scan import fetch as scan_fetch
from tlslab.scan import inventory as scan_inventory
from tlslab.scan import report as scan_report
from tlslab.scan import runner as scan_runner
from tlslab.squidlog import parse as squid_parse
from tlslab.squidlog import report as squid_report
from tlslab.validator import ocsp

SEVERITIES = ["low", "medium", "high", "critical"]
SCENARIOS_FILE = "verify/scenarios.yaml"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlslab", description="TLS inspection and PKI lab tooling."
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    policy = sub.add_parser("policy", help="lint or render a decryption policy")
    policy_sub = policy.add_subparsers(dest="action", required=True, metavar="ACTION")
    p = policy_sub.add_parser("lint", help="lint a decryption policy")
    p.add_argument("file", metavar="FILE")
    p = policy_sub.add_parser("render", help="render a decryption policy into Squid config")
    p.add_argument("file", metavar="FILE")
    p.add_argument("-o", "--out", metavar="OUT", help="output file (default: stdout)")

    p = sub.add_parser("scan", help="scan the certificate inventory")
    p.add_argument("--inventory", required=True, metavar="FILE")
    p.add_argument("--out-dir", metavar="DIR")
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="lowest severity that makes the exit code 1 (default: any finding)",
    )
    p.add_argument(
        "--format",
        help="comma separated: json,md,html (default: all three with --out-dir, json without)",
    )

    report = sub.add_parser("report", help="reports from lab logs")
    report_sub = report.add_subparsers(dest="kind", required=True, metavar="KIND")
    p = report_sub.add_parser("squid-log", help="decryption report from a Squid access.log")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--since", type=float, metavar="EPOCH")
    p.add_argument("--out-dir", metavar="DIR")

    probe = sub.add_parser("probe", help="probe a TLS server")
    probe_sub = probe.add_subparsers(dest="kind", required=True, metavar="KIND")
    p = probe_sub.add_parser("tls", help="TLS handshake, directly or through the proxy")
    p.add_argument("--host", required=True, metavar="H")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--proxy", metavar="HOST:PORT")
    p.add_argument("--cafile", metavar="F")
    p.add_argument("--client-cert", metavar="F")
    p.add_argument("--client-key", metavar="F")
    p.add_argument("--pin-file", metavar="F")
    p.add_argument("--path", default="/")
    p.add_argument("--timeout", type=float, default=5)

    lab = sub.add_parser("lab", help="drive the running lab")
    lab_sub = lab.add_subparsers(dest="action", required=True, metavar="ACTION")
    p = lab_sub.add_parser("wait", help="wait until every node is ready")
    p.add_argument("--timeout", type=float, default=240)
    p = lab_sub.add_parser("check", help="network, web or PKI checks")
    p.add_argument("what", choices=["net", "web", "pki"])
    p = lab_sub.add_parser("scenarios", help="run the scenario matrix")
    p.add_argument("--group", choices=["core", "routing", "break", "slow", "all"], default="core")
    p.add_argument("--mode", choices=["explicit", "intercept", "both"], default="both")
    p.add_argument("--only", metavar="S01,S02")
    p.add_argument("--report", metavar="FILE")
    p = lab_sub.add_parser("policy-apply", help="render a policy and load it into Squid")
    p.add_argument("file", metavar="FILE")
    p = lab_sub.add_parser("check-scan", help="compare a scan report with expected findings")
    p.add_argument("report_json", metavar="REPORT_JSON")
    p.add_argument("expected_yaml", metavar="EXPECTED_YAML")

    return parser


def _not_implemented(args: argparse.Namespace) -> int:
    name = " ".join(getattr(args, k) for k in ("command", "action", "kind") if hasattr(args, k))
    print(f"tlslab: {name}: not implemented", file=sys.stderr)
    return EXIT_RUNTIME


def _report(results: list[checks.Check]) -> int:
    for r in results:
        print(r.line())
    return EXIT_OK if all(r.ok for r in results) else EXIT_FAILED


def _lab(args: argparse.Namespace) -> int:
    if args.action == "wait":
        pending = checks.wait_ready(docker.exec_in, args.timeout)
        if pending:
            print(f"FAIL  lab wait: not ready after {args.timeout:g}s: {', '.join(pending)}")
            return EXIT_FAILED
        print(f"PASS  lab wait: all {len(checks.NODES)} nodes ready")
        return EXIT_OK
    if args.action == "scenarios":
        return _scenarios(args)
    if args.action == "policy-apply":
        took = runner.policy_apply(args.file, docker.exec_in)
        print(f"PASS  policy-apply: {args.file} loaded in {took:.1f}s")
        return EXIT_OK
    if args.action == "check-scan":
        results = checkscan.check_files(args.report_json, args.expected_yaml)
        for ok, text in results:
            print(f"{'PASS' if ok else 'FAIL'}  {text}")
        passed = sum(ok for ok, _ in results)
        print(f"check-scan: {passed}/{len(results)} match {args.expected_yaml}")
        return EXIT_OK if passed == len(results) else EXIT_FAILED
    if args.action == "check" and args.what in ("net", "web"):
        suite = {"net": checks.NET_CHECKS, "web": checks.WEB_CHECKS}[args.what]
        return _report(checks.run_checks(docker.exec_in, suite))
    return _not_implemented(args)


def _scenarios(args: argparse.Namespace) -> int:
    suite = scenarios.load_suite_file(SCENARIOS_FILE)
    only = [s.strip() for s in args.only.split(",") if s.strip()] if args.only else None
    picked = runner.select(suite, args.group, args.mode, only)
    if not picked:
        raise BadInputError(f"no scenarios match group={args.group} mode={args.mode}")
    lab = runner.Lab(
        exec=docker.exec_in,
        host=docker.host_exec,
        apply_policy=lambda path: runner.policy_apply(path, docker.exec_in),
    )
    outcomes = runner.run_all(
        lab, suite, picked, on_result=lambda o: print(report.line(o), flush=True)
    )
    title = f"group {args.group}, mode {args.mode}" + (f", only {args.only}" if only else "")
    if args.report:
        render.write_atomic(args.report, report.markdown(outcomes, title))
    passed = sum(o.ok for o in outcomes)
    print(
        f"{passed}/{len(outcomes)} passed" + (f", report in {args.report}" if args.report else "")
    )
    return EXIT_OK if passed == len(outcomes) else EXIT_FAILED


def _scan(args: argparse.Namespace) -> int:
    try:
        formats = scan_report.parse_formats(args.format)
    except ValueError as exc:
        raise BadInputError(str(exc)) from exc
    if not args.out_dir:
        if args.format and len(formats) > 1:
            raise BadInputError("more than one --format needs --out-dir")
        formats = formats if args.format else ["json"]
    inv = scan_inventory.load_inventory_file(args.inventory)
    trust = scan_runner.load_trust(inv)
    scan_fetch.require_unverified_chain()
    net = scan_runner.Net(tls=scan_fetch.tls_chain, get=scan_fetch.http_get, post=ocsp.http_fetch)

    def progress(r) -> None:
        codes = ", ".join(f.code for f in r.findings) or "ok"
        print(f"scan: {r.target.key}: {codes}", file=sys.stderr, flush=True)

    doc = scan_report.document(
        scan_runner.scan(inv, trust, net, progress), args.inventory, args.fail_on or "low"
    )
    if not args.out_dir:
        sys.stdout.write(scan_report.RENDER[formats[0]](doc))
        return doc["summary"]["exit_code"]
    out = _out_dir(args.out_dir)
    for fmt in formats:
        render.write_atomic(str(out / f"scan.{fmt}"), scan_report.RENDER[fmt](doc))
    counts = ", ".join(f"{n} {sev}" for sev, n in doc["summary"]["findings"].items())
    print(
        f"scan: {len(doc['targets'])} targets, {len(doc['crls'])} CRLs, {counts}; wrote {', '.join(f'scan.{f}' for f in formats)} to {out}"
    )
    return doc["summary"]["exit_code"]


def _out_dir(path: str) -> Path:
    out = Path(path)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise TlslabError(f"cannot create {out}: {exc.strerror or exc}") from exc
    return out


def _squid_log(args: argparse.Namespace) -> int:
    if args.since is not None and not math.isfinite(args.since):
        raise BadInputError("--since wants an epoch time in seconds")
    try:
        with open(args.file, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as exc:
        raise BadInputError(f"cannot read {args.file}: {exc.strerror or exc}") from exc
    entries, skipped = squid_parse.parse_lines(text)
    if skipped and not entries:
        raise BadInputError(f"{args.file}: no line is in the tlsinspect format ({skipped} lines)")
    doc = squid_report.document(entries, skipped, args.file, datetime.now(UTC), args.since)
    if not args.out_dir:
        sys.stdout.write(squid_report.to_markdown(doc))
        return EXIT_OK
    out = _out_dir(args.out_dir)
    for fmt, render_doc in squid_report.RENDER.items():
        render.write_atomic(str(out / f"decryption.{fmt}"), render_doc(doc))
    counts = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in doc["outcomes"].items())
    print(
        f"report: {doc['sessions']} TLS sessions ({counts}); wrote decryption.json, decryption.md to {out}"
    )
    return EXIT_OK


def _load_pins(path: str) -> dict[str, str]:
    try:
        with open(path, encoding="utf-8") as f:
            pins = json.load(f)
    except (OSError, ValueError) as exc:
        raise BadInputError(f"pin file {path}: {exc}") from exc
    if not isinstance(pins, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in pins.items()
    ):
        raise BadInputError(f"pin file {path}: want a JSON object of host to base64 SPKI hash")
    return pins


def _probe(args: argparse.Namespace) -> int:
    if args.proxy is not None:
        try:
            tls.split_proxy(args.proxy)
        except ValueError as exc:
            raise BadInputError(str(exc)) from exc
    if (args.client_cert is None) != (args.client_key is None):
        raise BadInputError("--client-cert and --client-key go together")
    pins = _load_pins(args.pin_file) if args.pin_file else None
    try:
        result = tls.probe(
            args.host,
            args.port,
            proxy=args.proxy,
            cafile=args.cafile,
            client_cert=args.client_cert,
            client_key=args.client_key,
            pins=pins,
            path=args.path,
            timeout=args.timeout,
        )
    except OSError as exc:  # connection failures are caught inside; this is cafile/cert loading
        raise BadInputError(f"cannot load CA file or client cert: {exc}") from exc
    print(json.dumps(asdict(result)))
    return EXIT_FAILED if result.error else EXIT_OK


def _policy(args: argparse.Namespace) -> int:
    if args.action == "lint":
        _, findings, _ = lint.lint_file(args.file)
        for f in findings:
            print(f.line())
        print(lint.summary(findings))
        return EXIT_BAD_INPUT if any(f.is_error for f in findings) else EXIT_OK
    text, findings = render.render_file(args.file)
    for f in findings:
        print(f.line(), file=sys.stderr)
    if text is None:
        print(f"tlslab: {args.file}: {lint.summary(findings)}", file=sys.stderr)
        return EXIT_BAD_INPUT
    if args.out:
        render.write_atomic(args.out, text)
    else:
        sys.stdout.write(text)
    return EXIT_OK


HANDLERS = {"lab": _lab, "policy": _policy, "probe": _probe, "report": _squid_log, "scan": _scan}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return HANDLERS.get(args.command, _not_implemented)(args)
    except TlslabError as exc:
        print(f"tlslab: {exc}", file=sys.stderr)
        return exc.exit_code
