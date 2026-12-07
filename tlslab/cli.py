"""The tlslab command line. Subcommands are wired up phase by phase."""

import argparse
import sys

from tlslab.errors import EXIT_RUNTIME

SEVERITIES = ["low", "medium", "high", "critical"]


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
    p.add_argument("--fail-on", choices=SEVERITIES)
    p.add_argument("--format", help="comma separated: json,md,html")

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
    p.add_argument("--group", choices=["core", "routing", "break", "slow", "all"])
    p.add_argument("--mode", choices=["explicit", "intercept", "both"])
    p.add_argument("--only", metavar="S01,S02")
    p.add_argument("--report", metavar="FILE")
    p = lab_sub.add_parser("policy-apply", help="render a policy and load it into Squid")
    p.add_argument("file", metavar="FILE")
    p = lab_sub.add_parser("check-scan", help="compare a scan report with expected findings")
    p.add_argument("report_json", metavar="REPORT_JSON")
    p.add_argument("expected_yaml", metavar="EXPECTED_YAML")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    name = " ".join(getattr(args, k) for k in ("command", "action", "kind") if hasattr(args, k))
    print(f"tlslab: {name}: not implemented", file=sys.stderr)
    return EXIT_RUNTIME
