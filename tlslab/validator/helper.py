"""tlslab-validator: Squid's cert validator helper (stdin/stdout). Runs on Python 3.12."""

import argparse
import sys

from tlslab.errors import EXIT_RUNTIME


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlslab-validator", description="Squid certificate validator helper with OCSP."
    )
    parser.add_argument("--unknown", choices=["report", "ignore"], default="report")
    parser.add_argument("--timeout", type=float, default=3)
    parser.add_argument("--debug", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    print("tlslab-validator: not implemented", file=sys.stderr)
    return EXIT_RUNTIME
