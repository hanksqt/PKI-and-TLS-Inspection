"""tlslab-validator: Squid's cert validator helper (stdin/stdout). Runs on Python 3.12.

Echoes every error Squid found, then adds OCSP's verdict on the leaf:
REVOKED adds X509_V_ERR_CERT_REVOKED. Unknown (no answer, bad answer, responder down)
adds X509_V_ERR_UNABLE_TO_GET_CRL so the profile's revocation_unknown decides. Squid
may not know OpenSSL's OCSP-specific error names, so the lab reuses the CRL one.
"""

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import BinaryIO

from cryptography import x509

from tlslab.errors import EXIT_OK
from tlslab.validator import ocsp
from tlslab.validator.protocol import (
    CertError,
    ProtocolError,
    Request,
    format_broken,
    format_response,
    parse_body,
    read_message,
)

REVOKED = "X509_V_ERR_CERT_REVOKED"
UNKNOWN = "X509_V_ERR_UNABLE_TO_GET_CRL"

Checker = Callable[[x509.Certificate, Sequence[x509.Certificate]], ocsp.Status]
Log = Callable[[str], None]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlslab-validator", description="Squid certificate validator helper with OCSP."
    )
    parser.add_argument(
        "--unknown",
        choices=["report", "ignore"],
        default="report",
        help="report an unknown OCSP status to Squid as X509_V_ERR_UNABLE_TO_GET_CRL, or ignore it",
    )
    parser.add_argument(
        "--timeout", type=float, default=3, help="OCSP responder timeout in seconds"
    )
    parser.add_argument("--debug", action="store_true", help="log each request's fields")
    return parser


def _load(req: Request, key: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(req.certs[key].encode())
    except ValueError as exc:
        raise ProtocolError(f"{key} is not a PEM certificate", req.channel) from exc


def _index(key: str) -> int:
    return int(key.split("_", 1)[1])


def decide(req: Request, checker: Checker, unknown: str, log: Log) -> list[CertError]:
    out = list(req.errors)
    host = req.fields.get("host", "-")
    if "cert_0" not in req.certs or "cert_1" not in req.certs:
        log(f"host={host} ocsp=skipped (no issuer in the chain) errors={_names(out)}")
        return out
    leaf = _load(req, "cert_0")
    chain = [_load(req, k) for k in sorted(req.certs, key=_index) if k != "cert_0"]
    status = checker(leaf, chain)
    have = {(e.name, e.cert) for e in out}
    if status.state == "revoked" and (REVOKED, "cert_0") not in have:
        out.append(CertError(REVOKED, "cert_0", f"OCSP: revoked ({status.detail})"))
    elif status.state == "unknown" and unknown == "report" and (UNKNOWN, "cert_0") not in have:
        out.append(CertError(UNKNOWN, "cert_0", f"OCSP status unknown: {status.detail}"))
    detail = f" ({status.detail})" if status.detail else ""
    log(
        f"host={host} serial={leaf.serial_number:#x} ocsp={status.state}{detail} errors={_names(out)}"
    )
    return out


def _names(errors: list[CertError]) -> str:
    return ",".join(e.name for e in errors) or "-"


def serve(
    stdin: BinaryIO, stdout: BinaryIO, handle: Callable[[Request], list[CertError]], log: Log
) -> None:
    """Answer requests until EOF. Never dies on a bad request: Squid gets BH and we keep reading."""
    while True:
        try:
            msg = read_message(stdin)
        except ProtocolError as exc:
            log(f"bad request: {exc}")
            if exc.channel is not None:
                stdout.write(format_broken(exc.channel, str(exc)))
                stdout.flush()
            continue
        if msg is None:
            return
        channel, body = msg
        try:
            reply = format_response(channel, handle(parse_body(channel, body)))
        except ProtocolError as exc:
            log(f"bad request: {exc}")
            reply = format_broken(channel, str(exc))
        except Exception as exc:  # noqa: BLE001 - a crash would take the helper away from Squid
            log(f"internal error: {type(exc).__name__}: {exc}")
            reply = format_broken(channel, f"internal error: {type(exc).__name__}")
        stdout.write(reply)
        stdout.flush()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0:
        build_parser().error("--timeout must be positive")

    def log(message: str) -> None:
        print(f"tlslab-validator: {message}", file=sys.stderr, flush=True)

    def checker(leaf: x509.Certificate, chain: Sequence[x509.Certificate]) -> ocsp.Status:
        return ocsp.check(leaf, chain, ocsp.http_fetch, datetime.now(UTC), args.timeout)

    def handle(req: Request) -> list[CertError]:
        if args.debug:
            log(
                f"request {req.channel}: {req.fields} certs={sorted(req.certs)} errors={_names(req.errors)}"
            )
        return decide(req, checker, args.unknown, log)

    try:
        serve(sys.stdin.buffer, sys.stdout.buffer, handle, log)
    except (BrokenPipeError, KeyboardInterrupt):
        pass  # Squid closed our pipes on shutdown or reconfigure
    return EXIT_OK
