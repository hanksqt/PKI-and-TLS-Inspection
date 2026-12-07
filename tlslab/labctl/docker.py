"""Run commands in lab containers. The only place labctl touches Docker."""

import subprocess
from dataclasses import dataclass

from tlslab.errors import TlslabError

PREFIX = "clab-tlslab-"


@dataclass(frozen=True)
class ExecResult:
    rc: int
    out: str = ""
    err: str = ""


def exec_in(node: str, argv: list[str], timeout: float = 30) -> ExecResult:
    """`docker exec clab-tlslab-<node> argv...`; a missing container is just rc != 0."""
    try:
        proc = subprocess.run(
            ["docker", "exec", PREFIX + node, *argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise TlslabError("docker not found on PATH") from exc
    except subprocess.TimeoutExpired:
        return ExecResult(124, "", f"timed out after {timeout:g}s")
    return ExecResult(proc.returncode, proc.stdout, proc.stderr)


def host_exec(argv: list[str], timeout: float = 300) -> ExecResult:
    """Run a command on the laptop (scenario `host:` steps), from the current directory."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        return ExecResult(127, "", str(exc))
    except subprocess.TimeoutExpired:
        return ExecResult(124, "", f"timed out after {timeout:g}s")
    return ExecResult(proc.returncode, proc.stdout, proc.stderr)
