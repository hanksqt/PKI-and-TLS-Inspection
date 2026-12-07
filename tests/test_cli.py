import pytest

from tlslab import cli
from tlslab.errors import EXIT_RUNTIME
from tlslab.validator import helper

# Every subcommand path from PROJECT_SPEC 3.3.
SUBCOMMANDS = [
    [],
    ["policy"],
    ["policy", "lint"],
    ["policy", "render"],
    ["scan"],
    ["report"],
    ["report", "squid-log"],
    ["probe"],
    ["probe", "tls"],
    ["lab"],
    ["lab", "wait"],
    ["lab", "check"],
    ["lab", "scenarios"],
    ["lab", "policy-apply"],
    ["lab", "check-scan"],
]

# One valid invocation per leaf command; each must parse and report "not implemented".
INVOCATIONS = [
    ["policy", "lint", "p.yaml"],
    ["policy", "render", "p.yaml", "-o", "out.conf"],
    ["scan", "--inventory", "inv.yaml", "--fail-on", "high", "--format", "json,md"],
    ["report", "squid-log", "access.log", "--since", "1700000000"],
    ["probe", "tls", "--host", "good.ext.test", "--proxy", "proxy.corp.test:3128"],
    ["lab", "wait", "--timeout", "10"],
    ["lab", "check", "net"],
    ["lab", "scenarios", "--group", "core", "--mode", "both", "--only", "S01,S02"],
    ["lab", "policy-apply", "p.yaml"],
    ["lab", "check-scan", "scan.json", "expected.yaml"],
]


@pytest.mark.parametrize("path", SUBCOMMANDS, ids=lambda p: " ".join(p) or "tlslab")
def test_help(path, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([*path, "--help"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("usage: tlslab")


@pytest.mark.parametrize("argv", INVOCATIONS, ids=lambda a: " ".join(a[:2]))
def test_not_implemented(argv, capsys):
    assert cli.main(argv) == EXIT_RUNTIME
    assert "not implemented" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["policy"],
        ["lab", "check", "dns"],
        ["scan"],
        ["scan", "--inventory", "i", "--fail-on", "x"],
    ],
)
def test_usage_errors(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


def test_validator_help(capsys):
    with pytest.raises(SystemExit) as exc:
        helper.main(["--help"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("usage: tlslab-validator")


def test_validator_not_implemented(capsys):
    assert helper.main(["--unknown", "ignore", "--timeout", "1", "--debug"]) == EXIT_RUNTIME
    assert "not implemented" in capsys.readouterr().err


def test_validator_rejects_bad_unknown():
    with pytest.raises(SystemExit) as exc:
        helper.main(["--unknown", "soft"])
    assert exc.value.code == 2
