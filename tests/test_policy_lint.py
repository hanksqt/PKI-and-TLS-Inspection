"""Policy loader and lint: every code fails on a bad policy and stays quiet on the default one."""

import copy
from pathlib import Path

import pytest
import yaml

from tlslab import cli
from tlslab.errors import EXIT_BAD_INPUT, EXIT_OK
from tlslab.policy.lint import lint, lint_file, summary
from tlslab.policy.loader import load_data, load_text, valid_cidr, valid_hostname

REPO = Path(__file__).resolve().parent.parent
DEFAULT = yaml.safe_load((REPO / "policy/decryption.yaml").read_text())


def codes(data) -> set[str]:
    policy, findings = load_data(data)
    if policy is not None:
        findings += lint(policy)
    return {f.code for f in findings}


def mutate(fn):
    data = copy.deepcopy(DEFAULT)
    fn(data)
    return codes(data)


def test_default_policy_only_warns_about_empty_category():
    _, findings, _ = lint_file(str(REPO / "policy/decryption.yaml"))
    assert [(f.code, f.path) for f in findings] == [("W101", "categories.health-and-medicine")]
    assert summary(findings) == "0 errors, 1 warning (W101 health-and-medicine is empty)"


@pytest.mark.parametrize(
    "demo", sorted((REPO / "policy/demos").glob("*.yaml")), ids=lambda p: p.stem
)
def test_demo_policies_lint_clean(demo):
    _, findings, _ = lint_file(str(demo))
    assert not any(f.is_error for f in findings)


# One case per code: (code, mutation). Each must add exactly that code to the default policy.
CASES = [
    ("E000", lambda d: d.update(rules="not a list")),
    ("E000", lambda d: d.pop("trust")),
    ("E000", lambda d: d["rules"][0].update(reason="line one\nssl_bump splice step2 all")),
    ("E000", lambda d: d["trust"].update(crl_file="/etc/squid/pki/x.pem crlfile=/etc/passwd")),
    ("E000", lambda d: d["rules"][0].update(priority=1)),
    ("E000", lambda d: d["zones"].update(corp="10.10.10.0/24")),
    ("E001", lambda d: d.update(extra=True)),
    ("E002", lambda d: d.update(version=2)),
    ("E002", lambda d: d.update(version=True)),
    ("E003", lambda d: d["rules"][1].update(name="block-malware")),
    ("E004", lambda d: d["rules"][0].update(action="bump")),
    ("E005", lambda d: d["rules"][0]["match"].update(port=[443])),
    ("E005", lambda d: d["rules"][5]["match"].update(zone=["corp"])),
    ("E005", lambda d: d["rules"][5].update(match={"any": False})),
    ("E005", lambda d: d["rules"][0].update(match={})),
    ("E005", lambda d: d["rules"][3].update(match={"sni": []})),
    ("E006", lambda d: d["rules"][1]["match"].update(zone=["dmz"])),
    ("E007", lambda d: d["rules"][0]["match"].update(category=["gambling"])),
    ("E008", lambda d: d["zones"].update(corp=["10.10.10.1/24"])),
    ("E008", lambda d: d["zones"].update(corp=["10.10.10.0"])),
    ("E009", lambda d: d["rules"][3]["match"].update(sni=["bad_name.ext.test"])),
    ("E009", lambda d: d["categories"].update(malware=["-bad.ext.test"])),
    ("E010", lambda d: d["rules"].pop()),
    (
        "E011",
        lambda d: d["rules"].append(
            {"name": "late", "match": {"sni": ["x.test"]}, "action": "decrypt"}
        ),
    ),
    ("E012", lambda d: d["profile"].update(expired="ignore")),
    ("E012", lambda d: d["profile"].update(weak_key="block")),
    ("E012", lambda d: d["profile"].update(revocation_unknown="forward-untrust")),
    ("E012", lambda d: d["profile"].update(min_tls_version="1.4")),
    ("E013", lambda d: d["revocation"].update(method="crlite")),
    ("E014", lambda d: d["rules"][0].update(name="Block_Malware")),
    ("E014", lambda d: d["rules"][0].update(name="x" * 42)),
    ("E015", lambda d: d["revocation"].update(validator_ttl="1 minute")),
    ("E015", lambda d: d["revocation"].update(validator_ttl=60)),
    ("W101", lambda d: d["categories"].update(gambling=[])),
    ("W102", lambda d: d["categories"].update(malware=[])),
    ("W103", lambda d: d["profile"].update(revoked="allow")),
]


@pytest.mark.parametrize(
    ("code", "change"), CASES, ids=[f"{c}-{i}" for i, (c, _) in enumerate(CASES)]
)
def test_each_code_fires(code, change):
    assert code in mutate(change)


def test_every_code_has_a_case():
    assert {c for c, _ in CASES} == {f"E{n:03d}" for n in range(16)} | {"W101", "W102", "W103"}


def test_all_problems_collected_with_paths():
    data = copy.deepcopy(DEFAULT)
    data["zones"]["corp"] = ["10.10.10.1/24", "nope"]
    data["rules"][3]["match"]["sni"] = ["ok.test", "bad name"]
    data["revocation"]["method"] = "x"
    _, findings = load_data(data)
    paths = {(f.code, f.path) for f in findings}
    assert {
        ("E008", "zones.corp[0]"),
        ("E008", "zones.corp[1]"),
        ("E009", "rules[3].match.sni[1]"),
        ("E013", "revocation.method"),
    } <= paths


def test_not_yaml_and_not_a_mapping():
    assert [f.code for f in load_text("rules: [")[1]] == ["E000"]
    assert [f.code for f in load_text("- a list")[1]] == ["E000"]


def test_ocsp_method_does_not_need_crl_file():
    data = copy.deepcopy(DEFAULT)
    data["revocation"]["method"] = "ocsp"
    del data["trust"]["crl_file"]
    assert codes(data) == {"W101"}


@pytest.mark.parametrize("version", ["1", 1.0])
def test_version_must_be_integer_one(version):
    assert "E002" in mutate(lambda d: d.update(version=version))


@pytest.mark.parametrize(
    ("host", "ok"),
    [
        ("good.ext.test", True),
        ("*.ext.test", True),
        ("localhost", True),
        ("a-b.c", True),
        ("*.*.test", False),
        ("ext.*.test", False),
        ("a..test", False),
        ("-a.test", False),
        ("a-.test", False),
        ("a" * 64 + ".test", False),
        ("", False),
        ("*.", False),
        (None, False),
    ],
)
def test_valid_hostname(host, ok):
    assert valid_hostname(host) is ok


@pytest.mark.parametrize(
    ("cidr", "ok"),
    [
        ("10.0.0.0/8", True),
        ("2001:db8::/32", True),
        ("10.0.0.1/8", False),
        ("10.0.0.0", False),
        ("x/8", False),
    ],
)
def test_valid_cidr(cidr, ok):
    assert valid_cidr(cidr) is ok


def test_cli_lint_exit_codes(tmp_path, capsys):
    assert cli.main(["policy", "lint", str(REPO / "policy/decryption.yaml")]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == "0 errors, 1 warning (W101 health-and-medicine is empty)"

    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 2\nrules: []\ntrust: {}\n")
    assert cli.main(["policy", "lint", str(bad)]) == EXIT_BAD_INPUT
    out = capsys.readouterr().out
    assert "E002 version:" in out
    assert "E010 rules:" in out


def test_cli_lint_missing_file(capsys):
    assert cli.main(["policy", "lint", "/nonexistent.yaml"]) == EXIT_BAD_INPUT
    assert "cannot read policy" in capsys.readouterr().err
