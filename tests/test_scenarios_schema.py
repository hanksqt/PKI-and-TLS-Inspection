from pathlib import Path

import pytest
import yaml

from tlslab.errors import BadInputError
from tlslab.labctl.scenarios import load_suite, load_suite_file

REPO = Path(__file__).resolve().parent.parent
REAL = (REPO / "verify/scenarios.yaml").read_text()


def suite_with(*scenarios, defaults=None):
    doc = {"scenarios": list(scenarios)}
    if defaults is not None:
        doc["defaults"] = defaults
    return yaml.safe_dump(doc)


PROBE = {
    "id": "S99",
    "title": "t",
    "group": "core",
    "modes": ["explicit"],
    "probe": {"from": "client1", "host": "good.ext.test"},
    "expect": {"http_status": 200},
}


def test_real_file_loads_every_scenario_from_the_spec():
    suite = load_suite(REAL)
    ids = [s.id for s in suite.scenarios]
    assert ids == [f"S{i:02d}" for i in range(1, 15)] + [f"B0{i}" for i in range(1, 8)] + [
        "L01",
        "L02",
    ]
    assert suite.proxy == "proxy.corp.test:3128"


def test_real_file_groups_and_modes():
    by_id = {s.id: s for s in load_suite(REAL).scenarios}
    assert {s.group for s in by_id.values()} == {"core", "routing", "break", "slow"}
    assert by_id["S01"].modes == ("explicit", "intercept")
    assert by_id["S12"].modes == ()
    assert by_id["B04"].steps[1].eventually.record == "seconds_to_outage"
    assert by_id["B01"].cleanup[0].kind == "apply_policy"
    assert by_id["B07"].steps[0].probe.save_as == "before"
    assert by_id["S10"].steps[0].probe.client_key == "/lab/pki/mtls-client.key"


def test_single_probe_becomes_one_step():
    (s,) = load_suite(suite_with(PROBE)).scenarios
    assert [st.kind for st in s.steps] == ["probe"]
    assert s.steps[0].expect == {"http_status": 200}


def bad(**changes):
    scenario = {**PROBE, **changes}
    return {k: v for k, v in scenario.items() if v is not None}


@pytest.mark.parametrize(
    ("scenario", "message"),
    [
        (bad(id="s1"), "invalid id"),
        (bad(group="fast"), "group"),
        (bad(modes=["sideways"]), "modes"),
        (bad(expect=None), "needs an expect"),
        (bad(expect={"colour": "red"}), "unknown key"),
        (bad(expect={}), "expect is empty"),
        (bad(probe={"from": "client1"}), "invalid host"),
        (bad(probe={"from": "Client 1", "host": "good.ext.test"}), "invalid from"),
        (bad(probe={"from": "client1", "host": "x.test", "client_cert": "/c"}), "go together"),
        (bad(probe={"from": "client1", "host": "x.test", "port": 0}), "positive number"),
        (bad(probe={"from": "client1", "host": "x.test", "bogus": 1}), "unknown key"),
        (bad(expect={"squid": {"bump": "bump", "loud": True}}), "unknown key"),
        (bad(expect={"squid": {"absent": False}}), "want true"),
        (bad(steps=[{"host": "true"}]), "exactly one of probe"),
        (bad(probe=None, expect=None, steps=[]), "non-empty list"),
        (
            bad(probe=None, expect=None, steps=[{"host": "a", "node": {"name": "fw", "cmd": "b"}}]),
            "exactly one",
        ),
        (bad(probe=None, expect=None, steps=[{"node": {"name": "fw"}}]), "invalid cmd"),
        (bad(probe=None, expect=None, steps=[{"apply_policy": ""}]), "non-empty string"),
        (
            bad(
                probe=None,
                expect=None,
                steps=[{"probe": PROBE["probe"], "eventually": {"timeout": 5}}],
            ),
            "eventually needs an expect",
        ),
        (
            bad(
                probe=None,
                expect=None,
                steps=[{"host": "true"}],
                cleanup=[{"probe": PROBE["probe"]}],
            ),
            "cleanup runs host",
        ),
        (
            bad(
                probe=None,
                expect=None,
                steps=[{"probe": PROBE["probe"], "expect": {"serial_differs_from": "x"}}],
            ),
            "no earlier save_as",
        ),
    ],
)
def test_invalid_scenarios(scenario, message):
    with pytest.raises(BadInputError, match=message):
        load_suite(suite_with(scenario))


def test_duplicate_ids():
    with pytest.raises(BadInputError, match="duplicate id S99"):
        load_suite(suite_with(PROBE, PROBE))


def test_bad_proxy_default():
    with pytest.raises(BadInputError, match="bad proxy"):
        load_suite(suite_with(PROBE, defaults={"proxy": "nocolon"}))


@pytest.mark.parametrize("text", ["scenarios: [", "- 1", "scenarios: []", "{}"])
def test_bad_documents(text):
    with pytest.raises(BadInputError):
        load_suite(text)


def test_all_problems_reported_together():
    with pytest.raises(BadInputError) as exc:
        load_suite(suite_with(bad(id="x"), bad(id="S98", group="nope")))
    assert "scenarios[0].id" in str(exc.value) and "scenarios[1].group" in str(exc.value)


def test_missing_file_says_run_from_repo_root():
    with pytest.raises(BadInputError, match="repo root"):
        load_suite_file("/nonexistent/scenarios.yaml")
