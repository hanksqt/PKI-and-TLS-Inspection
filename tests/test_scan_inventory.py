from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from tlslab.errors import BadInputError
from tlslab.scan.inventory import load_inventory, load_inventory_file

REPO = Path(__file__).resolve().parent.parent
REAL = REPO / "lab/nodes/noc/inventory.yaml"


def test_real_inventory():
    inv = load_inventory_file(str(REAL))
    assert len(inv.targets) == 11 and len(inv.crls) == 2
    assert inv.anchors == ("/lab/pki/pub-root.crt", "/lab/pki/corp-root.crt")
    assert inv.intermediates == () and inv.fetch_aia and inv.ocsp and inv.crl and inv.timeout == 3
    good = inv.targets[0]
    assert (good.key, good.warn_before, good.critical_before, good.max_validity) == (
        "good.ext.test",
        timedelta(days=30),
        timedelta(days=7),
        timedelta(days=200),
    )
    intranet, ca = inv.targets[-2:]
    assert intranet.tags == ("internal", "short-lived") and intranet.warn_before == timedelta(
        minutes=1
    )
    assert (ca.key, ca.critical_before, ca.max_validity) == (
        "ca.corp.test:9000",
        timedelta(seconds=30),
        timedelta(hours=25),
    )
    assert inv.crls[0].critical_before == timedelta(hours=12)


def doc(**changes):
    base = {
        "trust": {"anchors": ["/lab/pki/root.crt"]},
        "targets": [{"host": "a.test"}],
    }
    base.update(changes)
    return yaml.safe_dump(base)


def test_minimal_inventory_gets_defaults():
    inv = load_inventory(doc())
    t = inv.targets[0]
    assert (t.port, t.warn_before, t.critical_before) == (
        443,
        timedelta(days=30),
        timedelta(days=7),
    )
    assert inv.crls == () and inv.timeout == 3


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"colour": 1}, "<file>.colour: unknown key"),
        ({"targets": []}, "targets: want a non-empty list"),
        ({"targets": [{"host": "bad host"}]}, "invalid host"),
        ({"targets": [{"host": "*.a.test"}]}, "invalid host"),
        ({"targets": [{"host": "a.test", "port": 70000}]}, "invalid port"),
        ({"targets": [{"host": "a.test", "warn_before": "soon"}]}, "bad duration"),
        (
            {"targets": [{"host": "a.test", "warn_before": "1h", "critical_before": "2h"}]},
            "critical_before is longer",
        ),
        (
            {"targets": [{"host": "a.test"}, {"host": "a.test", "port": 443}]},
            "duplicate target a.test",
        ),
        ({"targets": [{"host": "a.test", "tags": "x"}]}, "want a list of strings"),
        ({"trust": {"anchors": []}}, "need at least one"),
        ({"trust": {"anchors": ["relative.crt"]}}, "absolute paths"),
        ({"trust": {"anchors": ["/r.crt"], "fetch_aia": "yes"}}, "want true or false"),
        ({"revocation": {"timeout": "0s"}}, "must be positive"),
        (
            {
                "crls": [
                    {
                        "url": "ftp://x/crl",
                        "issuer": "/i.crt",
                        "warn_before": "1d",
                        "critical_before": "1h",
                    }
                ]
            },
            "http://",
        ),
        (
            {
                "crls": [
                    {
                        "url": "http://x/crl",
                        "issuer": "i.crt",
                        "warn_before": "1d",
                        "critical_before": "1h",
                    }
                ]
            },
            "absolute path",
        ),
        ({"crls": [{"url": "http://x/crl", "issuer": "/i.crt"}]}, "warn_before: required"),
    ],
)
def test_invalid_inventories(changes, message):
    with pytest.raises(BadInputError, match=message):
        load_inventory(doc(**changes))


def test_every_problem_is_reported():
    with pytest.raises(BadInputError) as exc:
        load_inventory(doc(targets=[{"host": "bad host"}, {"host": "b.test", "port": 0}]))
    assert "targets[0].host" in str(exc.value) and "targets[1].port" in str(exc.value)


def test_bad_yaml_and_missing_file():
    with pytest.raises(BadInputError, match="not valid YAML"):
        load_inventory("targets: [")
    with pytest.raises(BadInputError, match="cannot read"):
        load_inventory_file("/nonexistent/inventory.yaml")
