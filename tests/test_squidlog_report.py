"""decryption.json and decryption.md, and `tlslab report squid-log`."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tlslab import cli
from tlslab.errors import EXIT_BAD_INPUT, EXIT_OK
from tlslab.squidlog import report
from tlslab.squidlog.parse import parse_lines

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"
WHEN = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


def sample_doc(**kw):
    entries, skipped = parse_lines((FIXTURES / "access.sample.log").read_text())
    return report.document(entries, skipped, "reports/access.log", WHEN, **kw)


def entry(ts, sni, url, status="TCP_MISS/200"):
    text = (
        f"{ts} src=10.10.10.10 status={status} method=GET url={url} bump=bump sni={sni} "
        'srv_subject="-" srv_issuer="-" cert_errors=-'
    )
    return parse_lines(text)[0][0]


def test_golden_json():
    assert report.to_json(sample_doc()) == (GOLDEN / "decryption.json").read_text()


def test_golden_markdown():
    assert report.to_markdown(sample_doc()) == (GOLDEN / "decryption.md").read_text()


def test_since_drops_older_lines():
    doc = sample_doc(since=1796616400)
    assert doc["lines"] == {"parsed": 2, "skipped": 0} and doc["since"] == 1796616400
    assert "since 1796616400" in report.to_markdown(doc)


def test_markdown_escapes_log_values():
    doc = report.document([entry(1, "a|b.test", "https://a|b.test/`x`")], 0, "log", WHEN)
    md = report.to_markdown(doc)
    assert "| a\\|b.test |" in md and "`https://a|b.test/%60x%60`" in md


def test_url_list_is_capped():
    entries = [entry(i, "g.test", f"https://g.test/{i:02}") for i in range(25)]
    md = report.to_markdown(report.document(entries, 0, "log", WHEN))
    assert "`https://g.test/19`" in md and "`https://g.test/20`" not in md
    assert "- and 5 more in decryption.json" in md


def test_empty_log_says_so():
    md = report.to_markdown(report.document([], 0, "log", WHEN))
    assert "No TLS sessions." in md and "\nNone.\n" in md and "0 TLS sessions" in md


def test_lab_log_has_every_outcome():
    entries, _ = parse_lines((FIXTURES / "access.lab.log").read_text())
    doc = report.document(entries, 0, "log", WHEN)
    for key in ("decrypted", "not_decrypted", "terminated", "blocked_by_profile"):
        assert doc["outcomes"][key] > 0, key


# ---- tlslab report squid-log -------------------------------------------------------


def test_cli_writes_both_files(tmp_path, capsys):
    log = tmp_path / "access.log"
    shutil.copy(FIXTURES / "access.lab.log", log)
    out = tmp_path / "reports"
    assert cli.main(["report", "squid-log", str(log), "--out-dir", str(out)]) == EXIT_OK
    assert sorted(p.name for p in out.iterdir()) == ["decryption.json", "decryption.md"]
    assert json.loads((out / "decryption.json").read_text())["sessions"] == 44
    assert "44 TLS sessions (20 decrypted, 8 not decrypted" in capsys.readouterr().out


def test_cli_prints_markdown_without_out_dir(capsys):
    log = str(FIXTURES / "access.sample.log")
    assert cli.main(["report", "squid-log", log]) == EXIT_OK
    assert capsys.readouterr().out.startswith("# Decryption report")


def test_cli_skips_bad_lines_but_needs_one_good_one(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text("garbage\n" + (FIXTURES / "access.sample.log").read_text())
    assert cli.main(["report", "squid-log", str(log)]) == EXIT_OK
    assert "1 skipped" in capsys.readouterr().out
    log.write_text("1796616130.978 TCP_MISS/200 native squid format\n")
    assert cli.main(["report", "squid-log", str(log)]) == EXIT_BAD_INPUT
    assert "no line is in the tlsinspect format" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["/nonexistent/access.log"], "cannot read"),
        ([str(FIXTURES / "access.sample.log"), "--since", "nan"], "--since"),
    ],
)
def test_cli_bad_input(argv, message, capsys):
    assert cli.main(["report", "squid-log", *argv]) == EXIT_BAD_INPUT
    assert message in capsys.readouterr().err
