"""Compare a scan report with verify/expected_scan.yaml. Code sets must match exactly."""

import json
from pathlib import Path

import yaml

from tlslab.errors import BadInputError
from tlslab.scan.models import CODES


def load_expected(text: str, source: str) -> dict[str, dict[str, set[str]]]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BadInputError(f"{source}: not valid YAML: {exc}") from exc
    problems = []
    out: dict[str, dict[str, set[str]]] = {}
    if not isinstance(data, dict) or set(data) - {"targets", "crls"}:
        raise BadInputError(f"{source}: want a mapping with targets and crls")
    for section in ("targets", "crls"):
        items = data.get(section) or {}
        if not isinstance(items, dict):
            problems.append(f"{section}: want a mapping")
            continue
        out[section] = {}
        for name, codes in items.items():
            if not isinstance(codes, list) or not all(c in CODES for c in codes):
                problems.append(f"{section}.{name}: want a list of finding codes, got {codes!r}")
                continue
            out[section][str(name)] = set(codes)
    if problems:
        raise BadInputError(f"{source}: " + "; ".join(problems))
    return out


def report_codes(doc: dict, source: str) -> dict[str, dict[str, set[str]]]:
    try:
        return {
            "targets": {t["key"]: {f["code"] for f in t["findings"]} for t in doc["targets"]},
            "crls": {c["url"]: {f["code"] for f in c["findings"]} for c in doc["crls"]},
        }
    except (KeyError, TypeError) as exc:
        raise BadInputError(f"{source}: not a tlslab scan report ({exc})") from exc


def _codes(codes: set[str]) -> str:
    return ", ".join(sorted(codes)) or "none"


def compare(got: dict, want: dict) -> list[tuple[bool, str]]:
    lines = []
    for section in ("targets", "crls"):
        have, expect = got.get(section, {}), want.get(section, {})
        for name in [*expect, *(n for n in have if n not in expect)]:
            if name not in have:
                lines.append((False, f"{name}: missing from the scan, want {_codes(expect[name])}"))
            elif name not in expect:
                lines.append((False, f"{name}: not in the expected file, got {_codes(have[name])}"))
            elif have[name] == expect[name]:
                lines.append((True, f"{name}: {_codes(have[name])}"))
            else:
                missing, extra = expect[name] - have[name], have[name] - expect[name]
                why = [f"missing {_codes(missing)}"] if missing else []
                why += [f"extra {_codes(extra)}"] if extra else []
                got_want = f"got {_codes(have[name])}, want {_codes(expect[name])}"
                lines.append((False, f"{name}: {got_want} ({'; '.join(why)})"))
    return lines


def check_files(report_path: str, expected_path: str) -> list[tuple[bool, str]]:
    try:
        doc = json.loads(Path(report_path).read_text(encoding="utf-8"))
        expected_text = Path(expected_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BadInputError(f"cannot read {exc.filename}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise BadInputError(f"{report_path}: not JSON ({exc})") from exc
    return compare(report_codes(doc, report_path), load_expected(expected_text, expected_path))
