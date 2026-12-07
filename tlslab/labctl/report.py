"""Markdown report for a scenario run."""

from tlslab.labctl.runner import Outcome


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def line(o: Outcome) -> str:
    timings = " ".join(f"{k}={v:g}s" for k, v in o.timings.items())
    text = f"{'PASS' if o.ok else 'FAIL'}  {o.id} {o.mode}: {o.observed}"
    if timings:
        text += f" [{timings}]"
    if o.problems:
        text += " -- " + "; ".join(o.problems)
    return text


def markdown(outcomes: list[Outcome], title: str) -> str:
    passed = sum(o.ok for o in outcomes)
    rows = [
        f"# Scenarios: {title}",
        "",
        f"{passed} passed, {len(outcomes) - passed} failed.",
        "",
        "| ID | Mode | Scenario | Result | Observed | Timings |",
        "|---|---|---|---|---|---|",
    ]
    for o in outcomes:
        timings = ", ".join(f"{k} {v:g} s" for k, v in o.timings.items())
        rows.append(
            f"| {o.id} | {o.mode} | {_cell(o.title)} | {'PASS' if o.ok else 'FAIL'} "
            f"| {_cell(o.observed)} | {timings} |"
        )
    failed = [o for o in outcomes if not o.ok]
    if failed:
        rows += ["", "## Failures", ""]
        rows += [f"- **{o.id} {o.mode}**: {_cell('; '.join(o.problems))}" for o in failed]
    return "\n".join(rows) + "\n"
