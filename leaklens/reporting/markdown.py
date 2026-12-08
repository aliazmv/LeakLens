"""Markdown summary for GitHub Actions job summaries (``$GITHUB_STEP_SUMMARY``).

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

import os
from pathlib import Path

from leaklens.models import ScanResult
from leaklens.reporting.policy import GateResult


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(results: list[ScanResult], gate: GateResult, top: int = 20) -> str:
    """Render a compact Markdown summary (masked values only)."""
    icon = "FAILED" if gate.violated else "PASSED"
    lines = [f"## LeakLens secret scan: {icon}", "", gate.message, ""]
    lines += [
        "| Repository | Findings | Critical | High | Medium | Low | Active | Archived | Max risk |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        s = r.summary
        b = s.by_severity
        lines.append(
            f"| {_cell(r.repo)} | {s.total} | {b.get('critical', 0)} | {b.get('high', 0)} | "
            f"{b.get('medium', 0)} | {b.get('low', 0)} | {s.active} | {s.archived} | {s.max_risk} |"
        )
    findings = sorted(
        (f for r in results for f in r.findings), key=lambda f: -f.risk_score
    )[:top]
    if findings:
        lines += [
            "",
            "| Risk | Severity | Rule | Location | Exposure | Secret | Commit |",
            "|---:|---|---|---|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {f.risk_score} | {f.severity.value} | `{f.rule_id}` | "
                f"`{_cell(f.file)}:{f.line}` | "
                f"{_cell(f.exposure_label)} | `{f.secret_masked}` | `{f.commit_sha[:8]}` |"
            )
    return "\n".join(lines) + "\n"


def append_step_summary(markdown: str) -> Path | None:
    """Append to ``$GITHUB_STEP_SUMMARY`` when running inside GitHub Actions."""
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return None
    path = Path(target)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(markdown)
    return path
