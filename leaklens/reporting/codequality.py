"""GitLab Code Quality report writer (a CodeClimate JSON subset).

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Writes a JSON array that GitLab ingests as a Code Quality report
(``artifacts:reports:codequality``) and shows in the merge request widget. The
field set follows the official "Code Quality report format" documentation:

    https://docs.gitlab.com/ee/ci/testing/code_quality.html#code-quality-report-format

Security: the MR widget is visible to everyone who can read the merge request,
so this file must never contain a masked secret value and never
``Finding.fingerprint`` (the secret's SHA-256, which a dictionary can
brute-force for weak passwords). The ``fingerprint`` field below is the stable
LeakLens *finding* id (``LL-...``), which hashes the secret fingerprint together
with the file path and is not the secret hash.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from leaklens.models import ExposureStatus, Finding, ScanResult, Severity

#: GitLab severity vocabulary (a subset of the CodeClimate severity set).
_SEVERITY = {
    Severity.CRITICAL: "blocker",
    Severity.HIGH: "critical",
    Severity.MEDIUM: "major",
    Severity.LOW: "minor",
}


def _date(f: Finding) -> str | None:
    d = f.first_seen_date or f.commit_date
    return d.date().isoformat() if d else None


def description(f: Finding) -> str:
    """Human-readable, one-line description: rule, exposure, first commit.

    Archived findings lead with ``ARCHIVED (history only)``; findings accepted in
    a baseline end with ``accepted in baseline``. The 0-100 risk score is always
    shown. No masked value and no secret hash are ever included.
    """
    date = _date(f) or "unknown date"
    sha = (f.first_seen_commit or f.commit_sha)[:8]
    when = f"first committed {date} ({sha}), risk {f.risk_score}/100"
    if f.exposure_status == ExposureStatus.ARCHIVED:
        text = f"ARCHIVED (history only): {f.rule_name}, {when}"
    else:
        text = f"{f.rule_name}: ACTIVE secret, {when}"
    if f.baselined:
        text += ", accepted in baseline"
    return text


def to_codequality(f: Finding) -> dict[str, Any]:
    """Map one finding to a GitLab Code Quality object."""
    return {
        "description": description(f),
        "check_name": f.rule_id,
        "fingerprint": f.id,
        "severity": _SEVERITY[f.severity],
        "location": {
            "path": f.file,
            "lines": {"begin": max(1, f.line)},
        },
    }


def build_codequality(result: ScanResult) -> list[dict[str, Any]]:
    """Build the Code Quality JSON array for one scan result."""
    return [to_codequality(f) for f in result.findings]


def write_codequality(result: ScanResult, path: Path) -> Path:
    """Write the Code Quality report to ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_codequality(result), indent=2), encoding="utf-8")
    return path
