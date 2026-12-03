"""Report writers: JSON, HTML, SARIF, DefectDojo, GitLab Code Quality, JUnit
and the Rich terminal summary.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

import re
from pathlib import Path

from leaklens.models import ScanResult

FORMATS = ("json", "html", "sarif", "defectdojo", "codequality", "junit")


def parse_formats(value: str) -> list[str]:
    """Parse ``json,html,sarif,defectdojo,codequality,junit`` into a validated list."""
    fmts = [f.strip().lower() for f in value.split(",") if f.strip()]
    bad = [f for f in fmts if f not in FORMATS]
    if bad:
        raise ValueError(f"unknown format(s) {bad}; choose from {', '.join(FORMATS)}")
    return fmts


def safe_stem(name: str) -> str:
    """Filesystem-safe report file stem for a repository name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "repository"


def write_reports(
    result: ScanResult,
    out_dir: Path,
    formats: list[str],
    fail_on: str | None = None,
    min_confidence: float | None = None,
    fail_on_risk: int | None = None,
) -> list[Path]:
    """Write the requested report formats to ``out_dir``; returns the written paths.

    ``fail_on`` / ``min_confidence`` / ``fail_on_risk`` drive the JUnit
    failure/skip split and default to the values recorded in ``result.settings``
    (so a re-render from ``report`` matches the original scan's gate).
    """
    from leaklens.reporting.codequality import write_codequality
    from leaklens.reporting.defectdojo import write_defectdojo
    from leaklens.reporting.html_report import write_html
    from leaklens.reporting.json_report import write_json
    from leaklens.reporting.junit import write_junit
    from leaklens.reporting.sarif import write_sarif

    threshold = fail_on if fail_on is not None else result.settings.get("fail_on", "high")
    min_conf = (
        min_confidence
        if min_confidence is not None
        else result.settings.get("min_confidence", 0.0)
    )
    risk = fail_on_risk if fail_on_risk is not None else result.settings.get("fail_on_risk")
    stem = safe_stem(result.repo)
    writers = {
        "json": (write_json, ".json"),
        "html": (write_html, ".html"),
        "sarif": (write_sarif, ".sarif"),
        "defectdojo": (write_defectdojo, ".defectdojo.json"),
        "codequality": (write_codequality, ".codequality.json"),
        "junit": (write_junit, ".junit.xml"),
    }
    written: list[Path] = []
    for fmt in formats:
        fn, ext = writers[fmt]
        path = out_dir / f"{stem}{ext}"
        if fmt == "junit":
            written.append(fn(
                    result, path, fail_on=threshold, min_confidence=min_conf, fail_on_risk=risk
                ))
        else:
            written.append(fn(result, path))
    return written
