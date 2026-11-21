"""Report writers: JSON, HTML, SARIF, DefectDojo and the Rich terminal summary.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

import re
from pathlib import Path

from leaklens.models import ScanResult

FORMATS = ("json", "html", "sarif", "defectdojo")


def parse_formats(value: str) -> list[str]:
    """Parse ``json,html,sarif,defectdojo`` into a validated list."""
    fmts = [f.strip().lower() for f in value.split(",") if f.strip()]
    bad = [f for f in fmts if f not in FORMATS]
    if bad:
        raise ValueError(f"unknown format(s) {bad}; choose from {', '.join(FORMATS)}")
    return fmts


def safe_stem(name: str) -> str:
    """Filesystem-safe report file stem for a repository name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "repository"


def write_reports(result: ScanResult, out_dir: Path, formats: list[str]) -> list[Path]:
    """Write the requested report formats to ``out_dir``; returns the written paths."""
    from leaklens.reporting.defectdojo import write_defectdojo
    from leaklens.reporting.html_report import write_html
    from leaklens.reporting.json_report import write_json
    from leaklens.reporting.sarif import write_sarif

    stem = safe_stem(result.repo)
    writers = {
        "json": (write_json, ".json"),
        "html": (write_html, ".html"),
        "sarif": (write_sarif, ".sarif"),
        "defectdojo": (write_defectdojo, ".defectdojo.json"),
    }
    written: list[Path] = []
    for fmt in formats:
        fn, ext = writers[fmt]
        written.append(fn(result, out_dir / f"{stem}{ext}"))
    return written
