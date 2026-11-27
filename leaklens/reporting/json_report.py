"""JSON report writer/reader.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from pathlib import Path

from leaklens.models import ScanResult


def render_json(result: ScanResult) -> str:
    """Serialize a scan result (masked values only) to pretty JSON."""
    return result.model_dump_json(indent=2, exclude=[])


def write_json(result: ScanResult, path: Path) -> Path:
    """Write the JSON report to ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_json(result), encoding="utf-8")
    return path


def load_json(path: Path) -> ScanResult:
    """Load a previously written JSON report."""
    return ScanResult.model_validate_json(Path(path).read_text(encoding="utf-8"))
