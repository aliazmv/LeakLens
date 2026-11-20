"""Self-contained HTML report renderer (Jinja2).

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from leaklens.models import ScanResult


def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("leaklens.reporting", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["short"] = lambda s, n=8: (s or "")[:n]
    env.filters["date"] = lambda d: d.strftime("%Y-%m-%d") if d else "-"
    return env


def render_html(result: ScanResult) -> str:
    """Render the HTML report for one scan result."""
    template = _env().get_template("report.html.j2")
    return template.render(result=result, summary=result.summary)


def write_html(result: ScanResult, path: Path) -> Path:
    """Write the HTML report to ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(result), encoding="utf-8")
    return path
