"""Rich terminal summary.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from leaklens.models import ExposureStatus, ScanResult
from leaklens.scoring.risk import risk_level

SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
}


def print_summary(result: ScanResult, console: Console, top: int = 25) -> None:
    """Print a summary panel and the top findings table (masked values only)."""
    s = result.summary
    sev = s.by_severity
    head = Text()
    head.append(f"{result.repo}", style="bold")
    head.append(
        f"  ({result.scan_mode}, {result.commits_scanned} commits, "
        f"{result.lines_scanned} added lines, {result.duration_seconds:.1f}s)\n"
    )
    head.append(f"Findings: {s.total}")
    if s.unique_secrets and s.unique_secrets < s.total:
        head.append(f" ({s.unique_secrets} unique secrets)", style="dim")
    head.append("   ")
    for name in ("critical", "high", "medium", "low"):
        head.append(f"{name}: {sev.get(name, 0)}", style=SEV_STYLE[name])
        head.append("   ")
    head.append(f"\nActive: {s.active}   Archived (history only): {s.archived}")
    if s.active_other_refs:
        head.append(f"   Active only on other branches: {s.active_other_refs}", style="red")
    if s.breached or s.verified_live:
        head.append(f"   Breached: {s.breached}   Verified live: {s.verified_live}", style="red")
    if s.total:
        head.append(f"\nMax risk: {s.max_risk}", style=SEV_STYLE[risk_level(s.max_risk)])
        head.append(f"   Avg risk: {s.avg_risk:.0f}   ")
        buckets = "   ".join(f"{k}: {v}" for k, v in s.risk_buckets.items())
        head.append(f"(by risk {buckets})", style="dim")
    console.print(Panel(head, title="LeakLens scan summary", border_style="blue"))

    if not result.findings:
        console.print("[green]No secrets found.[/green]")
        return
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Risk", no_wrap=True, justify="right", min_width=4)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Location", overflow="fold")
    table.add_column("Exposure", no_wrap=True)
    table.add_column("Secret", no_wrap=True)
    table.add_column("Commit", no_wrap=True)
    for f in result.findings[:top]:
        exp_style = "bold red" if f.exposure_status == ExposureStatus.ACTIVE else "dim"
        table.add_row(
            Text(str(f.risk_score), style=SEV_STYLE[risk_level(f.risk_score)]),
            Text(f.severity.value.upper(), style=SEV_STYLE[f.severity.value]),
            f.rule_id,
            f"{f.file}:{f.line}",
            Text(f.exposure_label, style=exp_style),
            # short fingerprint: look-alike masks (every PEM body starts "MIIE") stay distinct
            Text.assemble(f.secret_masked, (f" #{f.fingerprint[:6]}", "dim")),
            f.commit_sha[:8],
        )
    console.print(table)
    if len(result.findings) > top:
        console.print(f"[dim]... and {len(result.findings) - top} more (see the reports)[/dim]")
    if s.unique_secrets < s.total:
        console.print(
            f"[dim]One finding per file a secret appears in: {s.total} findings = "
            f"{s.unique_secrets} unique secrets (same #id = same secret).[/dim]"
        )
