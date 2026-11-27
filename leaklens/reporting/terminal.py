"""Rich terminal summary.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from leaklens.models import ExposureStatus, ScanResult

SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
}


def _build_finding_table(findings: list, top: int) -> Table:
    """Build the findings table (masked values only) for a list of findings."""
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Risk", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Location", overflow="fold")
    table.add_column("Exposure", no_wrap=True)
    table.add_column("Secret", no_wrap=True)
    table.add_column("Branch(es)", no_wrap=True)
    table.add_column("Commit", no_wrap=True)
    for f in findings[:top]:
        exp_style = "bold red" if f.exposure_status == ExposureStatus.ACTIVE else "dim"
        branches = ", ".join(f.branches) if f.branches else "-"
        table.add_row(
            Text(f"{f.severity.value.upper()} ({f.risk_score})", style=SEV_STYLE[f.severity.value]),
            Text(str(f.risk_score), style="white"),
            f.rule_id,
            f"{f.file}:{f.line}",
            Text(f.exposure_status.value, style=exp_style),
            # short fingerprint: look-alike masks (every PEM body starts "MIIE") stay distinct
            Text.assemble(f.secret_masked, (f" #{f.fingerprint[:6]}", "dim")),
            branches,
            f.commit_sha[:8],
        )
    return table


def print_summary(result: ScanResult, console: Console, top: int = 25) -> None:
    """Print a summary panel and findings grouped by branch (masked values only).

    The summary panel and policy gate output are unchanged. Findings are listed
    once overall, then broken out into per-branch tables when branch info is
    available, so you can see which branch each leaked secret belongs to.
    """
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
    head.append(f"\nActive (in HEAD): {s.active}   Archived (history only): {s.archived}")
    if s.breached or s.verified_live:
        head.append(f"   Breached: {s.breached}   Verified live: {s.verified_live}", style="red")
    console.print(Panel(head, title="LeakLens scan summary", border_style="blue"))

    if not result.findings:
        console.print("[green]No secrets found.[/green]")
        return

    console.print(_build_finding_table(result.findings, top))
    if len(result.findings) > top:
        console.print(f"[dim]... and {len(result.findings) - top} more (see the reports)[/dim]")
    if s.unique_secrets < s.total:
        console.print(
            f"[dim]One finding per file a secret appears in: {s.total} findings = "
            f"{s.unique_secrets} unique secrets (same #id = same secret).[/dim]"
        )

    # Per-branch breakdown: show which branch each secret belongs to.
    branch_findings: dict[str, list] = {}
    for f in result.findings:
        if not f.branches:
            continue
        for b in f.branches:
            branch_findings.setdefault(b, []).append(f)
    if branch_findings:
        console.print()
        console.print("[bold]Findings by branch[/bold]")
        for branch in sorted(branch_findings):
            cons = branch_findings[branch]
            cons.sort(
                key=lambda f: (
                    -f.severity.rank,
                    f.exposure_status != ExposureStatus.ACTIVE,
                    f.file,
                    f.line,
                )
            )
            console.print(f"\n[bold cyan]Branch: {branch}[/bold cyan]  ({len(cons)} finding(s))")
            console.print(_build_finding_table(cons, top))
