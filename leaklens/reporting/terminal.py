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

#: shown once below a staged scan, never per finding, so the output stays short
STAGED_FIX_HINT = (
    "1. Rotate the credential - assume it is already compromised.\n"
    "2. Keep it out of the commit: load it from an environment variable or a secrets "
    "manager, and add the file to .gitignore.\n"
    "3. False positive? Append '# leaklens:ignore' to that line (it stays visible in "
    "review). Do not use 'git commit --no-verify': it skips every check, not just this one."
)


def print_staged(result: ScanResult, console: Console, top: int = 50) -> None:
    """Print the compact, redacted result of ``leaklens scan --staged``.

    Only the file, line, rule, masked value and short fingerprint are shown; the full
    secret is never printed, and the fix guidance is printed once instead of per finding.
    """
    s = result.summary
    sev = s.by_severity
    head = Text()
    head.append(f"{result.repo}", style="bold")
    head.append(
        f"  (staged, {result.settings.get('staged_files', 0)} file(s), "
        f"{result.lines_scanned} added line(s), {result.duration_seconds:.2f}s)\n"
    )
    head.append(f"Findings: {s.total}   ")
    for name in ("critical", "high", "medium", "low"):
        head.append(f"{name}: {sev.get(name, 0)}", style=SEV_STYLE[name])
        head.append("   ")
    console.print(Panel(head, title="LeakLens staged scan", border_style="blue"))

    if not result.findings:
        console.print("[green]No staged secrets: nothing to block.[/green]")
        return

    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Location", overflow="fold")
    table.add_column("Secret", no_wrap=True)
    for f in result.findings[:top]:
        table.add_row(
            Text(f.severity.value.upper(), style=SEV_STYLE[f.severity.value]),
            f.rule_id,
            f"{f.file}:{f.line}",
            Text.assemble(f.secret_masked, (f" #{f.fingerprint[:6]}", "dim")),
        )
    console.print(table)
    if len(result.findings) > top:
        console.print(f"[dim]... and {len(result.findings) - top} more[/dim]")
    console.print(Panel(STAGED_FIX_HINT, title="Next steps", border_style="yellow"))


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
    console.print(Panel(head, title="LeakLens scan summary", border_style="blue"))

    if not result.findings:
        console.print("[green]No secrets found.[/green]")
        return
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Location", overflow="fold")
    table.add_column("Exposure", no_wrap=True)
    table.add_column("Secret", no_wrap=True)
    table.add_column("Commit", no_wrap=True)
    for f in result.findings[:top]:
        exp_style = "bold red" if f.exposure_status == ExposureStatus.ACTIVE else "dim"
        table.add_row(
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
