"""Rich terminal summary.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from leaklens.models import BreachStatus, ExposureStatus, Finding, ScanResult
from leaklens.scoring.risk import risk_level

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


def print_summary(
    result: ScanResult, console: Console, top: int = 25, show_baselined: bool = False
) -> None:
    """Print a summary panel and the top findings table (masked values only).

    Findings accepted in a baseline are hidden unless ``show_baselined`` is set; the
    panel always shows the ``New: N   Baselined: M`` split so a suppressed finding is
    never invisible.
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
    if s.baselined or "baseline" in result.settings:
        head.append(f"   New: {s.new}")
        head.append(f"   Baselined: {s.baselined}", style="dim")
    head.append("   ")
    for name in ("critical", "high", "medium", "low"):
        head.append(f"{name}: {sev.get(name, 0)}", style=SEV_STYLE[name])
        head.append("   ")
    head.append(f"\nActive: {s.active}   Archived (history only): {s.archived}")
    if s.active_other_refs:
        head.append(f"   Active only on other branches: {s.active_other_refs}", style="red")
    if s.breached or s.verified_live or s.breached_accounts:
        head.append(f"   Breached: {s.breached}   Verified live: {s.verified_live}", style="red")
        if s.breached_accounts:
            head.append(f"   Breached accounts: {s.breached_accounts}", style="red")
    if s.total:
        head.append(f"\nMax risk: {s.max_risk}", style=SEV_STYLE[risk_level(s.max_risk)])
        head.append(f"   Avg risk: {s.avg_risk:.0f}   ")
        buckets = "   ".join(f"{k}: {v}" for k, v in s.risk_buckets.items())
        head.append(f"(by risk {buckets})", style="dim")
    console.print(Panel(head, title="LeakLens scan summary", border_style="blue"))

    if not result.findings:
        console.print("[green]No secrets found.[/green]")
        return
    findings = (
        result.findings
        if show_baselined
        else [f for f in result.findings if not f.baselined]
    )
    if not findings:
        console.print(
            f"[dim]All {len(result.findings)} finding(s) are accepted in the baseline "
            "(--show-baselined lists them). Rotate them anyway.[/dim]"
        )
        return
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Risk", no_wrap=True, justify="right", min_width=4)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Location", overflow="fold")
    table.add_column("Exposure", no_wrap=True)
    table.add_column("Secret", no_wrap=True)
    table.add_column("Commit", no_wrap=True)
    for f in findings[:top]:
        if f.baselined:
            exp_style = "dim"
            exposure = f"{f.exposure_label} (baselined)"
        else:
            exp_style = "bold red" if f.exposure_status == ExposureStatus.ACTIVE else "dim"
            exposure = f.exposure_label
        table.add_row(
            Text(str(f.risk_score), style=SEV_STYLE[risk_level(f.risk_score)]),
            Text(f.severity.value.upper(), style=SEV_STYLE[f.severity.value]),
            f.rule_id,
            f"{f.file}:{f.line}",
            Text(exposure, style=exp_style),
            # short fingerprint: look-alike masks (every PEM body starts "MIIE") stay distinct
            Text.assemble(f.secret_masked, (f" #{f.fingerprint[:6]}", "dim")),
            f.commit_sha[:8],
        )
    console.print(table)
    if len(findings) > top:
        console.print(f"[dim]... and {len(findings) - top} more (see the reports)[/dim]")
    print_breach_reasons(findings, console, top=top)
    if s.baselined and not show_baselined:
        console.print(
            f"[dim]{s.baselined} baselined finding(s) hidden; --show-baselined lists "
            "them.[/dim]"
        )
    if s.unique_secrets < s.total:
        console.print(
            f"[dim]One finding per file a secret appears in: {s.total} findings = "
            f"{s.unique_secrets} unique secrets (same #id = same secret).[/dim]"
        )


def print_breach_reasons(findings: list[Finding], console: Console, top: int = 5) -> None:
    """Explain every breach signal: what was found, where it came from, why it matters."""
    hit = [
        f
        for f in findings
        if f.breach_status == BreachStatus.FOUND or f.account_breach_status == BreachStatus.FOUND
    ]
    if not hit:
        return
    console.print()
    console.print("[bold red]Breach intelligence[/bold red]")
    for f in hit[:top]:
        console.print(
            f"[bold]{f.rule_id}[/bold] {f.file}:{f.line} "
            f"[dim]{f.secret_masked} #{f.fingerprint[:6]}[/dim] -> "
            f"{f.severity.value.upper()}, risk {f.risk_score}"
        )
        for reason in f.breach_reasons:
            console.print(f"  - {reason}", highlight=False)
    if len(hit) > top:
        more = len(hit) - top
        console.print(f"[dim]... and {more} more breached finding(s) in the reports[/dim]")
