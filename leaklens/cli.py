"""Typer command-line interface: ``scan``, ``scan-multi``, ``report``, ``dashboard``, ``rules``.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Exit codes: 0 = no findings at/above ``--fail-on``; 1 = policy violation; 2 = error.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from leaklens import __version__

app = typer.Typer(
    name="leaklens",
    help="LeakLens: Git-history secret detection and exposure prioritization.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
rules_app = typer.Typer(help="Inspect the detection rule library.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")

console = Console()
err_console = Console(stderr=True)

EXIT_OK = 0
EXIT_POLICY_VIOLATION = 1
EXIT_ERROR = 2

VERIFY_WARNING = (
    "[bold yellow]WARNING:[/bold yellow] --verify sends discovered credentials to their "
    "provider's API to test liveness. Only use it on repositories and credentials you own "
    "or are explicitly authorized to test."
)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"leaklens {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version."
    ),
) -> None:
    """LeakLens command group."""


def _fail(msg: str) -> typer.Exit:
    err_console.print(f"[bold red]error:[/bold red] {msg}")
    return typer.Exit(EXIT_ERROR)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Local repository path, bare repo, or git URL."),
    fmt: str = typer.Option("json,html", "--format", "-f", help="Comma list: json,html,sarif."),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Output directory."),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="critical|high|medium|low|none (default: config, else high)."
    ),
    since: str | None = typer.Option(None, "--since", help="Only commits after DATE (git syntax)."),
    max_commits: int | None = typer.Option(None, "--max-commits", min=1, help="Commit cap."),
    check_breach: bool = typer.Option(
        False, "--check-breach", help="Check passwords against HIBP (k-anonymity, opt-in)."
    ),
    check_osv: bool = typer.Option(
        False, "--check-osv", help="Query OSV.dev for vulnerable pinned dependencies (opt-in)."
    ),
    verify: bool = typer.Option(
        False, "--verify", help="Opt-in liveness check of tokens. ONLY on repos you own."
    ),
    no_git: bool = typer.Option(False, "--no-git", help="Scan files on disk instead of history."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to .leaklens.yml."),
    min_confidence: float | None = typer.Option(
        None, "--min-confidence", min=0.0, max=1.0, help="Drop findings below this confidence."
    ),
    top: int = typer.Option(25, "--top", help="Findings to show in the terminal table."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only print the gate verdict."),
) -> None:
    """Scan a repository's FULL Git history for secrets and gate on severity."""
    from leaklens.config import load_config
    from leaklens.git.history import GitError
    from leaklens.reporting import parse_formats, write_reports
    from leaklens.reporting.policy import evaluate_gate
    from leaklens.reporting.terminal import print_summary
    from leaklens.scanner import Scanner, ScanOptions

    try:
        formats = parse_formats(fmt)
        local = Path(target)
        cfg = load_config(config, repo_path=local if local.is_dir() else None)
        if min_confidence is not None:
            cfg.min_confidence = min_confidence
        threshold = (fail_on or cfg.fail_on.value).lower()
        evaluate_gate([], threshold)  # validate early
    except (ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc

    if verify:
        err_console.print(VERIFY_WARNING)
    options = ScanOptions(
        since=since,
        max_commits=max_commits,
        check_breach=check_breach,
        check_osv=check_osv,
        verify=verify,
        no_git=no_git,
        config_path=config,
    )
    try:
        with err_console.status("Scanning history...") as status:
            def progress(n: int) -> None:
                status.update(f"Scanning history... {n} commits")

            result = Scanner(cfg, options, progress=progress).scan(target)
    except (GitError, FileNotFoundError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc

    written = write_reports(result, out, formats)
    gate = evaluate_gate(result, threshold, cfg.min_confidence)
    if not quiet:
        print_summary(result, console, top=top)
        for p in written:
            console.print(f"[dim]report:[/dim] {p}")
    style = "bold red" if gate.violated else "bold green"
    console.print(f"[{style}]{gate.message}[/{style}]")
    raise typer.Exit(EXIT_POLICY_VIOLATION if gate.violated else EXIT_OK)


@app.command()
def report(
    json_report: Path = typer.Argument(..., exists=True, dir_okay=False, help="LeakLens JSON."),
    fmt: str = typer.Option("html,sarif", "--format", "-f", help="Comma list: json,html,sarif."),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Output directory."),
) -> None:
    """Re-render HTML / SARIF (or JSON) from an existing JSON report."""
    from pydantic import ValidationError

    from leaklens.reporting import parse_formats, write_reports
    from leaklens.reporting.json_report import load_json

    try:
        result = load_json(json_report)
        for p in write_reports(result, out, parse_formats(fmt)):
            console.print(f"[dim]report:[/dim] {p}")
    except (ValueError, ValidationError, OSError) as exc:
        raise _fail(str(exc)) from exc


@rules_app.command("list")
def rules_list(
    category: str | None = typer.Option(None, "--category", "-c", help="Filter by category."),
) -> None:
    """List all detection rules."""
    from rich.table import Table

    from leaklens.detectors.regex import load_rules

    rules = [r for r in load_rules() if category is None or r.category == category]
    table = Table(title=f"LeakLens rules ({len(rules)})")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Name", overflow="fold")
    table.add_column("Category", style="magenta")
    table.add_column("Detector")
    table.add_column("Severity")
    for r in rules:
        table.add_row(r.id, r.name, r.category, r.detector, r.base_severity.value)
    console.print(table)
