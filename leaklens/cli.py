"""Typer CLI: ``scan``, ``scan-multi``, ``report``, ``defectdojo-upload``, ``notify``,
``dashboard``, ``rules``, ``install-hook``, ``uninstall-hook``.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Exit codes: 0 = no findings at/above ``--fail-on`` (or ``--fail-on-risk``); 1 = policy violation;
2 = error.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.panel import Panel

from leaklens import __version__

if TYPE_CHECKING:
    from leaklens.models import ScanResult
    from leaklens.multi import RepoOutcome
    from leaklens.reporting.policy import GateResult

app = typer.Typer(
    name="leaklens",
    help="LeakLens: Git-history secret detection and exposure prioritization.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
rules_app = typer.Typer(help="Inspect the detection rule library.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
baseline_app = typer.Typer(
    help="Record reviewed findings so the gate fails only on new exposure.",
    no_args_is_help=True,
)
app.add_typer(baseline_app, name="baseline")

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
ACCOUNT_WARNING = (
    "[bold yellow]WARNING:[/bold yellow] --check-account-breach sends e-mail addresses found "
    "next to leaked passwords{authors} to {provider} in clear text (unlike the k-anonymity "
    "password check). Each address is sent once; reports show them masked."
)


def _breach_options(
    check_breach: bool,
    breach_db: Path | None,
    no_breach_cache: bool,
    check_account_breach: bool,
    include_authors: bool,
) -> dict[str, object]:
    """Validate the breach flags, print the privacy warning, return ScanOptions kwargs."""
    if include_authors and not check_account_breach:
        raise ValueError("--include-authors requires --check-account-breach")
    if breach_db is not None and not breach_db.is_file():
        raise ValueError(f"--breach-db: no such file: {breach_db}")
    if check_account_breach:
        provider = (
            "Have I Been Pwned (HIBP_API_KEY)" if os.environ.get("HIBP_API_KEY")
            else "XposedOrNot"
        )
        authors = " (and commit-author e-mails)" if include_authors else ""
        err_console.print(ACCOUNT_WARNING.format(authors=authors, provider=provider))
    return {
        "check_breach": check_breach or breach_db is not None,
        "breach_db": breach_db,
        "breach_cache": not no_breach_cache,
        "check_account_breach": check_account_breach,
        "include_authors": include_authors,
    }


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
    target: str = typer.Argument(
        ".", help="Local repository path, bare repo, or git URL (default: current folder)."
    ),
    fmt: str | None = typer.Option(
        None, "--format", "-f",
        help=(
            "json,html,sarif,defectdojo,codequality,junit "
            "(default: json,html; none with --staged)."
        ),
    ),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Output directory."),
    staged: bool = typer.Option(
        False, "--staged",
        help="Scan only the staged lines of the next commit (no history, no reports).",
    ),
    baseline_path: Path | None = typer.Option(
        None, "--baseline",
        help="Baseline of reviewed findings; matching findings do not fail the gate.",
    ),
    show_baselined: bool = typer.Option(
        False, "--show-baselined",
        help="Also list findings that the baseline accepted (hidden by default).",
    ),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="critical|high|medium|low|none (default: config, else high)."
    ),
    since: str | None = typer.Option(None, "--since", help="Only commits after DATE (git syntax)."),
    max_commits: int | None = typer.Option(None, "--max-commits", min=1, help="Commit cap."),
    check_breach: bool = typer.Option(
        False, "--check-breach",
        help="Check passwords against Pwned Passwords (k-anonymity, opt-in, cached 7 days).",
    ),
    breach_db: Path | None = typer.Option(
        None, "--breach-db",
        help="Offline sorted SHA1:COUNT Pwned Passwords file; no network request is made.",
    ),
    no_breach_cache: bool = typer.Option(
        False, "--no-breach-cache", help="Do not read or write the breach range cache."
    ),
    check_account_breach: bool = typer.Option(
        False, "--check-account-breach",
        help="Opt-in: check e-mails next to leaked passwords in breach data (sends the e-mail).",
    ),
    include_authors: bool = typer.Option(
        False, "--include-authors",
        help="With --check-account-breach: also check commit-author e-mails.",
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
    fail_on_risk: int | None = typer.Option(
        None, "--fail-on-risk", min=0, max=101,
        help="Also fail when any finding's 0-100 risk score is >= N (default: config, else off).",
    ),
    top: int = typer.Option(25, "--top", help="Findings to show in the terminal table."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only print the gate verdict."),
    defectdojo: bool = typer.Option(
        False, "--defectdojo",
        help="Also upload to DefectDojo (DD_URL, DD_API_KEY); the product is auto-created.",
    ),
    dd_product: str | None = typer.Option(
        None, "--dd-product", help="DefectDojo product name (default: repository name)."
    ),
    open_result: bool = typer.Option(
        False, "--open", help="Open the result in the browser (DefectDojo, else HTML report)."
    ),
    notify: str | None = typer.Option(
        None, "--notify",
        help="Send an alert: telegram,slack,discord,webhook (configured via env vars).",
    ),
    notify_on: str = typer.Option(
        "findings", "--notify-on", help="When to alert: findings|fail|always."
    ),
) -> None:
    """Scan a repository's FULL Git history for secrets and gate on severity.

    With ``--staged`` only the lines the next ``git commit`` would add are scanned, which
    makes the command usable as a pre-commit hook. The policy gate, exit codes (0/1/2),
    masking and allowlists are identical in both modes.
    """

    from leaklens.baseline import (
        BaselineError,
    )
    from leaklens.baseline import (
        load as load_baseline,
    )
    from leaklens.baseline import (
        resolve as resolve_baseline,
    )
    from leaklens.config import load_config
    from leaklens.git.history import GitError
    from leaklens.reporting import parse_formats, write_reports
    from leaklens.reporting.policy import evaluate_gate
    from leaklens.reporting.terminal import print_staged, print_summary
    from leaklens.scanner import Scanner, ScanOptions

    try:
        if staged:
            conflicting = [
                name
                for name, used in (
                    ("--since", since is not None),
                    ("--max-commits", max_commits is not None),
                    ("--check-breach", check_breach),
                    ("--breach-db", breach_db is not None),
                    ("--check-account-breach", check_account_breach),
                    ("--check-osv", check_osv),
                    ("--verify", verify),
                    ("--no-git", no_git),
                    ("--baseline", baseline_path is not None),
                )
                if used
            ]
            if conflicting:
                raise ValueError(
                    f"--staged scans only the index and cannot be combined with "
                    f"{', '.join(conflicting)}"
                )
        formats = parse_formats(fmt if fmt is not None else ("" if staged else "json,html"))
        local = Path(target)
        cfg = load_config(config, repo_path=local if local.is_dir() else None)
        if min_confidence is not None:
            cfg.min_confidence = min_confidence
        threshold = (fail_on or cfg.fail_on.value).lower()
        risk_threshold = fail_on_risk if fail_on_risk is not None else cfg.fail_on_risk
        evaluate_gate([], threshold, fail_on_risk=risk_threshold)  # validate early
        channels = _alert_channels(notify, notify_on)
        baseline = None
        if not staged:
            resolved = resolve_baseline(
                baseline_path, cfg.baseline, local if local.is_dir() else None
            )
            if resolved is not None:
                baseline = load_baseline(resolved)
    except (BaselineError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc
    dd_url, dd_key = os.environ.get("DD_URL", ""), os.environ.get("DD_API_KEY", "")
    if defectdojo:
        if not (dd_url and dd_key):  # fail before spending time on the scan
            raise _fail("--defectdojo needs the DD_URL and DD_API_KEY environment variables")
        if "defectdojo" not in formats:
            formats.append("defectdojo")

    if verify:
        err_console.print(VERIFY_WARNING)
    try:
        breach_opts = _breach_options(
            check_breach, breach_db, no_breach_cache, check_account_breach, include_authors
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    options = ScanOptions(
        since=since,
        max_commits=max_commits,
        check_osv=check_osv,
        **breach_opts,  # type: ignore[arg-type]
        verify=verify,
        no_git=no_git,
        config_path=config,
        baseline=baseline,
    )
    try:
        if staged:
            with err_console.status("Scanning staged changes..."):
                result = Scanner(cfg, options).scan_staged(target)
        else:
            with err_console.status("Scanning history...") as status:
                def progress(n: int) -> None:
                    status.update(f"Scanning history... {n} commits")

                result = Scanner(cfg, options, progress=progress).scan(target)
    except (GitError, FileNotFoundError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc

    # record the effective gate so reports re-rendered later (report, pr-comment,
    # JUnit) judge findings exactly like this run did
    result.settings["fail_on"] = threshold
    result.settings["fail_on_risk"] = risk_threshold
    written = (
        write_reports(
            result,
            out,
            formats,
            fail_on=threshold,
            min_confidence=cfg.min_confidence,
            fail_on_risk=risk_threshold,
        )
        if formats
        else []
    )
    gate = evaluate_gate(result, threshold, cfg.min_confidence, risk_threshold)
    if result.summary.baselined:
        err_console.print(
            f"[yellow]note:[/yellow] {result.summary.baselined} finding(s) are accepted in the "
            "baseline and do not fail the gate; rotate the credentials anyway."
        )
    if not quiet:
        if staged:
            print_staged(result, console, top=top)
        else:
            print_summary(result, console, top=top, show_baselined=show_baselined)
            if baseline is not None:
                console.print(
                    f"[dim]baseline:[/dim] {baseline.path} "
                    f"({len(baseline.entries)} entries, {result.summary.baselined} matched)"
                )
        for p in written:
            console.print(f"[dim]report:[/dim] {p}")
    for warning in result.errors:
        err_console.print(f"[yellow]warning:[/yellow] {warning}")
    _step_summary([result], gate)
    style = "bold red" if gate.violated else "bold green"
    console.print(f"[{style}]{gate.message}[/{style}]")

    link: str | None = None
    if defectdojo:
        from leaklens.reporting.defectdojo import DefectDojoError

        report = next(p for p in written if p.name.endswith(".defectdojo.json"))
        try:
            link = _upload_and_report(report, dd_url, dd_key, dd_product or result.repo)
        except (DefectDojoError, OSError) as exc:
            raise _fail(f"DefectDojo upload failed: {exc}") from exc
    if channels:
        _send_alerts([result], gate, channels, notify_on, {"DefectDojo": link} if link else {})
    if open_result:
        import webbrowser

        html = next((p for p in written if p.suffix == ".html"), None)
        target_url = link or (html.resolve().as_uri() if html else None)
        if target_url:
            webbrowser.open(target_url)
    raise typer.Exit(EXIT_POLICY_VIOLATION if gate.violated else EXIT_OK)


def _step_summary(results: list[ScanResult], gate: GateResult) -> None:
    """Write a Markdown job summary when running inside GitHub Actions."""
    from leaklens.reporting.markdown import append_step_summary, render_markdown

    try:
        append_step_summary(render_markdown(results, gate))
    except OSError as exc:
        err_console.print(f"[yellow]warning:[/yellow] could not write step summary: {exc}")


def _alert_channels(notify: str | None, notify_on: str) -> list[str]:
    """Validate ``--notify`` / ``--notify-on`` before scanning; raises ValueError."""
    from leaklens.notify import missing_env, parse_channels, should_notify

    should_notify(notify_on, 0, False)
    channels = parse_channels(notify)
    missing = missing_env(channels)
    if missing:
        raise ValueError(f"--notify {','.join(channels)} needs {', '.join(missing)}")
    return channels


def _send_alerts(
    results: list[ScanResult], gate: GateResult, channels: list[str], notify_on: str,
    links: dict[str, str],
) -> bool:
    """Send alerts; a failure is a warning only. Returns True if every channel succeeded."""
    from leaklens.notify import build_alert, ci_run_url, notify_all, should_notify

    total = sum(len(r.findings) for r in results)
    if not should_notify(notify_on, total, gate.violated):
        console.print(f"[dim]alert skipped (--notify-on {notify_on})[/dim]")
        return True
    run = ci_run_url()
    if run:
        links = {**links, "CI run": run}
    alert = build_alert(results, gate.violated, gate.message, gate.threshold, links)
    ok = True
    for channel, error in notify_all(channels, alert).items():
        if error is None:
            console.print(f"Alert sent: {channel}")
        else:
            ok = False
            err_console.print(f"[yellow]warning:[/yellow] alert not sent - {error}")
    return ok


@app.command("scan-multi")
def scan_multi(
    source: Path = typer.Argument(
        ..., help="repos.txt (one path/URL per line) or a directory of git repositories."
    ),
    fmt: str = typer.Option(
        "json,html", "--format", "-f", help="json,html,sarif,defectdojo,codequality,junit"
    ),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Output directory."),
    fail_on: str = typer.Option("high", "--fail-on", help="critical|high|medium|low|none."),
    fail_on_risk: int | None = typer.Option(
        None, "--fail-on-risk", min=0, max=101, help="Also fail when any risk score is >= N."
    ),
    workers: int = typer.Option(4, "--workers", "-w", min=1, max=32, help="Parallel scans."),
    since: str | None = typer.Option(None, "--since", help="Only commits after DATE."),
    max_commits: int | None = typer.Option(None, "--max-commits", min=1, help="Commit cap."),
    check_breach: bool = typer.Option(
        False, "--check-breach",
        help="Check passwords against Pwned Passwords (k-anonymity, opt-in, cached 7 days).",
    ),
    breach_db: Path | None = typer.Option(
        None, "--breach-db",
        help="Offline sorted SHA1:COUNT Pwned Passwords file; no network request is made.",
    ),
    no_breach_cache: bool = typer.Option(
        False, "--no-breach-cache", help="Do not read or write the breach range cache."
    ),
    check_account_breach: bool = typer.Option(
        False, "--check-account-breach",
        help="Opt-in: check e-mails next to leaked passwords in breach data (sends the e-mail).",
    ),
    include_authors: bool = typer.Option(
        False, "--include-authors",
        help="With --check-account-breach: also check commit-author e-mails.",
    ),
    check_osv: bool = typer.Option(False, "--check-osv", help="OSV.dev dependency check."),
    verify: bool = typer.Option(False, "--verify", help="Opt-in liveness. ONLY repos you own."),
    config: Path | None = typer.Option(
        None, "--config", "-c", help="Shared config (default: each repo's .leaklens.yml)."
    ),
    notify: str | None = typer.Option(
        None, "--notify",
        help="Send an alert: telegram,slack,discord,webhook (configured via env vars).",
    ),
    notify_on: str = typer.Option(
        "findings", "--notify-on", help="When to alert: findings|fail|always."
    ),
) -> None:
    """Scan many repositories in parallel and gate on the combined result."""
    from rich.table import Table

    from leaklens.config import load_config
    from leaklens.multi import SUMMARY_FILENAME, discover_targets, scan_many
    from leaklens.reporting import parse_formats
    from leaklens.reporting.policy import evaluate_gate
    from leaklens.scanner import ScanOptions

    try:
        formats = parse_formats(fmt)
        evaluate_gate([], fail_on, fail_on_risk=fail_on_risk)
        targets = discover_targets(source)
        shared_cfg = load_config(config) if config else None
        channels = _alert_channels(notify, notify_on)
    except (ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc
    if not targets:
        raise _fail(f"no git repositories found in {source}")
    if verify:
        err_console.print(VERIFY_WARNING)

    try:
        breach_opts = _breach_options(
            check_breach, breach_db, no_breach_cache, check_account_breach, include_authors
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    options = ScanOptions(
        since=since, max_commits=max_commits, check_osv=check_osv, verify=verify,
        **breach_opts,  # type: ignore[arg-type]
    )
    console.print(f"Scanning {len(targets)} repositories with {workers} worker(s)...")

    def done(o: RepoOutcome) -> None:
        status = "[green]ok[/green]" if o.ok else f"[red]failed: {o.error}[/red]"
        console.print(f"  {o.repo}: {status}")

    summary, results = scan_many(
        targets, out, formats, options, shared_cfg, workers, done,
        fail_on=fail_on, fail_on_risk=fail_on_risk,
    )
    gate = evaluate_gate(results, fail_on, fail_on_risk=fail_on_risk)

    table = Table(title="LeakLens multi-repository summary")
    for col in ("Repository", "Findings", "Critical", "High", "Active", "Archived", "Status"):
        table.add_column(col)
    for o in summary.repos:
        s = o.summary
        b = s.by_severity if s else {}
        table.add_row(
            o.repo, str(s.total if s else "-"), str(b.get("critical", "-")),
            str(b.get("high", "-")), str(s.active if s else "-"), str(s.archived if s else "-"),
            "ok" if o.ok else "error",
        )
    console.print(table)
    console.print(f"[dim]summary:[/dim] {out / SUMMARY_FILENAME}")
    _step_summary(results, gate)
    style = "bold red" if gate.violated else "bold green"
    console.print(f"[{style}]{gate.message}[/{style}]")
    if channels:
        _send_alerts(results, gate, channels, notify_on, {})
    if gate.violated:
        raise typer.Exit(EXIT_POLICY_VIOLATION)
    raise typer.Exit(EXIT_ERROR if summary.failed else EXIT_OK)


@app.command("install-hook")
def install_hook(
    target: str = typer.Argument(
        ".", help="Repository to install the hook in (default: current folder)."
    ),
    force: bool = typer.Option(
        False, "--force",
        help="Save an existing hook as pre-commit.bak and replace it.",
    ),
) -> None:
    """Install a pre-commit hook that runs 'leaklens scan --staged'.

    The hook blocks a commit only when the policy gate does, so the threshold stays in
    .leaklens.yml. An existing hook is never overwritten without --force.
    """
    from leaklens.git.history import GitError
    from leaklens.hooks import HookError, install

    try:
        path, backup = install(target, force=force)
    except (HookError, GitError, OSError) as exc:
        raise _fail(str(exc)) from exc
    console.print(f"[green]hook installed:[/green] {path}")
    if backup is not None:
        console.print(f"[yellow]previous hook saved as:[/yellow] {backup}")
    console.print(
        "[dim]Runs 'leaklens scan --staged' on every commit. Remove it with "
        "'leaklens uninstall-hook'.[/dim]"
    )


@app.command("uninstall-hook")
def uninstall_hook(
    target: str = typer.Argument(
        ".", help="Repository to remove the hook from (default: current folder)."
    ),
) -> None:
    """Remove the LeakLens pre-commit hook; hooks written by others are left alone."""
    from leaklens.git.history import GitError
    from leaklens.hooks import HookError, uninstall

    try:
        removed = uninstall(target)
    except (HookError, GitError, OSError) as exc:
        raise _fail(str(exc)) from exc
    if removed is None:
        console.print("No pre-commit hook to remove.")
        return
    console.print(f"[green]hook removed:[/green] {removed}")


BASELINE_WARNING = (
    "Baselined findings are excluded from the policy gate. A baseline is triage "
    "metadata, not proof that a credential is safe: rotate it, keep it out of the code "
    "and clean up history anyway."
)


def _baseline_warning() -> None:
    """Print the security warning that every command writing a baseline must show."""
    console.print(Panel(BASELINE_WARNING, title="Baseline", border_style="yellow"))


@baseline_app.command("create")
def baseline_create(
    target: str = typer.Argument(
        ".", help="Repository to baseline (default: current folder)."
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Where to write (default: <repo>/.leaklens-baseline.json)."
    ),
    reason: str = typer.Option(
        "", "--reason", help="Why these findings are accepted; stored in every entry."
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to .leaklens.yml."),
) -> None:
    """Record the current findings as reviewed, so only NEW findings fail the gate."""
    from leaklens.baseline import DEFAULT_FILENAME, from_findings, save
    from leaklens.config import load_config
    from leaklens.git.history import GitError
    from leaklens.scanner import Scanner, ScanOptions

    local = Path(target)
    if not local.exists():
        raise _fail(f"target not found: {target}")
    try:
        cfg = load_config(config, repo_path=local if local.is_dir() else None)
        result = Scanner(cfg, ScanOptions(config_path=config)).scan(target)
    except (GitError, FileNotFoundError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc

    destination = out or (
        local / DEFAULT_FILENAME if local.is_dir() else Path(DEFAULT_FILENAME)
    )
    baseline = from_findings(result.findings, repo=result.repo, reason=reason)
    try:
        written = save(baseline, destination)
    except OSError as exc:
        raise _fail(f"cannot write {destination}: {exc}") from exc
    console.print(
        f"[green]baseline written:[/green] {written} "
        f"({len(baseline.entries)} finding(s) from {result.repo})"
    )
    if reason:
        console.print(f"[dim]reason:[/dim] {reason}")
    _baseline_warning()


@baseline_app.command("update")
def baseline_update(
    target: str = typer.Argument(
        ".", help="Repository to re-scan (default: current folder)."
    ),
    baseline_file: Path | None = typer.Option(
        None, "--baseline", "-b",
        help="Baseline file (default: .leaklens.yml, else auto-discovery).",
    ),
    accept_new: bool = typer.Option(
        False, "--accept-new",
        help="Also record findings that are not in the baseline yet (explicit risk acceptance).",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the changes without writing."),
    reason: str = typer.Option("", "--reason", help="Reason stored on newly accepted entries."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to .leaklens.yml."),
) -> None:
    """Prune stale entries; with --accept-new, also record newly reviewed findings.

    New findings are never accepted automatically, at any severity. Stale entries are
    removed by default because that can only make the gate stricter, and every removal
    is printed.
    """
    from leaklens.baseline import (
        BaselineError,
        save,
    )
    from leaklens.baseline import (
        load as load_baseline,
    )
    from leaklens.baseline import (
        resolve as resolve_baseline,
    )
    from leaklens.baseline import (
        update as update_baseline,
    )
    from leaklens.config import load_config
    from leaklens.git.history import GitError
    from leaklens.scanner import Scanner, ScanOptions

    local = Path(target)
    if not local.exists():
        raise _fail(f"target not found: {target}")
    try:
        cfg = load_config(config, repo_path=local if local.is_dir() else None)
        path = resolve_baseline(
            baseline_file, cfg.baseline, local if local.is_dir() else None
        )
        if path is None:
            raise BaselineError(
                "no baseline found; run 'leaklens baseline create' first or pass --baseline"
            )
        baseline = load_baseline(path)
        result = Scanner(cfg, ScanOptions(config_path=config)).scan(target)
    except (BaselineError, GitError, FileNotFoundError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc

    report_ = update_baseline(
        baseline, result.findings, accept_new=accept_new, reason=reason
    )
    for entry in report_.removed:
        console.print(
            f"[yellow]removed:[/yellow] {entry.file} ({entry.rule_id}) - no longer found"
        )
    for entry in report_.reaccepted:
        console.print(
            f"[green]re-accepted:[/green] {entry.file} ({entry.rule_id}) - "
            f"now {entry.exposure_status}"
        )
    for entry in report_.added:
        console.print(
            f"[green]accepted:[/green] {entry.file} ({entry.rule_id}) - "
            f"{entry.exposure_status}"
        )
    for kind, finding in report_.pending:
        label = "new" if kind == "new" else "escalated (was archived, now active)"
        console.print(
            f"[red]{label}:[/red] {finding.file}:{finding.line} "
            f"({finding.rule_id}, {finding.severity.value}) - not accepted, still gated"
        )
    if report_.pending:
        console.print(
            f"[bold]{len(report_.pending)} finding(s) need review.[/bold] Re-run with "
            "--accept-new to accept them; that removes them from the gate."
        )
    if not report_.changed:
        console.print("[dim]baseline unchanged[/dim]")
        return
    if dry_run:
        console.print("[dim]dry run: nothing written[/dim]")
        return
    try:
        written = save(baseline, path)
    except OSError as exc:
        raise _fail(f"cannot write {path}: {exc}") from exc
    console.print(f"[green]baseline updated:[/green] {written}")
    _baseline_warning()


@baseline_app.command("show")
def baseline_show(
    target: str = typer.Argument(
        ".", help="Repository whose baseline to list (default: current folder)."
    ),
    baseline_file: Path | None = typer.Option(
        None, "--baseline", "-b", help="Baseline file (default: auto-discovery)."
    ),
) -> None:
    """List the findings a baseline accepts (metadata only, no secret values)."""
    from rich.table import Table

    from leaklens.baseline import BaselineError
    from leaklens.baseline import load as load_baseline
    from leaklens.baseline import resolve as resolve_baseline

    local = Path(target)
    try:
        path = resolve_baseline(
            baseline_file, None, local if local.is_dir() else None
        )
        if path is None:
            raise BaselineError(
                "no baseline found; run 'leaklens baseline create' first or pass --baseline"
            )
        baseline = load_baseline(path)
    except (BaselineError, OSError) as exc:
        raise _fail(str(exc)) from exc

    table = Table(title=f"Baseline {path.name} ({len(baseline.entries)} entries)")
    for column in ("File", "Rule", "Exposure", "Accepted", "Reason", "Id"):
        table.add_column(column, overflow="fold")
    for entry in baseline.entries:
        table.add_row(
            entry.file, entry.rule_id, entry.exposure_status, entry.created_at[:10],
            entry.reason or "-", entry.id,
        )
    console.print(table)
    console.print(
        "[dim]A baseline accepts a finding at a file; it does not make a credential "
        "safe.[/dim]"
    )


@app.command()
def report(
    json_report: Path = typer.Argument(..., exists=True, dir_okay=False, help="LeakLens JSON."),
    fmt: str = typer.Option(
        "html,sarif", "--format", "-f", help="json,html,sarif,defectdojo,codequality,junit"
    ),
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


@app.command("defectdojo-upload")
def defectdojo_upload(
    report_file: Path = typer.Argument(
        ..., exists=True, dir_okay=False, help="A *.defectdojo.json report (--format defectdojo)."
    ),
    product: str = typer.Option(..., "--product", "-p", help="DefectDojo product (e.g. repo)."),
    url: str = typer.Option(..., "--url", envvar="DD_URL", help="DefectDojo base URL."),
    api_key: str = typer.Option(
        ..., "--api-key", envvar="DD_API_KEY", show_default=False,
        help="API v2 key; prefer the DD_API_KEY environment variable.",
    ),
    product_type: str = typer.Option("LeakLens", "--product-type", envvar="DD_PRODUCT_TYPE"),
    engagement: str = typer.Option("Secrets (CI)", "--engagement", envvar="DD_ENGAGEMENT"),
) -> None:
    """Upload a report to DefectDojo; product/engagement/test are created automatically."""
    from leaklens.reporting.defectdojo import DefectDojoError

    try:
        _upload_and_report(report_file, url, api_key, product, product_type, engagement)
    except (DefectDojoError, OSError) as exc:
        raise _fail(str(exc)) from exc


def _upload_and_report(
    report_file: Path, url: str, api_key: str, product: str,
    product_type: str = "LeakLens", engagement: str = "Secrets (CI)",
) -> str | None:
    """Upload to DefectDojo, print what happened and return the link to the test."""
    from leaklens.reporting.defectdojo import upload_defectdojo, upload_summary

    resp = upload_defectdojo(report_file, url, api_key, product, product_type, engagement)
    total = resp.get("statistics", {}).get("after", {}).get("total", {}).get("total")
    console.print(
        f"DefectDojo: {total if total is not None else '?'} findings in asset '{product}' "
        f"(product_id={resp.get('product_id')} test_id={resp.get('test_id')}) "
        f"{upload_summary(resp)}"
    )
    if not resp.get("test_id"):
        return None
    link = f"{url.rstrip('/')}/test/{resp['test_id']}"
    console.print(f"Open: {link}", soft_wrap=True)
    return link


@app.command()
def notify(
    reports: list[Path] | None = typer.Argument(
        None, help="LeakLens JSON report(s). Omit them with --test."
    ),
    to: str = typer.Option(..., "--to", help="telegram,slack,discord,webhook"),
    fail_on: str = typer.Option("high", "--fail-on", help="Gate used for the alert verdict."),
    notify_on: str = typer.Option("findings", "--notify-on", help="findings|fail|always."),
    link: list[str] | None = typer.Option(
        None, "--link", help="Extra link as LABEL=URL (repeatable), e.g. DefectDojo=https://..."
    ),
    test: bool = typer.Option(
        False, "--test", help="Send a test message (and list the chats that wrote to the bot)."
    ),
) -> None:
    """Send a scan alert from existing reports (or a test message) to chat / webhooks."""

    from pydantic import ValidationError

    from leaklens.notify import (
        NotifyError,
        missing_env,
        notify_all,
        parse_channels,
        ping_alert,
        should_notify,
        telegram_chats,
    )
    from leaklens.reporting.json_report import load_json
    from leaklens.reporting.policy import evaluate_gate

    try:
        channels = parse_channels(to)
        evaluate_gate([], fail_on)
        should_notify(notify_on, 0, False)
        links = dict(item.split("=", 1) for item in (link or []) if "=" in item)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    if not channels:
        raise _fail("--to needs at least one channel")

    if not test:
        if not reports:
            raise _fail("give one or more JSON reports, or use --test")
        missing = missing_env(channels)
        if missing:
            raise _fail(f"set {', '.join(missing)}")
        try:
            results = [load_json(p) for p in reports]
        except (ValueError, ValidationError, OSError) as exc:
            raise _fail(str(exc)) from exc
        gate = evaluate_gate(results, fail_on)
        ok = _send_alerts(results, gate, channels, notify_on, links)
        raise typer.Exit(EXIT_OK if ok else EXIT_ERROR)

    if (
        "telegram" in channels
        and os.environ.get("TELEGRAM_BOT_TOKEN")
        and not os.environ.get("TELEGRAM_CHAT_ID")
    ):
        try:
            chats = telegram_chats()
        except NotifyError as exc:
            raise _fail(str(exc)) from exc
        if chats:
            console.print("Chats that wrote to your bot (use one as TELEGRAM_CHAT_ID):")
            for chat in chats:
                console.print(f"  {chat}")
        else:
            console.print("No chats yet: send any message to your bot, then run this again.")
    missing = missing_env(channels)
    if missing:
        raise _fail(f"set {', '.join(missing)}")
    failed = False
    for channel, error in notify_all(channels, ping_alert()).items():
        if error is None:
            console.print(f"Test alert sent: {channel}")
        else:
            failed = True
            err_console.print(f"[red]not sent[/red] - {error}")
    raise typer.Exit(EXIT_ERROR if failed else EXIT_OK)


@app.command("pr-comment")
def pr_comment(
    report_file: Path = typer.Argument(..., exists=True, dir_okay=False, help="LeakLens JSON."),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="Gate threshold (default: from the report)."
    ),
    fail_on_risk: int | None = typer.Option(
        None, "--fail-on-risk", help="Risk gate 0-101 (default: from the report)."
    ),
) -> None:
    """Post or update the LeakLens report comment on the current pull request.

    Configured only through the environment: GITHUB_TOKEN, GITHUB_REPOSITORY and
    GITHUB_EVENT_PATH. Needs ``pull-requests: write``; on a fork PR the token is
    read-only and the failure degrades to a ``::warning::``.
    """
    from leaklens.reporting.pr_comment import post_pr_comment

    status = post_pr_comment(report_file, fail_on, fail_on_risk)
    if status == "created":
        console.print("PR comment written.")
    elif status == "updated":
        console.print("PR comment updated.")
    elif status == "not-a-pull-request":
        console.print("[dim]not a pull_request event; no comment written[/dim]")
    elif status == "missing-configuration":
        err_console.print("[yellow]warning:[/yellow] GITHUB_TOKEN / GITHUB_REPOSITORY not set")
    elif status == "fork-read-only":
        console.print(
            "::warning title=LeakLens::Could not write the PR comment (HTTP 403); "
            "on a fork pull request the token is read-only."
        )
    else:  # request-failed | http-error
        console.print(
            f"::warning title=LeakLens::Could not write the PR comment ({status})."
        )
    raise typer.Exit(EXIT_OK)


@app.command()
def dashboard(
    reports: Path = typer.Option(Path("reports"), "--reports", "-r", help="Reports directory."),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (keep local)."),
    port: int = typer.Option(8000, "--port", "-p", help="Port."),
    scan: bool | None = typer.Option(
        None, "--scan/--no-scan",
        help="Allow starting scans from the browser (default: on when bound to 127.0.0.1).",
    ),
) -> None:
    """Serve the results dashboard over the JSON reports in a directory."""
    try:
        from leaklens.dashboard.app import run
    except ImportError as exc:
        raise _fail("dashboard extras missing: pip install 'leaklens[dashboard]'") from exc
    if not reports.is_dir():
        raise _fail(f"reports directory not found: {reports} (run 'leaklens scan' first)")
    if host not in ("127.0.0.1", "localhost", "::1"):
        err_console.print(
            "[yellow]warning:[/yellow] the dashboard has no authentication; binding to "
            f"{host} exposes masked findings to your network."
        )
    allow_scan = scan if scan is not None else host in ("127.0.0.1", "localhost", "::1")
    console.print(f"LeakLens dashboard on [bold]http://{host}:{port}[/bold]  (Ctrl+C to stop)")
    if allow_scan:
        from leaklens.dashboard.jobs import ScanJobs

        cfg = ScanJobs(reports).config()
        dd = (f"on ({cfg['defectdojo_url']})" if cfg["defectdojo"]
              else "off (set DD_URL, DD_API_KEY)")
        alerts = ", ".join(cfg["channels"]) or "off (e.g. TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)"
        console.print(f"Scan from the browser: on | DefectDojo: {dd} | Alerts: {alerts}")
    run(reports, host=host, port=port, allow_scan=allow_scan)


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
