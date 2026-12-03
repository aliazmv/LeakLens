"""Multi-repository scanning engine.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Scans many repositories concurrently (git is subprocess-bound, so threads
scale well), writes one report set per repository plus an aggregated
``leaklens-multi-summary.json`` that the dashboard and CI gate consume.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from leaklens.config import LeakLensConfig
from leaklens.git.history import GitError, is_git_repo, is_git_url
from leaklens.models import RepoSummary, ScanResult, Severity
from leaklens.reporting import safe_stem, write_reports
from leaklens.scanner import Scanner, ScanOptions, repo_display_name

SUMMARY_FILENAME = "leaklens-multi-summary.json"


class RepoOutcome(BaseModel):
    """Result row for one repository in a multi-repo scan."""

    target: str
    repo: str
    ok: bool = True
    error: str = ""
    commits_scanned: int = 0
    duration_seconds: float = 0.0
    summary: RepoSummary | None = None
    reports: list[str] = Field(default_factory=list)


class MultiScanSummary(BaseModel):
    """Aggregated multi-repository scan summary."""

    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    repos: list[RepoOutcome] = Field(default_factory=list)
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    active: int = 0
    archived: int = 0
    failed: int = 0


def discover_targets(source: Path | str) -> list[str]:
    """Resolve a ``repos.txt`` file or a directory into scan targets.

    * a text file: one path or git URL per line (``#`` comments allowed)
    * a git repository: just that repository
    * a directory: every immediate sub-directory that is a git repository
    """
    src = Path(source)
    if src.is_file():
        lines = src.read_text(encoding="utf-8").splitlines()
        targets = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
        base = src.parent
        return [
            t if is_git_url(t) or Path(t).is_absolute() else str((base / t).resolve())
            for t in targets
        ]
    if src.is_dir():
        if is_git_repo(src) and (src / ".git").exists():
            return [str(src)]
        return [str(p) for p in sorted(src.iterdir()) if p.is_dir() and is_git_repo(p)]
    raise FileNotFoundError(f"{source} is neither a repos file nor a directory")


def _unique_names(targets: list[str]) -> list[str]:
    seen: dict[str, int] = {}
    names = []
    for t in targets:
        base = repo_display_name(t)
        seen[base] = seen.get(base, 0) + 1
        names.append(base if seen[base] == 1 else f"{base}-{seen[base]}")
    return names


def scan_many(
    targets: list[str],
    out_dir: Path,
    formats: list[str],
    options: ScanOptions | None = None,
    config: LeakLensConfig | None = None,
    workers: int = 4,
    on_done: Callable[[RepoOutcome], None] | None = None,
    fail_on: str | None = None,
    fail_on_risk: int | None = None,
) -> tuple[MultiScanSummary, list[ScanResult]]:
    """Scan ``targets`` in parallel and write per-repo reports + the summary file."""
    base = options or ScanOptions()
    names = _unique_names(targets)

    def run(target: str, name: str) -> tuple[RepoOutcome, ScanResult | None]:
        opts = replace(base, repo_name=name)
        try:
            result = Scanner(config, opts).scan(target)
        except (GitError, FileNotFoundError, ValueError, OSError) as exc:
            return RepoOutcome(target=target, repo=name, ok=False, error=str(exc)), None
        if fail_on is not None:
            result.settings["fail_on"] = fail_on
        result.settings["fail_on_risk"] = fail_on_risk
        paths = write_reports(
            result, out_dir, formats, fail_on=fail_on, fail_on_risk=fail_on_risk
        )
        return (
            RepoOutcome(
                target=target,
                repo=name,
                commits_scanned=result.commits_scanned,
                duration_seconds=result.duration_seconds,
                summary=result.summary,
                reports=[p.name for p in paths],
            ),
            result,
        )

    outcomes: list[RepoOutcome] = []
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(run, t, n) for t, n in zip(targets, names, strict=True)]
        for fut in as_completed(futures):
            outcome, result = fut.result()
            outcomes.append(outcome)
            if result is not None:
                results.append(result)
            if on_done:
                on_done(outcome)

    outcomes.sort(key=lambda o: o.repo)
    by_sev = {s.value: 0 for s in reversed(list(Severity))}
    for o in outcomes:
        if o.summary:
            for k, v in o.summary.by_severity.items():
                by_sev[k] = by_sev.get(k, 0) + v
    summary = MultiScanSummary(
        repos=outcomes,
        total_findings=sum(o.summary.total for o in outcomes if o.summary),
        by_severity=by_sev,
        active=sum(o.summary.active for o in outcomes if o.summary),
        archived=sum(o.summary.archived for o in outcomes if o.summary),
        failed=sum(1 for o in outcomes if not o.ok),
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / SUMMARY_FILENAME).write_text(summary.model_dump_json(indent=2), encoding="utf-8")
    return summary, sorted(results, key=lambda r: safe_stem(r.repo))
