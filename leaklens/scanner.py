"""Scan orchestration: history -> detection -> dedup -> exposure -> scoring -> findings.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Raw secret values are held only in the in-memory ``_secrets`` map for the
duration of one scan (needed for the HEAD exposure check and the opt-in
breach/verify lookups). They are never placed on a model and are discarded
when the scan returns.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from leaklens import __version__
from leaklens.config import LeakLensConfig, load_config
from leaklens.detectors.pipeline import Candidate, DetectionPipeline
from leaklens.git import history
from leaklens.git.exposure import HeadIndex, build_head_index
from leaklens.git.history import GitError, run_git
from leaklens.models import ExposureStatus, Finding, ScanResult, VerificationStatus
from leaklens.remediation.guides import remediation_steps
from leaklens.scoring.risk import ScoringConfig, compute_all_scores
from leaklens.scoring.severity import compute_radius, compute_severity, describe_impact

if TYPE_CHECKING:
    import httpx

MAX_COMMITS_LISTED = 25
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}

ProgressFn = Callable[[int], None]


@dataclass
class ScanOptions:
    """Per-scan switches coming from the CLI."""

    since: str | None = None
    max_commits: int | None = None
    branches: list[str] | None = None
    check_breach: bool = False
    check_osv: bool = False
    verify: bool = False
    no_git: bool = False
    repo_name: str | None = None
    config_path: Path | None = None


@dataclass
class _Occurrence:
    """Aggregated sightings of one (fingerprint, file) pair across history."""

    cand: Candidate
    file: str
    first_sha: str
    first_author: str
    first_date: datetime | None
    first_line: int
    first_order: int
    last_sha: str
    last_date: datetime | None
    last_order: int
    commits: list[str] = field(default_factory=list)
    authors: set[str] = field(default_factory=set)
    branches: set[str] = field(default_factory=set)


def _is_earlier(
    date_a: datetime | None, order_a: int, date_b: datetime | None, order_b: int
) -> bool:
    """True if sighting A happened before B (``git log`` order is newest-first)."""
    if date_a is not None and date_b is not None and date_a != date_b:
        return date_a < date_b
    return order_a > order_b


def repo_display_name(target: str) -> str:
    """Short repository name for a path or URL."""
    t = target.rstrip("/\\")
    name = t.replace("\\", "/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    name = name.removesuffix(".git")
    if name in ("", "."):
        name = Path(target).resolve().name
    return name or "repository"


class Scanner:
    """Scans one repository (local path, bare repo, remote URL or plain directory)."""

    def __init__(
        self,
        config: LeakLensConfig | None = None,
        options: ScanOptions | None = None,
        progress: ProgressFn | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.options = options or ScanOptions()
        self.http_client = http_client
        self._explicit_config = config
        self.progress = progress
        self._secrets: dict[str, str] = {}
        self._multiline: set[str] = set()

    # ------------------------------------------------------------------ entry points
    def scan(self, target: str) -> ScanResult:
        """Scan a path or git URL and return a :class:`ScanResult`."""
        name = self.options.repo_name or repo_display_name(target)
        if history.is_git_url(target):
            with tempfile.TemporaryDirectory(prefix="leaklens-") as tmp:
                repo = history.clone_repo(target, Path(tmp) / "repo.git")
                return self._scan_path(repo, name, display_path=target)
        path = Path(target)
        if not path.exists():
            raise FileNotFoundError(f"target not found: {target}")
        return self._scan_path(path, name, display_path=str(path.resolve()))

    def _scan_path(self, path: Path, name: str, display_path: str) -> ScanResult:
        config = self._explicit_config or load_config(self.options.config_path, repo_path=path)
        self.pipeline = DetectionPipeline(config)
        self.config = config
        started = time.perf_counter()
        use_git = not self.options.no_git and history.is_git_repo(path)
        result = ScanResult(
            repo=name,
            repo_path=display_path,
            version=__version__,
            scan_mode="git-history" if use_git else "filesystem",
        )
        try:
            if use_git:
                occurrences = self._scan_history(path, result)
                index = build_head_index(
                    path, self._secrets, self._multiline, max_bytes=config.max_file_bytes
                )
            else:
                occurrences = self._scan_filesystem(path, result)
                index = HeadIndex()
                for occ in occurrences.values():
                    index.add(occ.cand.fingerprint, f"{occ.file}:{occ.first_line}")
            result.findings = self._build_findings(name, occurrences, index)
            self._enrich(result, path)
            # Compute risk scores for findings and repository
            scoring_config = ScoringConfig(
                severity_scores=self.config.scoring.severity_scores,
                classification_thresholds=self.config.scoring.classification_thresholds,
                confidence_multipliers=self.config.scoring.confidence_multipliers,
                validity_bonuses=self.config.scoring.validity_bonuses,
                exposure_multipliers=self.config.scoring.exposure_multipliers,
                branch_factor=self.config.scoring.branch_factor,
                diminishing_returns_k=self.config.scoring.diminishing_returns_k,
                max_score=self.config.scoring.max_score,
            )
            result.findings, _, _ = compute_all_scores(result.findings, scoring_config)
            result.findings.sort(
                key=lambda f: (
                    -f.severity.rank,
                    f.exposure_status != ExposureStatus.ACTIVE,
                    -f.confidence,
                    f.file,
                    f.line,
                )
            )
        finally:
            self._secrets.clear()
            self._multiline.clear()
        result.duration_seconds = round(time.perf_counter() - started, 3)
        result.settings = {
            "since": self.options.since,
            "max_commits": self.options.max_commits,
            "fail_on": config.fail_on.value,
            "min_confidence": config.min_confidence,
            "check_breach": self.options.check_breach,
            "check_osv": self.options.check_osv,
            "verify": self.options.verify,
            "rules": len(self.pipeline.engine.rules),
            "filtered": dict(sorted(self.pipeline.rejected.items())),
        }
        return result

    # ------------------------------------------------------------------ collection
    def _record(
        self,
        occ: dict[tuple[str, str], _Occurrence],
        cand: Candidate,
        file: str,
        sha: str,
        author: str,
        date: datetime | None,
        order: int,
    ) -> None:
        self._secrets[cand.fingerprint] = cand.secret
        if cand.rule.detector == "pem":
            self._multiline.add(cand.fingerprint)
        key = (cand.fingerprint, file)
        o = occ.get(key)
        if o is None:
            occ[key] = _Occurrence(
                cand,
                file,
                sha,
                author,
                date,
                cand.line_no,
                order,
                sha,
                date,
                order,
                commits=[sha],
                authors={author},
            )
            return
        if sha not in o.commits:
            o.commits.append(sha)
        o.authors.add(author)
        if _is_earlier(date, order, o.first_date, o.first_order):
            o.cand, o.first_sha, o.first_author = cand, sha, author
            o.first_date, o.first_line, o.first_order = date, cand.line_no, order
        if _is_earlier(o.last_date, o.last_order, date, order):
            o.last_sha, o.last_date, o.last_order = sha, date, order

    def _scan_history(self, path: Path, result: ScanResult) -> dict[tuple[str, str], _Occurrence]:
        occ: dict[tuple[str, str], _Occurrence] = {}
        stats: dict[str, int] = {}
        allow = self.pipeline.filter
        order = 0
        last_reported = 0
        for fd in history.iter_file_diffs(
            path,
            since=self.options.since,
            max_commits=self.options.max_commits,
            branches=self.options.branches,
            max_line_length=self.config.max_line_length,
            stats=stats,
        ):
            order += 1
            if allow.commit_allowed(fd.commit.sha):
                continue
            for cand in self.pipeline.scan(fd.file, fd.lines):
                self._record(
                    occ, cand, fd.file, fd.commit.sha, fd.commit.author, fd.commit.date, order
                )
            if self.progress and stats["commits"] != last_reported:
                last_reported = stats["commits"]
                self.progress(last_reported)
        # Attribute each finding to the branches that contain its commits.
        # When the user asked for specific branches, only attribute to those;
        # otherwise (scanning all branches) attribute to every containing branch.
        requested_branches = self.options.branches
        commit_shas = {sha for o in occ.values() for sha in o.commits}
        branches_by_sha = self._branches_for_commits(path, commit_shas)
        for o in occ.values():
            for sha in o.commits:
                branches = branches_by_sha.get(sha, set())
                if requested_branches:
                    branches &= set(requested_branches)
                o.branches.update(branches)
        result.commits_scanned = stats.get("commits", 0)
        result.lines_scanned = stats.get("lines", 0)
        return occ

    def _branches_for_commits(self, path: Path, shas: set[str]) -> dict[str, set[str]]:
        """Return ``{sha: set of branch names containing the commit}``.

        Uses ``git branch --contains <sha>`` so a finding is attributed to every
        branch whose history includes the commit that added the secret.
        Remote-tracking refs (``origin/main``) are stripped to their short name.
        """
        result: dict[str, set[str]] = {}
        for sha in shas:
            try:
                out = run_git(path, "branch", "--contains", sha)
            except GitError:
                result[sha] = set()
                continue
            branches: set[str] = set()
            for line in out.splitlines():
                name = line.strip().lstrip("*").strip()
                if not name:
                    continue
                if name.startswith("remotes/"):
                    parts = name.split("/", 1)
                    name = parts[1] if len(parts) > 1 else name
                branches.add(name)
            result[sha] = branches
        return result

    def _scan_filesystem(
        self, root: Path, result: ScanResult
    ) -> dict[tuple[str, str], _Occurrence]:
        occ: dict[tuple[str, str], _Occurrence] = {}
        lines_total = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                full = Path(dirpath) / fn
                rel = full.relative_to(root).as_posix()
                try:
                    if full.stat().st_size > self.config.max_file_bytes:
                        continue
                    data = full.read_bytes()
                except OSError as exc:
                    result.errors.append(f"{rel}: {exc}")
                    continue
                if b"\x00" in data[:8192]:
                    continue
                text = data.decode("utf-8", "replace")
                lines = [
                    (i, ln[: self.config.max_line_length])
                    for i, ln in enumerate(text.splitlines(), start=1)
                ]
                lines_total += len(lines)
                for cand in self.pipeline.scan(rel, lines):
                    self._record(occ, cand, rel, "WORKTREE", "", None, 0)
        result.lines_scanned = lines_total
        return occ

    # ------------------------------------------------------------------ findings
    def _build_findings(
        self, repo: str, occ: dict[tuple[str, str], _Occurrence], index: HeadIndex
    ) -> list[Finding]:
        files_per_fp: dict[str, set[str]] = {}
        for fp, file in occ:
            files_per_fp.setdefault(fp, set()).add(file)

        findings: list[Finding] = []
        for (fp, file), o in occ.items():
            rule = o.cand.rule
            active = index.is_active(fp)
            exposure = ExposureStatus.ACTIVE if active else ExposureStatus.ARCHIVED
            radius = compute_radius(
                commits=len(o.commits),
                authors=len(o.authors),
                files=len(files_per_fp[fp]),
                first_seen=o.first_date,
                in_head=active,
            )
            head_locs = index.locations.get(fp, [])
            title, steps = remediation_steps(rule.remediation_key, exposure)
            findings.append(
                Finding(
                    id="LL-" + hashlib.sha256(f"{fp}:{file}".encode()).hexdigest()[:12],
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    secret_masked=o.cand.masked,
                    fingerprint=fp,
                    repo=repo,
                    file=file,
                    line=o.first_line,
                    commit_sha=o.first_sha,
                    author=o.first_author,
                    commit_date=o.first_date,
                    entropy=o.cand.entropy,
                    confidence=o.cand.confidence,
                    severity=compute_severity(rule.base_severity, exposure),
                    exposure_status=exposure,
                    impact=describe_impact(rule.impact, exposure, radius, o.first_sha, head_locs),
                    remediation=steps,
                    remediation_key=rule.remediation_key,
                    remediation_title=title,
                    snippet=o.cand.snippet,
                    first_seen_commit=o.first_sha,
                    first_seen_date=o.first_date,
                    last_seen_commit=o.last_sha,
                    last_seen_date=o.last_date,
                    occurrences=len(o.commits),
                    commits=o.commits[:MAX_COMMITS_LISTED],
                    authors=sorted(a for a in o.authors if a),
                    head_locations=head_locs,
                    impact_radius=radius,
                    tags=list(o.cand.tags),
                    branches=sorted(o.branches),
                )
            )
        return findings

    def _enrich(self, result: ScanResult, path: Path) -> None:
        """Opt-in intelligence: breach corpus, liveness verification, OSV advisories.

        Every lookup has a timeout and failures only add a warning to
        ``result.errors``; they never abort the scan.
        """
        timeout = self.config.network_timeout
        if self.options.check_breach:
            from leaklens.intel.breach import BREACH_CATEGORIES, BreachChecker

            checker = BreachChecker(self.http_client, timeout=timeout)
            try:
                for f in result.findings:
                    if f.category in BREACH_CATEGORIES and f.fingerprint in self._secrets:
                        f.breach_status = checker.check(self._secrets[f.fingerprint])
                        self._rescore(f)
            finally:
                checker.close()
            result.errors.extend(checker.errors)

        if self.options.verify:
            from leaklens.intel.verify import Verifier

            verifier = Verifier(self.http_client, timeout=timeout)
            try:
                for f in result.findings:
                    if not verifier.supports(f.rule_id):
                        f.verification = VerificationStatus.UNSUPPORTED
                        continue
                    secret = self._secrets.get(f.fingerprint)
                    if secret is not None:
                        f.verification = verifier.verify(f.rule_id, f.fingerprint, secret)
                        if f.verification == VerificationStatus.INVALID:
                            f.tags.append("verified-invalid")
                        self._rescore(f)
            finally:
                verifier.close()
            result.errors.extend(verifier.errors)

        if self.options.check_osv:
            from leaklens.intel.osv import OSVClient, is_manifest, parse_manifests

            if result.scan_mode == "git-history":
                files = history.iter_head_blobs(path, path_filter=is_manifest)
            else:
                files = (
                    (p.relative_to(path).as_posix(), p.read_text("utf-8", errors="replace"))
                    for p in path.rglob("*")
                    if p.is_file()
                    and is_manifest(p.name)
                    and not any(part in _SKIP_DIRS for part in p.parts)
                )
            deps = parse_manifests(files)
            if deps:
                osv = OSVClient(self.http_client, timeout=max(timeout, 10.0))
                try:
                    result.dependency_advisories = osv.query(deps)
                finally:
                    osv.close()
                result.errors.extend(osv.errors)

    def _rescore(self, finding: Finding) -> None:
        """Recompute severity and impact after breach/verification status changes."""
        rule = self.pipeline.engine.rule(finding.rule_id)
        base = rule.base_severity if rule else finding.severity
        finding.severity = compute_severity(
            base, finding.exposure_status, finding.breach_status, finding.verification
        )
        finding.impact = describe_impact(
            rule.impact if rule else "",
            finding.exposure_status,
            finding.impact_radius,
            finding.first_seen_commit,
            finding.head_locations,
            finding.breach_status,
            finding.verification,
        )


def scan_target(
    target: str,
    config: LeakLensConfig | None = None,
    options: ScanOptions | None = None,
    progress: ProgressFn | None = None,
    http_client: httpx.Client | None = None,
) -> ScanResult:
    """Convenience wrapper: scan one target with the given config/options."""
    return Scanner(config, options, progress, http_client).scan(target)


__all__ = ["ScanOptions", "Scanner", "repo_display_name", "scan_target"]
