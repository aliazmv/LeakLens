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
from typing import TYPE_CHECKING, Any

from leaklens import __version__
from leaklens.baseline import Baseline, apply_baseline
from leaklens.config import LeakLensConfig, load_config
from leaklens.detectors.pipeline import Candidate, DetectionPipeline
from leaklens.git import history
from leaklens.git.exposure import HeadIndex, build_exposure_index
from leaklens.intel.accounts import AccountResult, normalize_email
from leaklens.intel.reasons import (
    account_reasons,
    impact_headline,
    password_reasons,
    sort_breaches,
)
from leaklens.masking import mask_email
from leaklens.models import (
    AccountBreach,
    BreachStatus,
    ExposureStatus,
    Finding,
    ScanResult,
    VerificationStatus,
)
from leaklens.remediation.guides import remediation_steps
from leaklens.scoring.risk import apply_risk
from leaklens.scoring.severity import (
    compute_radius,
    compute_severity,
    describe_impact,
    is_low_confidence,
)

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
    check_breach: bool = False
    #: offline sorted ``SHA1:COUNT`` corpus; when set, the password check makes no request
    breach_db: Path | None = None
    #: reuse Pwned Passwords range answers from the disk cache (7-day TTL)
    breach_cache: bool = True
    #: opt-in: send the e-mail next to a leaked password to XposedOrNot / HIBP v3
    check_account_breach: bool = False
    #: with ``check_account_breach``: also check the e-mail of each commit author
    include_authors: bool = False
    check_osv: bool = False
    verify: bool = False
    no_git: bool = False
    repo_name: str | None = None
    config_path: Path | None = None
    #: accepted findings; matching findings are marked ``baselined`` and skip the gate
    baseline: Baseline | None = None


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
        #: e-mail logins next to secrets / commit-author e-mails, per (fingerprint, file)
        #: -- the same key as a finding, so one file never inherits another file's
        #: accounts when the same secret appears in several places (memory only)
        self._accounts: dict[tuple[str, str], set[str]] = {}
        self._author_emails: dict[tuple[str, str], set[str]] = {}
        #: per finding id: (masked e-mail, result) of each account lookup, for the reasons
        self._account_results: dict[str, list[tuple[str, AccountResult]]] = {}
        #: request / cache counters of the opt-in lookups, copied into ``result.settings``
        self._intel_stats: dict[str, Any] = {}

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

    def scan_staged(self, target: str = ".") -> ScanResult:
        """Scan only the added lines that the next ``git commit`` would record.

        This is the pre-commit path: it reads ``git diff --cached`` (never history, never
        the work tree) through the shared diff parser, so it stays fast on large
        repositories and cannot report a secret that is already committed. Every finding
        is ``commit_sha="STAGED"`` and ``active``, because a staged line is present in the
        code that is about to be committed.
        """
        path = Path(target)
        if not path.exists():
            raise FileNotFoundError(f"target not found: {target}")
        config = self._explicit_config or load_config(self.options.config_path, repo_path=path)
        self.pipeline = DetectionPipeline(config)
        self.config = config
        started = time.perf_counter()
        result = ScanResult(
            repo=self.options.repo_name or repo_display_name(target),
            repo_path=str(path.resolve()),
            version=__version__,
            scan_mode="staged",
        )
        stats: dict[str, int] = {}
        seen: dict[tuple[str, str], Candidate] = {}
        files: set[str] = set()
        try:
            for fd in history.iter_staged_diffs(
                path, max_line_length=config.max_line_length, stats=stats
            ):
                files.add(fd.file)
                for cand in self.pipeline.scan(fd.file, fd.lines):
                    seen.setdefault((cand.fingerprint, fd.file), cand)
        finally:
            self._secrets.clear()
            self._multiline.clear()
            self._accounts.clear()
            self._author_emails.clear()
        result.findings = self._build_staged_findings(result.repo, seen)
        apply_risk(result.findings)
        result.findings.sort(
            key=lambda f: (-f.risk_score, -f.severity.rank, -f.confidence, f.file, f.line)
        )
        result.lines_scanned = stats.get("lines", 0)
        result.settings = {
            "fail_on": config.fail_on.value,
            "min_confidence": config.min_confidence,
            "rules": len(self.pipeline.engine.rules),
            "filtered": dict(sorted(self.pipeline.rejected.items())),
            "staged_files": len(files),
        }
        result.duration_seconds = round(time.perf_counter() - started, 3)
        return result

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
                index = build_exposure_index(
                    path,
                    self._secrets,
                    self._multiline,
                    max_bytes=config.max_file_bytes,
                    mode=config.exposure_refs,
                )
                if index.tips_skipped:
                    result.errors.append(
                        f"exposure: {index.tips_skipped} branch/tag tip(s) beyond the first "
                        f"{index.tips_checked - 1} were not checked; secrets that only remain "
                        "there are reported as archived"
                    )
            else:
                occurrences = self._scan_filesystem(path, result)
                index = HeadIndex()
                for occ in occurrences.values():
                    index.add(occ.cand.fingerprint, f"{occ.file}:{occ.first_line}")
            result.findings = self._build_findings(name, occurrences, index)
            apply_risk(result.findings)
            self._enrich(result, path)
            result.findings.sort(
                key=lambda f: (
                    -f.risk_score,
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
            self._accounts.clear()
            self._author_emails.clear()
        result.duration_seconds = round(time.perf_counter() - started, 3)
        result.settings = {
            "since": self.options.since,
            "max_commits": self.options.max_commits,
            "fail_on": config.fail_on.value,
            "min_confidence": config.min_confidence,
            "check_breach": self.options.check_breach,
            "check_osv": self.options.check_osv,
            "verify": self.options.verify,
            "exposure_refs": config.exposure_refs if use_git else "worktree",
            "rules": len(self.pipeline.engine.rules),
            "filtered": dict(sorted(self.pipeline.rejected.items())),
        }
        if self.options.breach_db is not None:
            result.settings["breach_db"] = self.options.breach_db.name
        if self.options.check_account_breach:
            result.settings["check_account_breach"] = True
            result.settings["include_authors"] = self.options.include_authors
        result.settings.update(self._intel_stats)
        self._intel_stats = {}
        self._account_results = {}
        if self.options.baseline is not None:
            baseline = self.options.baseline
            result.settings["baseline"] = str(baseline.path) if baseline.path else "baseline"
            result.settings["baseline_entries"] = len(baseline.entries)
            result.settings["baselined"] = apply_baseline(baseline, result.findings)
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
        email: str = "",
    ) -> None:
        self._secrets[cand.fingerprint] = cand.secret
        if self.options.check_account_breach:
            account = normalize_email(cand.account)
            if account:
                self._accounts.setdefault((cand.fingerprint, file), set()).add(account)
            author_email = normalize_email(email) if self.options.include_authors else None
            if author_email:
                self._author_emails.setdefault((cand.fingerprint, file), set()).add(author_email)
        if cand.rule.detector == "pem":
            self._multiline.add(cand.fingerprint)
        key = (cand.fingerprint, file)
        o = occ.get(key)
        if o is None:
            occ[key] = _Occurrence(
                cand, file, sha, author, date, cand.line_no, order, sha, date, order,
                commits=[sha], authors={author},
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
            max_line_length=self.config.max_line_length,
            stats=stats,
        ):
            order += 1
            if allow.commit_allowed(fd.commit.sha):
                continue
            for cand in self.pipeline.scan(fd.file, fd.lines):
                self._record(
                    occ, cand, fd.file, fd.commit.sha, fd.commit.author, fd.commit.date, order,
                    fd.commit.email,
                )
            if self.progress and stats["commits"] != last_reported:
                last_reported = stats["commits"]
                self.progress(last_reported)
        result.commits_scanned = stats.get("commits", 0)
        result.lines_scanned = stats.get("lines", 0)
        return occ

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
            active_refs = index.refs.get(fp, [])
            ref_locs = index.ref_locations.get(fp, [])
            radius = compute_radius(
                commits=len(o.commits),
                authors=len(o.authors),
                files=len(files_per_fp[fp]),
                first_seen=o.first_date,
                in_head=index.in_head(fp),
                refs=len(active_refs),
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
                    severity=compute_severity(
                        rule.base_severity,
                        exposure,
                        checksum_invalid="checksum-invalid" in o.cand.tags,
                        low_confidence=is_low_confidence(rule.id, o.cand.confidence),
                    ),
                    exposure_status=exposure,
                    impact=describe_impact(
                        rule.impact, exposure, radius, o.first_sha, head_locs,
                        active_refs=active_refs, ref_locations=ref_locs,
                    ),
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
                    active_refs=active_refs,
                    ref_locations=ref_locs,
                    impact_radius=radius,
                    tags=list(o.cand.tags),
                )
            )
        return findings

    def _build_staged_findings(
        self, repo: str, seen: dict[tuple[str, str], Candidate]
    ) -> list[Finding]:
        """Turn staged candidates into :class:`Finding` objects (all active, ``STAGED``)."""
        files_per_fp: dict[str, set[str]] = {}
        for fp, file in seen:
            files_per_fp.setdefault(fp, set()).add(file)

        findings: list[Finding] = []
        for (fp, file), cand in seen.items():
            rule = cand.rule
            radius = compute_radius(
                commits=0,
                authors=0,
                files=len(files_per_fp[fp]),
                first_seen=None,
                in_head=True,
            )
            title, steps = remediation_steps(rule.remediation_key, ExposureStatus.ACTIVE)
            impact = (
                (rule.impact.rstrip(".") + ". " if rule.impact else "")
                + "STAGED: this value is in the Git index and would enter the repository "
                "with the next commit; rotate it and keep it out of the commit."
            )
            findings.append(
                Finding(
                    id="LL-" + hashlib.sha256(f"{fp}:{file}".encode()).hexdigest()[:12],
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    secret_masked=cand.masked,
                    fingerprint=fp,
                    repo=repo,
                    file=file,
                    line=cand.line_no,
                    commit_sha=history.STAGED_SHA,
                    author="",
                    commit_date=None,
                    entropy=cand.entropy,
                    confidence=cand.confidence,
                    severity=compute_severity(
                        rule.base_severity,
                        ExposureStatus.ACTIVE,
                        checksum_invalid="checksum-invalid" in cand.tags,
                        low_confidence=is_low_confidence(rule.id, cand.confidence),
                    ),
                    exposure_status=ExposureStatus.ACTIVE,
                    impact=impact,
                    remediation=steps,
                    remediation_key=rule.remediation_key,
                    remediation_title=title,
                    snippet=cand.snippet,
                    head_locations=[f"{file}:{cand.line_no}"],
                    impact_radius=radius,
                    tags=list(cand.tags),
                )
            )
        return findings

    def _enrich(self, result: ScanResult, path: Path) -> None:
        """Opt-in intelligence: breach corpus, liveness verification, OSV advisories.

        Every lookup has a timeout and failures only add a warning to
        ``result.errors``; they never abort the scan.
        """
        timeout = self.config.network_timeout
        if self.options.check_breach or self.options.breach_db is not None:
            self._check_passwords(result, timeout)
        if self.options.check_account_breach:
            self._check_accounts(result, timeout)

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

    def _check_passwords(self, result: ScanResult, timeout: float) -> None:
        """Pwned Passwords lookup for rules with ``breach_check`` (k-anonymity / offline)."""
        from leaklens.intel.breach import BreachChecker, password_to_check

        checker = BreachChecker(
            self.http_client,
            timeout=timeout,
            use_cache=self.options.breach_cache,
            offline_db=self.options.breach_db,
        )
        try:
            for f in result.findings:
                rule = self.pipeline.engine.rule(f.rule_id)
                secret = self._secrets.get(f.fingerprint)
                if rule is None or not rule.breach_check or secret is None:
                    continue
                password = password_to_check(f.rule_id, secret)
                if password is None:
                    continue
                answer = checker.lookup(password)
                f.breach_status, f.breach_count, f.breach_source = (
                    answer.status, answer.count, answer.source
                )
                if "breach-checked" not in f.tags:
                    f.tags.append("breach-checked")
                self._rescore(f)
        finally:
            checker.close()
        result.errors.extend(checker.errors)
        self._intel_stats["breach_source"] = "offline-db" if checker.db else "api"
        self._intel_stats["breach_requests"] = checker.requests
        self._intel_stats["breach_cache_hits"] = checker.cache.hits if checker.cache else 0

    def _check_accounts(self, result: ScanResult, timeout: float) -> None:
        """Opt-in account (e-mail) breach lookup; every address is asked once."""
        from leaklens.intel.accounts import AccountChecker

        if not any(self._accounts.values()) and not any(self._author_emails.values()):
            return
        checker = AccountChecker(
            self.http_client,
            timeout=max(timeout, 10.0),
            hibp_api_key=os.environ.get("HIBP_API_KEY") or None,
        )
        try:
            for f in result.findings:
                key = (f.fingerprint, f.file)
                emails = sorted(
                    self._accounts.get(key, set()) | self._author_emails.get(key, set())
                )
                if not emails:
                    continue
                checks = [(mask_email(e), checker.check(e)) for e in emails]
                self._account_results[f.id] = checks
                found = [(m, r) for m, r in checks if r.status == BreachStatus.FOUND]
                if found:
                    f.account_breach_status = BreachStatus.FOUND
                elif any(r.status == BreachStatus.NOT_FOUND for _, r in checks):
                    f.account_breach_status = BreachStatus.NOT_FOUND
                f.breached_accounts = [m for m, _ in found]
                merged: dict[str, AccountBreach] = {}
                for _, r in found:
                    for b in r.breaches:
                        merged.setdefault(b.name.lower(), b)
                f.account_breach_details = sort_breaches(list(merged.values()))
                f.account_breaches = [b.name for b in f.account_breach_details]
                if "account-checked" not in f.tags:
                    f.tags.append("account-checked")
                self._rescore(f)
        finally:
            checker.close()
        result.errors.extend(checker.errors)
        self._intel_stats["account_source"] = checker.source
        self._intel_stats["account_requests"] = checker.requests
        self._intel_stats["accounts_checked"] = len(checker._memo)

    def _rescore(self, finding: Finding) -> None:
        """Recompute severity, impact and risk after breach/verification status changes."""
        rule = self.pipeline.engine.rule(finding.rule_id)
        base = rule.base_severity if rule else finding.severity
        finding.severity = compute_severity(
            base,
            finding.exposure_status,
            finding.breach_status,
            finding.verification,
            checksum_invalid="checksum-invalid" in finding.tags,
            account_breach=finding.account_breach_status,
            low_confidence=is_low_confidence(finding.rule_id, finding.confidence),
        )
        checks = self._account_results.get(finding.id, [])
        finding.breach_reasons = password_reasons(
            finding.breach_status,
            finding.breach_count,
            finding.breach_source,
            checked="breach-checked" in finding.tags,
        )
        for masked, res in checks:
            finding.breach_reasons += account_reasons(masked, res.status, res.breaches, res.source)
        finding.impact = describe_impact(
            rule.impact if rule else "",
            finding.exposure_status,
            finding.impact_radius,
            finding.first_seen_commit,
            finding.head_locations,
            finding.breach_status,
            finding.verification,
            active_refs=finding.active_refs,
            ref_locations=finding.ref_locations,
            breach_count=finding.breach_count,
            extra=impact_headline(
                BreachStatus.UNKNOWN,  # the password sentence is added above
                None,
                finding.account_breach_status,
                finding.breached_accounts,
                len(finding.account_breach_details),
            ),
        )
        apply_risk([finding])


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
