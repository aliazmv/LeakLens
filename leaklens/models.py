"""Pydantic data models shared by every LeakLens component.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Security invariant: no model in this module ever holds a full secret value.
Secrets are represented only by ``secret_masked`` and ``fingerprint`` (sha256).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Severity(StrEnum):
    """Ordered severity levels (low < medium < high < critical)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric rank, 0 (low) .. 3 (critical)."""
        return SEVERITY_ORDER.index(self)

    def raised(self, levels: int = 1) -> Severity:
        """Return the severity ``levels`` steps higher (capped at critical)."""
        idx = min(self.rank + levels, len(SEVERITY_ORDER) - 1)
        return SEVERITY_ORDER[max(idx, 0)]

    def at_least(self, other: Severity) -> Severity:
        """Return the higher of ``self`` and ``other``."""
        return self if self.rank >= other.rank else other

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        """Parse a case-insensitive severity name."""
        if isinstance(value, Severity):
            return value
        return cls(str(value).strip().lower())


SEVERITY_ORDER: list[Severity] = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class ExposureStatus(StrEnum):
    """Whether the secret is still reachable in the HEAD tree or only in history."""

    ACTIVE = "active"
    ARCHIVED = "archived"


class BreachStatus(StrEnum):
    """Result of the (opt-in) public breach-corpus lookup."""

    UNKNOWN = "unknown"
    NOT_FOUND = "not_found"
    FOUND = "found"


class VerificationStatus(StrEnum):
    """Result of the (opt-in) liveness verification."""

    NOT_CHECKED = "not_checked"
    LIVE = "live"
    INVALID = "invalid"
    ERROR = "error"
    UNSUPPORTED = "unsupported"


class AccountBreach(BaseModel):
    """One public breach an account appears in (from XposedOrNot or HIBP v3)."""

    name: str
    #: breach date: a year (XposedOrNot) or ``YYYY-MM-DD`` (HIBP)
    date: str = ""
    #: what leaked, e.g. ``Email addresses``, ``Passwords``
    data_classes: list[str] = Field(default_factory=list)
    records: int | None = None

    @property
    def leaked_passwords(self) -> bool:
        """True when the breach exposed passwords (or hashes) of its accounts."""
        return any("password" in c.lower() for c in self.data_classes)


class ImpactRadius(BaseModel):
    """How far a leak has spread through the repository."""

    commits: int = 0
    authors: int = 0
    files: int = 0
    days_exposed: int = 0
    in_head: bool = False
    #: branches / tags whose tip still contains the secret
    refs: int = 0


class Finding(BaseModel):
    """A single deduplicated secret finding (unique per fingerprint + file)."""

    id: str
    rule_id: str
    rule_name: str
    category: str
    secret_masked: str
    fingerprint: str
    repo: str
    file: str
    line: int
    commit_sha: str
    author: str
    commit_date: datetime | None = None
    entropy: float = 0.0
    confidence: float = 0.0
    severity: Severity = Severity.MEDIUM
    exposure_status: ExposureStatus = ExposureStatus.ACTIVE
    impact: str = ""
    breach_status: BreachStatus = BreachStatus.UNKNOWN
    #: times the password appears in the Pwned Passwords corpus (None = not checked/absent)
    breach_count: int | None = None
    #: where the password answer came from: ``api`` | ``cache`` | ``offline-db`` | ``""``
    breach_source: str = ""
    #: opt-in account check (``--check-account-breach``) of the e-mail tied to this secret
    account_breach_status: BreachStatus = BreachStatus.UNKNOWN
    #: masked e-mail addresses that were checked, e.g. ``al***@gmail.com``
    breached_accounts: list[str] = Field(default_factory=list)
    #: breach names, most recent first (convenience copy of ``account_breach_details``)
    account_breaches: list[str] = Field(default_factory=list)
    account_breach_details: list[AccountBreach] = Field(default_factory=list)
    #: human-readable explanation of every breach signal and why it matters
    breach_reasons: list[str] = Field(default_factory=list)
    verification: VerificationStatus = VerificationStatus.NOT_CHECKED
    remediation: list[str] = Field(default_factory=list)
    remediation_key: str = "generic"
    remediation_title: str = ""
    snippet: str = ""
    first_seen_commit: str = ""
    first_seen_date: datetime | None = None
    last_seen_commit: str = ""
    last_seen_date: datetime | None = None
    occurrences: int = 1
    commits: list[str] = Field(default_factory=list)
    authors: list[str] = Field(default_factory=list)
    head_locations: list[str] = Field(default_factory=list)
    #: branches (and tags, with ``exposure_refs: all``) whose tip still contains the secret
    active_refs: list[str] = Field(default_factory=list)
    #: ``ref:path:line`` locations at tips other than HEAD
    ref_locations: list[str] = Field(default_factory=list)
    impact_radius: ImpactRadius = Field(default_factory=ImpactRadius)
    tags: list[str] = Field(default_factory=list)
    #: accepted in a baseline: still reported, but it does not fail the policy gate
    baselined: bool = False
    #: 0-100 urgency (severity + exposure + age + spread + breach/live, scaled by confidence);
    #: see ``leaklens.scoring.risk`` and docs/RISK.md
    risk_score: int = 0
    #: points each risk component contributed; the values sum to ``risk_score``
    risk_factors: dict[str, int] = Field(default_factory=dict)

    @property
    def exposure_label(self) -> str:
        """``active``, ``archived``, or ``active@<branch>`` when only another branch has it."""
        if self.exposure_status == ExposureStatus.ACTIVE and self.active_refs and (
            not self.impact_radius.in_head
        ):
            extra = f"+{len(self.active_refs) - 1}" if len(self.active_refs) > 1 else ""
            return f"active@{self.active_refs[0]}{extra}"
        return self.exposure_status.value

    @property
    def confidence_label(self) -> str:
        """Human readable confidence bucket."""
        if self.confidence >= 0.75:
            return "high"
        if self.confidence >= 0.45:
            return "medium"
        return "low"


class DependencyAdvisory(BaseModel):
    """A known vulnerability affecting a pinned dependency (OSV.dev)."""

    ecosystem: str
    package: str
    version: str
    manifest: str
    vuln_ids: list[str] = Field(default_factory=list)
    summary: str = ""


class RepoSummary(BaseModel):
    """Aggregated counts for one scanned repository."""

    repo: str
    total: int = 0
    #: distinct secret values (one finding is reported per file a secret appears in)
    unique_secrets: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    active: int = 0
    #: active findings that are no longer in HEAD but remain at another branch/tag tip
    active_other_refs: int = 0
    archived: int = 0
    #: findings accepted in a baseline (reported, but they do not fail the gate)
    baselined: int = 0
    #: findings that are not baselined: the ones the gate evaluates
    new: int = 0
    breached: int = 0
    #: findings whose account (e-mail) appears in a public breach
    breached_accounts: int = 0
    verified_live: int = 0
    highest_severity: Severity | None = None
    max_risk: int = 0
    avg_risk: float = 0.0
    #: finding counts per risk range: ``0-24``, ``25-49``, ``50-74``, ``75-100``
    risk_buckets: dict[str, int] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Full output of scanning one repository."""

    tool: str = "LeakLens"
    version: str = ""
    repo: str
    repo_path: str = ""
    scan_mode: str = "git-history"
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_seconds: float = 0.0
    commits_scanned: int = 0
    lines_scanned: int = 0
    findings: list[Finding] = Field(default_factory=list)
    dependency_advisories: list[DependencyAdvisory] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    settings: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def summary(self) -> RepoSummary:
        """Severity / exposure counts derived from ``findings``."""
        return summarize(self.repo, self.findings)


def summarize(repo: str, findings: list[Finding]) -> RepoSummary:
    """Build a :class:`RepoSummary` from a list of findings."""
    by_sev = {s.value: 0 for s in reversed(SEVERITY_ORDER)}
    by_cat: dict[str, int] = {}
    highest: Severity | None = None
    buckets = {"0-24": 0, "25-49": 0, "50-74": 0, "75-100": 0}
    for f in findings:
        buckets[_risk_bucket(f.risk_score)] += 1
        by_sev[f.severity.value] += 1
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
        if highest is None or f.severity.rank > highest.rank:
            highest = f.severity
    baselined = sum(1 for f in findings if f.baselined)
    return RepoSummary(
        repo=repo,
        total=len(findings),
        unique_secrets=len({f.fingerprint for f in findings}),
        by_severity=by_sev,
        by_category=dict(sorted(by_cat.items(), key=lambda kv: -kv[1])),
        active=sum(1 for f in findings if f.exposure_status == ExposureStatus.ACTIVE),
        active_other_refs=sum(
            1
            for f in findings
            if f.exposure_status == ExposureStatus.ACTIVE and not f.impact_radius.in_head
        ),
        archived=sum(1 for f in findings if f.exposure_status == ExposureStatus.ARCHIVED),
        baselined=baselined,
        new=len(findings) - baselined,
        breached=sum(1 for f in findings if f.breach_status == BreachStatus.FOUND),
        breached_accounts=sum(
            1 for f in findings if f.account_breach_status == BreachStatus.FOUND
        ),
        verified_live=sum(1 for f in findings if f.verification == VerificationStatus.LIVE),
        highest_severity=highest,
        max_risk=max((f.risk_score for f in findings), default=0),
        avg_risk=round(sum(f.risk_score for f in findings) / len(findings), 1) if findings else 0.0,
        risk_buckets=buckets,
    )


def _risk_bucket(score: int) -> str:
    """Bucket label for a 0-100 risk score (same ranges as ``leaklens.scoring.risk``)."""
    if score >= 75:
        return "75-100"
    if score >= 50:
        return "50-74"
    if score >= 25:
        return "25-49"
    return "0-24"
