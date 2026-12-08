"""0-100 risk score for a finding.

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

Severity says what a credential can do. The risk score adds how urgent the finding is:
where it is still exposed, how long and how widely it has spread, whether it is known to be
breached or live, and how sure the detector is. Findings are sorted by it and
``--fail-on-risk N`` gates on it. The full formula and its reasoning are in ``docs/RISK.md``.

The score is computed only from :class:`~leaklens.models.Finding` fields: no secret value,
no network access.

=================  =====================================================================
Component          Points
=================  =====================================================================
severity           critical 55, high 40, medium 25, low 10
exposure           active in HEAD +20, active only at another branch/tag tip +15, archived 0
breach_live        +15 if the password or its account is in a breach corpus, or verified live
age                ``min(10, round(log2(1 + days_exposed / 30) * 2))``
spread             ``min(5, (authors - 1) + (files - 1) + refs // 2)``
confidence         subtotal * (0.6 + 0.4 * confidence)
verified_invalid   * 0.5 when the provider rejected the credential
=================  =====================================================================

The result is clamped to 0..100. ``factors`` holds the points each component added (the
multipliers appear as negative points), so ``sum(factors.values()) == score`` always.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field

from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    Finding,
    Severity,
    VerificationStatus,
)

SEVERITY_POINTS: dict[Severity, int] = {
    Severity.CRITICAL: 55,
    Severity.HIGH: 40,
    Severity.MEDIUM: 25,
    Severity.LOW: 10,
}
EXPOSURE_HEAD = 20
EXPOSURE_OTHER_REF = 15
BREACH_OR_LIVE = 15
AGE_MAX = 10
SPREAD_MAX = 5
INVALID_FACTOR = 0.5

#: ``RepoSummary.risk_buckets`` keys, lowest first
RISK_BUCKETS: tuple[tuple[str, int, int], ...] = (
    ("0-24", 0, 24),
    ("25-49", 25, 49),
    ("50-74", 50, 74),
    ("75-100", 75, 100),
)


@dataclass(frozen=True, slots=True)
class RiskScore:
    """A finding's risk score and the points each component contributed."""

    score: int
    factors: dict[str, int] = field(default_factory=dict)


def exposure_points(finding: Finding) -> int:
    """+20 in HEAD, +15 when only another branch/tag tip still has it, 0 when archived."""
    if finding.exposure_status != ExposureStatus.ACTIVE:
        return 0
    if finding.active_refs and not finding.impact_radius.in_head:
        return EXPOSURE_OTHER_REF
    return EXPOSURE_HEAD


def age_points(days_exposed: int) -> int:
    """Grows quickly in the first months, then flattens: 1 month 2, 1 year 7, 4+ years 10."""
    return min(AGE_MAX, round(math.log2(1 + max(0, days_exposed) / 30) * 2))


def spread_points(authors: int, files: int, refs: int) -> int:
    """Extra authors, extra files and every two refs each add a point, at most 5."""
    return min(SPREAD_MAX, max(0, authors - 1) + max(0, files - 1) + max(0, refs) // 2)


def compute_risk(finding: Finding) -> RiskScore:
    """Score one finding (see the module docstring for the formula)."""
    radius = finding.impact_radius
    factors: dict[str, int] = {
        "severity": SEVERITY_POINTS[finding.severity],
        "exposure": exposure_points(finding),
        "breach_live": BREACH_OR_LIVE
        if finding.breach_status == BreachStatus.FOUND
        or finding.account_breach_status == BreachStatus.FOUND
        or finding.verification == VerificationStatus.LIVE
        else 0,
        "age": age_points(radius.days_exposed),
        "spread": spread_points(radius.authors, radius.files, radius.refs),
    }
    subtotal = sum(factors.values())

    confidence = min(1.0, max(0.0, finding.confidence))
    scored = round(subtotal * (0.6 + 0.4 * confidence))
    factors["confidence"] = scored - subtotal

    if finding.verification == VerificationStatus.INVALID:
        halved = round(scored * INVALID_FACTOR)
        factors["verified_invalid"] = halved - scored
        scored = halved

    score = max(0, min(100, scored))
    if score != scored:
        factors["clamp"] = score - scored
    return RiskScore(score=score, factors=factors)


def compute_finding_score(finding: Finding) -> int:
    """Just the 0-100 score of :func:`compute_risk`."""
    return compute_risk(finding).score


def apply_risk(findings: Iterable[Finding]) -> None:
    """Store ``risk_score`` and ``risk_factors`` on every finding."""
    for f in findings:
        risk = compute_risk(f)
        f.risk_score = risk.score
        f.risk_factors = risk.factors


def risk_bucket(score: int) -> str:
    """The :data:`RISK_BUCKETS` label a score falls into."""
    for label, low, high in RISK_BUCKETS:
        if low <= score <= high:
            return label
    return RISK_BUCKETS[-1][0] if score > 100 else RISK_BUCKETS[0][0]


def risk_level(score: int) -> str:
    """Display level used for colouring: low / medium / high / critical."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def describe_risk(factors: dict[str, int]) -> str:
    """Compact factor list, e.g. ``severity +55, exposure +20, confidence -1``."""
    return ", ".join(f"{k} {v:+d}" for k, v in factors.items() if v)


__all__ = [
    "RISK_BUCKETS",
    "RiskScore",
    "apply_risk",
    "compute_finding_score",
    "compute_risk",
    "describe_risk",
    "risk_bucket",
    "risk_level",
]
