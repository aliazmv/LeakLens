"""Repository risk scoring (0-100).

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

Individual finding risk score (0-100) based on the exact formula from heydar-ibrahimov-english.md.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    Finding,
    Severity,
    VerificationStatus,
)

# Default severity base scores (0-100 scale) as per specification
DEFAULT_SEVERITY_SCORES: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MEDIUM: 25,
    Severity.HIGH: 40,
    Severity.CRITICAL: 55,
}

# Default classification thresholds
DEFAULT_CLASSIFICATION_THRESHOLDS: dict[str, tuple[int, int]] = {
    "none": (0, 0),
    "low": (1, 24),
    "medium": (25, 49),
    "high": (50, 74),
    "critical": (75, 100),
}


@dataclass(frozen=True)
class ScoringConfig:
    """Configuration for risk scoring."""
    severity_scores: dict[Severity, int]
    classification_thresholds: dict[str, tuple[int, int]]
    confidence_multipliers: dict[str, float]
    validity_bonuses: dict[str, int]
    exposure_multipliers: dict[ExposureStatus, float]
    branch_factor: float
    max_score: int = 100
    diminishing_returns_k: float = 0.5

    @classmethod
    def default(cls) -> ScoringConfig:
        return cls(
            severity_scores=DEFAULT_SEVERITY_SCORES.copy(),
            classification_thresholds=DEFAULT_CLASSIFICATION_THRESHOLDS.copy(),
            confidence_multipliers={
                "high": 1.0,
                "medium": 0.8,
                "low": 0.6,
            },
            validity_bonuses={
                "breached": 10,
                "verified_live": 15,
                "verified_invalid": -10,
            },
            exposure_multipliers={
                ExposureStatus.ACTIVE: 1.0,
                ExposureStatus.ARCHIVED: 0.7,
            },
            branch_factor=0.05,
        )


def compute_finding_score(finding: Finding, config: ScoringConfig | None = None) -> int:
    """Compute individual finding risk score (0-100) using the exact formula.

    Formula components:
    1. severity_base: 55 (critical), 40 (high), 25 (medium), 10 (low)
    2. exposure_bonus: +20 (active HEAD), +15 (other branch), 0 (archived)
    3. breach_bonus: +15 if breach_status == FOUND or verification == LIVE
    4. age_bonus: min(10, round(log2(1 + days_exposed/30) * 2))
    5. spread_bonus: min(5, authors-1 + (files-1) + refs//2)
    6. confidence_multiplier: total x (0.6 + 0.4 x confidence)
    7. verified_invalid_penalty: if verification == INVALID, score x 0.5 (applied last)
    """
    if config is None:
        config = ScoringConfig.default()

    # 1. Severity base score
    base_score = config.severity_scores.get(finding.severity, DEFAULT_SEVERITY_SCORES[finding.severity])

    # 2. Exposure bonus
    if finding.exposure_status == ExposureStatus.ACTIVE:
        exposure_bonus = 20
    elif finding.exposure_status == ExposureStatus.ARCHIVED:
        exposure_bonus = 0
    else:
        exposure_bonus = 15  # active on another branch

    # 3. Breach/live bonus
    breach_bonus = 0
    if finding.breach_status == BreachStatus.FOUND:
        breach_bonus = config.validity_bonuses.get("breached", 10)
    if finding.verification == VerificationStatus.LIVE:
        breach_bonus += config.validity_bonuses.get("verified_live", 15)

    # 4. Age bonus (from impact_radius)
    days_exposed = finding.impact_radius.days_exposed
    age_bonus = min(10, round(math.log2(1 + days_exposed / 30) * 2))

    # 5. Spread bonus (from impact_radius)
    authors_count = len(finding.authors) if finding.authors else 1
    files_count = finding.impact_radius.files
    refs_count = len(finding.branches) if finding.branches else 0
    spread_bonus = min(
        5,
        (authors_count - 1) + (files_count - 1) + (refs_count // 2)
    )

    # Calculate subtotal before confidence multiplier
    subtotal = (
        base_score
        + exposure_bonus
        + breach_bonus
        + age_bonus
        + spread_bonus
    )

    # 6. Confidence multiplier
    confidence = finding.confidence
    conf_mult = 0.6 + 0.4 * confidence
    score_with_confidence = subtotal * conf_mult

    # 7. Verified invalid penalty (applied last)
    if finding.verification == VerificationStatus.INVALID:
        score_with_confidence *= 0.5

    # Clamp to 0-100 and round to integer
    final_score = max(0, min(config.max_score, round(score_with_confidence)))
    return final_score


def _confidence_bucket(confidence: float) -> str:
    """Map confidence float to bucket name for external use."""
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.45:
        return "medium"
    return "low"


def compute_risk(finding: Finding, config: ScoringConfig | None = None) -> int:
    """Alias for compute_finding_score for backward compatibility."""
    return compute_finding_score(finding, config)


def classify_score(score: int, thresholds: dict[str, tuple[int, int]] | None = None) -> str:
    """Classify a risk score into a risk level."""
    if thresholds is None:
        thresholds = DEFAULT_CLASSIFICATION_THRESHOLDS
    for level, (low, high) in thresholds.items():
        if low <= score <= high:
            return level
    if score == 0:
        return "none"
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def compute_repo_score(findings: list[Finding], config: ScoringConfig) -> int:
    """Compute overall repository risk score (0-100).

    Uses unique credentials (by fingerprint) to avoid duplication.
    Applies diminishing returns so many low-risk findings don't inflate score.

    Formula:
    1. Group findings by fingerprint (unique credentials)
    2. For each unique credential, take the maximum finding score
    3. Sort scores descending
    4. Apply diminishing returns: sum(score_i * k^(i-1)) where k < 1
    5. Normalize to 0-100 scale
    """
    if not findings:
        return 0

    # Group by fingerprint (unique credentials)
    unique_scores: dict[str, int] = {}
    for f in findings:
        fp = f.fingerprint
        score = compute_finding_score(f, config)
        if fp not in unique_scores or score > unique_scores[fp]:
            unique_scores[fp] = score

    if not unique_scores:
        return 0

    # Sort scores descending (highest risk first)
    sorted_scores = sorted(unique_scores.values(), reverse=True)

    # Apply diminishing returns
    # score_total = sum(score_i * k^(i-1)) for i = 1..n
    k = config.diminishing_returns_k
    weighted_sum = sum(
        score * (k ** i) for i, score in enumerate(sorted_scores)
    )

    # Normalize: max possible is when all scores are max_score
    max_possible = config.max_score * sum(k ** i for i in range(len(sorted_scores)))
    if max_possible == 0:
        return 0

    normalized = (weighted_sum / max_possible) * config.max_score
    return max(0, min(config.max_score, round(normalized)))


def compute_all_scores(
    findings: list[Finding], config: ScoringConfig | None = None
) -> tuple[list[Finding], int, str]:
    """Compute scores for all findings and the repository.

    Returns:
        - Updated findings list with risk_score populated
        - Repository risk score
        - Repository risk classification
    """
    config = config or ScoringConfig.default()

    # Update each finding with its risk score
    for finding in findings:
        finding.risk_score = compute_finding_score(finding, config)

    repo_score = compute_repo_score(findings, config)
    repo_classification = classify_score(repo_score, config.classification_thresholds)

    return findings, repo_score, repo_classification


__all__ = [
    "ScoringConfig",
    "classify_score",
    "compute_all_scores",
    "compute_finding_score",
    "compute_repo_score",
    "compute_risk",
]
