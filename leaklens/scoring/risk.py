"""Repository risk scoring (0-100).

Author/Owner: LeakLens Team

Individual finding risk score (0-100) based on:
- Credential type severity (base weight)
- Detection confidence (multiplier)
- Credential validity (breach/verification status)
- Exposure context (active vs archived, branches)

Repository-level risk score (0-100) based on unique credentials:
- Aggregates unique finding scores (by fingerprint)
- Uses diminishing returns formula to avoid inflation from many low-risk findings
- Critical credentials have appropriate weight
- Deterministic for identical findings and configuration
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    Finding,
    Severity,
    VerificationStatus,
)


# Default severity base scores (0-100 scale)
DEFAULT_SEVERITY_SCORES: dict[Severity, int] = {
    Severity.LOW: 15,
    Severity.MEDIUM: 35,
    Severity.HIGH: 65,
    Severity.CRITICAL: 90,
}

# Default classification thresholds
DEFAULT_CLASSIFICATION_THRESHOLDS: dict[str, tuple[int, int]] = {
    "none": (0, 0),
    "low": (1, 24),
    "medium": (25, 49),
    "high": (50, 74),
    "critical": (75, 100),
}

# Confidence multipliers
CONFIDENCE_MULTIPLIERS: dict[str, float] = {
    "high": 1.0,      # confidence >= 0.75
    "medium": 0.8,    # confidence >= 0.45
    "low": 0.6,       # confidence < 0.45
}

# Validity bonuses
VALIDITY_BONUSES: dict[str, int] = {
    "breached": 10,           # breach_status == FOUND
    "verified_live": 15,      # verification == LIVE
    "verified_invalid": -10,  # verification == INVALID
}

# Exposure multipliers
EXPOSURE_MULTIPLIERS: dict[ExposureStatus, float] = {
    ExposureStatus.ACTIVE: 1.0,
    ExposureStatus.ARCHIVED: 0.7,
}

# Branch exposure factor (additional branches beyond first)
BRANCH_FACTOR: float = 0.05  # 5% per additional branch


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
    diminishing_returns_k: float = 0.5  # Controls diminishing returns curve

    @classmethod
    def default(cls) -> ScoringConfig:
        return cls(
            severity_scores=DEFAULT_SEVERITY_SCORES.copy(),
            classification_thresholds=DEFAULT_CLASSIFICATION_THRESHOLDS.copy(),
            confidence_multipliers=CONFIDENCE_MULTIPLIERS.copy(),
            validity_bonuses=VALIDITY_BONUSES.copy(),
            exposure_multipliers=EXPOSURE_MULTIPLIERS.copy(),
            branch_factor=BRANCH_FACTOR,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoringConfig:
        """Create config from dict (e.g., from YAML config)."""
        defaults = cls.default()
        # Merge severity scores with defaults (partial override)
        severity_scores = defaults.severity_scores.copy()
        if "severity_scores" in data:
            severity_scores.update({Severity.parse(k): v for k, v in data["severity_scores"].items()})

        # Merge exposure multipliers with defaults
        exposure_multipliers = defaults.exposure_multipliers.copy()
        if "exposure_multipliers" in data:
            exposure_multipliers.update({ExposureStatus(k): v for k, v in data["exposure_multipliers"].items()})

        return cls(
            severity_scores=severity_scores,
            classification_thresholds=data.get("classification_thresholds", defaults.classification_thresholds),
            confidence_multipliers=data.get("confidence_multipliers", defaults.confidence_multipliers),
            validity_bonuses=data.get("validity_bonuses", defaults.validity_bonuses),
            exposure_multipliers=exposure_multipliers,
            branch_factor=data.get("branch_factor", defaults.branch_factor),
            max_score=data.get("max_score", defaults.max_score),
            diminishing_returns_k=data.get("diminishing_returns_k", defaults.diminishing_returns_k),
        )


def _confidence_bucket(confidence: float) -> str:
    """Map confidence float to bucket name."""
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.45:
        return "medium"
    return "low"


def compute_finding_score(finding: Finding, config: ScoringConfig) -> int:
    """Compute individual finding risk score (0-100).

    Formula:
    base_score = severity_score[severity]
    score = base_score * confidence_multiplier * exposure_multiplier
    + validity_bonuses (breached, verified_live, verified_invalid)
    + branch_factor * (num_branches - 1) * base_score
    """
    # Base score from severity
    base_score = config.severity_scores.get(finding.severity, DEFAULT_SEVERITY_SCORES[finding.severity])

    # Confidence multiplier
    confidence_bucket = _confidence_bucket(finding.confidence)
    conf_mult = config.confidence_multipliers.get(confidence_bucket, CONFIDENCE_MULTIPLIERS[confidence_bucket])

    # Exposure multiplier
    exp_mult = config.exposure_multipliers.get(
        finding.exposure_status, EXPOSURE_MULTIPLIERS[finding.exposure_status]
    )

    # Compute base adjusted score
    score = base_score * conf_mult * exp_mult

    # Validity bonuses
    if finding.breach_status == BreachStatus.FOUND:
        score += config.validity_bonuses.get("breached", VALIDITY_BONUSES["breached"])
    if finding.verification == VerificationStatus.LIVE:
        score += config.validity_bonuses.get("verified_live", VALIDITY_BONUSES["verified_live"])
    if finding.verification == VerificationStatus.INVALID:
        score += config.validity_bonuses.get("verified_invalid", VALIDITY_BONUSES["verified_invalid"])

    # Branch exposure bonus (additional branches beyond first)
    num_branches = len(finding.branches) if finding.branches else 1
    if num_branches > 1:
        branch_bonus = config.branch_factor * (num_branches - 1) * base_score
        score += branch_bonus

    # Clamp to valid range
    return max(0, min(config.max_score, round(score)))


def compute_repo_score(findings: list[Finding], config: ScoringConfig) -> int:
    """Compute overall repository risk score (0-100).

    Uses unique credentials (by fingerprint) to avoid duplication.
    Applies diminishing returns so many low-risk findings don't inflate score.

    Formula:
    1. Group findings by fingerprint (unique credentials)
    2. For each unique credential, take the maximum finding score
    3. Sort scores descending
    4. Apply diminishing returns: sum(score_i * k^(i-1)) where k < 1
    4. Normalize to 0-100 scale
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


def classify_score(score: int, thresholds: dict[str, tuple[int, int]] | None = None) -> str:
    """Classify a risk score into a risk level."""
    if thresholds is None:
        thresholds = DEFAULT_CLASSIFICATION_THRESHOLDS

    for level, (low, high) in thresholds.items():
        if low <= score <= high:
            return level
    # Default fallback
    if score == 0:
        return "none"
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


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