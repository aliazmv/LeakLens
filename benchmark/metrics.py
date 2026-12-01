"""Benchmark finding matching and evaluation metrics.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class NormalizedFinding:
    """A tool finding with its secret represented only by a fingerprint."""

    tool: str
    repo: str
    file: str
    line: int | None
    rule: str | None
    fingerprint: str


@dataclass(frozen=True)
class GroundTruthItem:
    """An expected finding for a synthetic repository."""

    repo: str
    file: str
    line: int | None
    rule: str
    fingerprint: str
    exposure: str


@dataclass
class MatchResult:
    """Finding match counts and the unmatched false-positive/negative records."""

    tp: int
    fp: int
    fn: int
    fingerprint_tp: int
    fallback_tp: int
    unmatched_findings: list[NormalizedFinding]
    unmatched_truth: list[GroundTruthItem]


def _deduplicate_findings(
    findings: list[NormalizedFinding],
) -> list[NormalizedFinding]:
    """Keep the first record for each repository and secret fingerprint."""
    seen: set[tuple[str, str]] = set()
    unique: list[NormalizedFinding] = []
    for finding in findings:
        key = (finding.repo, finding.fingerprint)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def match_findings(
    truth: list[GroundTruthItem],
    findings: list[NormalizedFinding],
    line_tolerance: int = 1,
) -> MatchResult:
    """Match findings by fingerprint first, then by repository, file, and nearby line."""
    if line_tolerance < 0:
        raise ValueError("line_tolerance must be non-negative")

    unique_findings = _deduplicate_findings(findings)
    unmatched_truth_indices = set(range(len(truth)))
    unmatched_finding_indices = set(range(len(unique_findings)))
    fingerprint_tp = 0

    truth_by_fingerprint: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, item in enumerate(truth):
        truth_by_fingerprint[(item.repo, item.fingerprint)].append(index)

    for finding_index, finding in enumerate(unique_findings):
        candidates = truth_by_fingerprint[(finding.repo, finding.fingerprint)]
        truth_index = next(
            (index for index in candidates if index in unmatched_truth_indices),
            None,
        )
        if truth_index is not None:
            unmatched_truth_indices.remove(truth_index)
            unmatched_finding_indices.remove(finding_index)
            fingerprint_tp += 1

    # Find a maximum one-to-one assignment for the remaining location-based candidates.
    fallback_by_truth: dict[int, int] = {}
    fallback_by_finding: dict[int, int] = {}
    candidates_by_truth: dict[int, list[int]] = {}
    for truth_index in unmatched_truth_indices:
        item = truth[truth_index]
        candidates: list[tuple[int, int]] = []
        if item.line is not None:
            for finding_index in unmatched_finding_indices:
                finding = unique_findings[finding_index]
                if (
                    finding.repo == item.repo
                    and finding.file == item.file
                    and finding.line is not None
                ):
                    distance = abs(finding.line - item.line)
                    if distance <= line_tolerance:
                        candidates.append((distance, finding_index))
        candidates.sort()
        candidates_by_truth[truth_index] = [index for _, index in candidates]

    def assign(truth_index: int, visited: set[int]) -> bool:
        for finding_index in candidates_by_truth[truth_index]:
            if finding_index in visited:
                continue
            visited.add(finding_index)
            previous_truth = fallback_by_finding.get(finding_index)
            if previous_truth is None or assign(previous_truth, visited):
                fallback_by_truth[truth_index] = finding_index
                fallback_by_finding[finding_index] = truth_index
                return True
        return False

    for truth_index in sorted(candidates_by_truth):
        assign(truth_index, set())

    matched_truth_indices = set(fallback_by_truth)
    matched_finding_indices = set(fallback_by_finding)
    unmatched_truth_indices.difference_update(matched_truth_indices)
    unmatched_finding_indices.difference_update(matched_finding_indices)

    unmatched_truth = [truth[index] for index in sorted(unmatched_truth_indices)]
    unmatched_findings = [
        unique_findings[index] for index in sorted(unmatched_finding_indices)
    ]
    fallback_tp = len(matched_truth_indices)
    tp = fingerprint_tp + fallback_tp
    return MatchResult(
        tp=tp,
        fp=len(unmatched_findings),
        fn=len(unmatched_truth),
        fingerprint_tp=fingerprint_tp,
        fallback_tp=fallback_tp,
        unmatched_findings=unmatched_findings,
        unmatched_truth=unmatched_truth,
    )


def precision_recall_f1(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Return precision, recall, and F1, using zero for undefined ratios."""
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def recall_by_exposure(
    truth: list[GroundTruthItem], match_result: MatchResult
) -> dict[str, tuple[int, int]]:
    """Count found and total expected items for each exposure category."""
    totals = Counter(item.exposure for item in truth)
    missed = Counter(item.exposure for item in match_result.unmatched_truth)
    return {
        exposure: (total - missed[exposure], total)
        for exposure, total in sorted(totals.items())
    }


def venn_counts(
    findings_by_tool: dict[str, list[NormalizedFinding]],
) -> dict[frozenset[str], int]:
    """Count unique repository/fingerprint pairs by their exact tool combination."""
    tools_by_finding: dict[tuple[str, str], set[str]] = defaultdict(set)
    for tool, findings in findings_by_tool.items():
        for finding in findings:
            tools_by_finding[(finding.repo, finding.fingerprint)].add(tool)

    counts = Counter(frozenset(tools) for tools in tools_by_finding.values())
    return dict(counts)


def performance_metrics(
    secret_count: int, commit_count: int, seconds: float
) -> dict[str, float]:
    """Return secret and elapsed-time rates per 1,000 commits."""
    if commit_count == 0:
        return {"findings_per_1k_commits": 0.0, "seconds_per_1k_commits": 0.0}
    scale = 1000 / commit_count
    return {
        "findings_per_1k_commits": secret_count * scale,
        "seconds_per_1k_commits": seconds * scale,
    }
