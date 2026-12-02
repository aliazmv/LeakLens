"""Tests for benchmark matching and metrics.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

from benchmark.metrics import (
    GroundTruthItem,
    NormalizedFinding,
    match_findings,
    performance_metrics,
    precision_recall_f1,
    recall_by_exposure,
    venn_counts,
)


def _truth(
    fingerprint: str,
    *,
    repo: str = "sample",
    file: str = "config.py",
    line: int | None = 10,
    exposure: str = "active",
) -> GroundTruthItem:
    return GroundTruthItem(
        repo=repo,
        file=file,
        line=line,
        rule="expected-rule",
        fingerprint=fingerprint,
        exposure=exposure,
    )


def _finding(
    fingerprint: str,
    *,
    tool: str = "leaklens",
    repo: str = "sample",
    file: str = "config.py",
    line: int | None = 10,
) -> NormalizedFinding:
    return NormalizedFinding(
        tool=tool,
        repo=repo,
        file=file,
        line=line,
        rule="tool-rule",
        fingerprint=fingerprint,
    )


def test_perfect_and_partial_match_metrics() -> None:
    truth = [_truth("a" * 64), _truth("b" * 64, line=20)]
    perfect = match_findings(
        truth,
        [_finding("a" * 64), _finding("b" * 64, line=20)],
    )
    assert (perfect.tp, perfect.fp, perfect.fn) == (2, 0, 0)
    assert precision_recall_f1(perfect.tp, perfect.fp, perfect.fn) == (1.0, 1.0, 1.0)

    partial = match_findings(truth, [_finding("a" * 64), _finding("c" * 64)])
    assert (partial.tp, partial.fp, partial.fn) == (1, 1, 1)
    assert precision_recall_f1(partial.tp, partial.fp, partial.fn) == (0.5, 0.5, 0.5)


def test_repeated_fingerprint_is_deduplicated() -> None:
    result = match_findings(
        [_truth("a" * 64)],
        [_finding("a" * 64), _finding("a" * 64, line=11)],
    )
    assert (result.tp, result.fp, result.fn) == (1, 0, 0)


def test_fallback_matches_within_line_tolerance_only() -> None:
    truth = [_truth("a" * 64, line=10), _truth("b" * 64, line=20)]
    result = match_findings(
        truth,
        [_finding("x" * 64, line=11), _finding("y" * 64, line=22)],
    )
    assert (result.tp, result.fallback_tp, result.fingerprint_tp) == (1, 1, 0)
    assert (result.fp, result.fn) == (1, 1)
    assert result.unmatched_findings[0].fingerprint == "y" * 64
    assert result.unmatched_truth[0].fingerprint == "b" * 64


def test_fallback_matching_is_one_to_one() -> None:
    result = match_findings(
        [_truth("a" * 64, line=10)],
        [_finding("b" * 64, line=9), _finding("c" * 64, line=11)],
    )
    assert (result.tp, result.fallback_tp, result.fp, result.fn) == (1, 1, 1, 0)
    assert len(result.unmatched_findings) == 1


def test_exact_fingerprint_match_requires_same_repo() -> None:
    result = match_findings(
        [_truth("a" * 64, repo="first")],
        [_finding("a" * 64, repo="second")],
    )
    assert (result.tp, result.fp, result.fn) == (0, 1, 1)


def test_zero_division_metrics() -> None:
    assert precision_recall_f1(0, 0, 0) == (0.0, 0.0, 0.0)
    assert precision_recall_f1(0, 1, 0) == (0.0, 0.0, 0.0)
    assert precision_recall_f1(0, 0, 1) == (0.0, 0.0, 0.0)

    empty = match_findings([], [])
    assert (empty.tp, empty.fp, empty.fn) == (0, 0, 0)


def test_recall_by_exposure_counts_missed_branch_only_item() -> None:
    truth = [
        _truth("a" * 64, exposure="active"),
        _truth("b" * 64, exposure="branch_only"),
        _truth("c" * 64, exposure="archived"),
    ]
    result = match_findings(truth, [_finding("a" * 64), _finding("c" * 64)])
    assert recall_by_exposure(truth, result) == {
        "active": (1, 1),
        "archived": (1, 1),
        "branch_only": (0, 1),
    }


def test_venn_counts_exact_tool_combinations_once() -> None:
    findings_by_tool = {
        "leaklens": [_finding("a" * 64), _finding("a" * 64), _finding("b" * 64)],
        "gitleaks": [
            _finding("a" * 64, tool="gitleaks"),
            _finding("c" * 64, tool="gitleaks"),
        ],
        "trufflehog": [
            _finding("a" * 64, tool="trufflehog"),
            _finding("c" * 64, tool="trufflehog"),
            _finding("d" * 64, tool="trufflehog"),
        ],
    }
    assert venn_counts(findings_by_tool) == {
        frozenset({"leaklens", "gitleaks", "trufflehog"}): 1,
        frozenset({"leaklens"}): 1,
        frozenset({"gitleaks", "trufflehog"}): 1,
        frozenset({"trufflehog"}): 1,
    }


def test_performance_metrics_and_zero_commits() -> None:
    per_thousand = performance_metrics(5, 2, 3.0)
    expected_findings_rate = 2500.0
    expected_seconds_rate = 1500.0
    assert set(per_thousand) == {
        "findings_per_1k_commits",
        "seconds_per_1k_commits",
    }
    assert per_thousand["findings_per_1k_commits"] == expected_findings_rate
    assert per_thousand["seconds_per_1k_commits"] == expected_seconds_rate

    zero_commits = performance_metrics(5, 0, 3.0)
    expected_zero_rate = 0.0
    assert set(zero_commits) == set(per_thousand)
    assert zero_commits["findings_per_1k_commits"] == expected_zero_rate
    assert zero_commits["seconds_per_1k_commits"] == expected_zero_rate
