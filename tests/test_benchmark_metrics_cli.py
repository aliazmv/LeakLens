"""Tests for aggregate-only benchmark reporting and triage files.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from benchmark import metrics, run
from leaklens import __version__


def _finding(
    tool: str,
    fingerprint: str,
    file: str,
    line: int,
    rule: str,
) -> metrics.NormalizedFinding:
    return metrics.NormalizedFinding(
        tool=tool,
        repo="tiny",
        file=file,
        line=line,
        rule=rule,
        fingerprint=fingerprint,
    )


def _candidate(
    fingerprint: str,
    tool: str,
    rule: str,
) -> metrics.TriageCandidate:
    return metrics.TriageCandidate(
        fingerprint12=fingerprint[:12],
        tool=tool,
        rule=rule,
        repo="tiny",
        file="config.py",
        line=1,
        venn_group=f"{tool} only",
    )


def _reports() -> dict[str, dict[str, list[metrics.NormalizedFinding]]]:
    shared = "a" * 64
    leaklens_gitleaks = "b" * 64
    leaklens_trufflehog = "c" * 64
    gitleaks_trufflehog = "d" * 64
    return {
        "tiny": {
            "leaklens": [
                _finding("leaklens", shared, "shared.py", 1, "shared-rule"),
                _finding("leaklens", "e" * 64, "one.py", 10, "ll-only-rule"),
                _finding("leaklens", leaklens_gitleaks, "one.py", 11, "pair-rule"),
                _finding("leaklens", leaklens_trufflehog, "pair-lt.py", 3, "pair-rule"),
            ],
            "gitleaks": [
                _finding("gitleaks", shared, "shared.py", 1, "shared-rule"),
                _finding("gitleaks", "f" * 64, "two.py", 20, "g-only-rule"),
                _finding("gitleaks", leaklens_gitleaks, "one.py", 11, "pair-rule"),
                _finding("gitleaks", gitleaks_trufflehog, "pair-gt.py", 4, "pair-rule"),
                _finding("gitleaks", "g" * 64, "three.py", 30, "g-only-rule"),
            ],
            "trufflehog": [
                _finding("trufflehog", shared, "shared.py", 1, "shared-rule"),
                _finding("trufflehog", "h" * 64, "two.py", 21, "t-only-rule"),
                _finding("trufflehog", leaklens_trufflehog, "pair-lt.py", 3, "pair-rule"),
                _finding("trufflehog", gitleaks_trufflehog, "pair-gt.py", 4, "pair-rule"),
                _finding("trufflehog", "i" * 64, "three.py", 32, "t-only-rule"),
            ],
        }
    }


def _saved_reports(
    tmp_path: Path,
) -> tuple[Path, dict[str, dict[str, list[metrics.NormalizedFinding]]]]:
    output_dir = tmp_path / "out"
    repo_dir = output_dir / "tiny"
    repo_dir.mkdir(parents=True)
    for tool, findings in _reports()["tiny"].items():
        (repo_dir / f"{tool}.json").write_text(
            json.dumps([asdict(finding) for finding in findings]),
            encoding="utf-8",
        )
    return output_dir, metrics.load_public_findings(output_dir)


def test_public_analysis_counts_all_venn_groups_and_exclusive_rules(
    tmp_path: Path,
) -> None:
    _, reports = _saved_reports(tmp_path)
    analysis = metrics.analyze_public_findings(reports)
    expected_venn = {
        frozenset({"leaklens"}): 1,
        frozenset({"gitleaks"}): 2,
        frozenset({"trufflehog"}): 2,
        frozenset({"leaklens", "gitleaks"}): 1,
        frozenset({"leaklens", "trufflehog"}): 1,
        frozenset({"gitleaks", "trufflehog"}): 1,
        frozenset({"leaklens", "gitleaks", "trufflehog"}): 1,
    }

    assert analysis.venn_by_repo["tiny"] == expected_venn
    assert analysis.venn_total == expected_venn
    expected_location_venn = {
        frozenset({"leaklens"}): 0,
        frozenset({"gitleaks"}): 1,
        frozenset({"trufflehog"}): 1,
        frozenset({"leaklens", "gitleaks"}): 1,
        frozenset({"leaklens", "trufflehog"}): 1,
        frozenset({"gitleaks", "trufflehog"}): 2,
        frozenset({"leaklens", "gitleaks", "trufflehog"}): 1,
    }
    assert analysis.location_venn_by_repo["tiny"] == expected_location_venn
    assert analysis.location_venn_total == expected_location_venn
    assert analysis.leaklens_only_by_rule["tiny"] == {"ll-only-rule": 1}
    assert analysis.tool_only_by_rule["tiny"] == {
        "gitleaks": {"g-only-rule": 2},
        "trufflehog": {"t-only-rule": 2},
    }
    assert analysis.finding_counts["tiny"] == {
        "leaklens": (4, 4),
        "gitleaks": (5, 5),
        "trufflehog": (5, 5),
    }


def test_public_analysis_cross_checks_tool_only_findings_within_one_line(
    tmp_path: Path,
) -> None:
    _, reports = _saved_reports(tmp_path)
    analysis = metrics.analyze_public_findings(reports)

    assert analysis.nearby_counts["tiny"] == {
        "leaklens": (1, 0),
        "gitleaks": (1, 1),
        "trufflehog": (1, 1),
    }


def test_triage_csvs_keep_only_short_fingerprints_and_expected_columns(
    tmp_path: Path,
) -> None:
    _, reports = _saved_reports(tmp_path)
    analysis = metrics.analyze_public_findings(reports)
    candidate_path = tmp_path / "out" / "triage_candidates.csv"
    triage_path = tmp_path / "triage.csv"

    metrics.write_triage_candidates(candidate_path, analysis.candidates)
    metrics.write_triage_skeleton(triage_path, analysis.candidates)

    with candidate_path.open("r", encoding="utf-8", newline="") as source:
        candidate_reader = csv.DictReader(source)
        candidate_rows = list(candidate_reader)
    assert tuple(candidate_reader.fieldnames or ()) == metrics.TRIAGE_CANDIDATE_COLUMNS
    assert len(candidate_rows) == 5
    assert all(len(row["fingerprint12"]) == 12 for row in candidate_rows)

    with triage_path.open("r", encoding="utf-8", newline="") as source:
        triage_reader = csv.DictReader(source)
        triage_rows = list(triage_reader)
    assert tuple(triage_reader.fieldnames or ()) == metrics.TRIAGE_COLUMNS
    assert "file" not in triage_reader.fieldnames
    assert "line" not in triage_reader.fieldnames
    assert len(triage_rows) == 5
    assert all(len(row["fingerprint12"]) == 12 for row in triage_rows)
    assert all(not row["verdict"] and not row["reason"] for row in triage_rows)


def test_aggregate_console_output_does_not_show_finding_locations(
    capsys: Any,
    tmp_path: Path,
) -> None:
    _, reports = _saved_reports(tmp_path)
    analysis = metrics.analyze_public_findings(reports)

    metrics._print_analysis(analysis, [], [], [])

    output = capsys.readouterr().out
    assert "one.py" not in output
    assert "shared.py" not in output


def test_synthetic_output_has_performance_and_redacted_false_negatives(
    capsys: Any,
) -> None:
    analysis = metrics.analyze_public_findings({})
    summary = {
        "repo": "tiny-synthetic",
        "tool": "leaklens",
        "status": "completed",
        "finding_count": 2,
        "seconds": 1.25,
        "seconds_excluding_startup": None,
        "peak_memory_bytes": 1_048_576,
        "peak_memory_reason": None,
        "peak_memory_method": "psutil_process_tree_rss",
        "peak_memory_samples": 4,
        "commit_count": 2,
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
        "false_negatives": [{"rule": "missing-rule", "file": "src/missed.py"}],
    }
    no_memory = {
        **summary,
        "repo": "tiny-no-memory",
        "tool": "trufflehog",
        "peak_memory_bytes": None,
        "peak_memory_reason": "test measurement reason",
    }

    metrics._print_analysis(
        analysis,
        [summary],
        [summary, no_memory],
        ["unsupported-rule"],
    )

    output = capsys.readouterr().out
    assert (
        "tiny-synthetic | LeakLens | 1.250 | null | 1.05 | 2 | "
        "psutil_process_tree_rss | 4 | 2 | 1000.00 | 625.000"
    ) in output
    assert (
        "tiny-no-memory | TruffleHog | 1.250 | null | "
        "null (test measurement reason) | 2"
    ) in output
    assert "tiny-synthetic | LeakLens | missing-rule | src/missed.py" in output
    assert "unsupported-rule" in output


def test_history_recall_by_exposure_is_printed_per_tool(capsys: Any) -> None:
    analysis = metrics.analyze_public_findings({})
    summaries = [
        {
            "repo": "history",
            "tool": tool,
            "status": "completed",
            "tp": 1,
            "fp": 0,
            "fn": 1,
            "precision": 1.0,
            "recall": 0.5,
            "f1": 2 / 3,
            "recall_by_exposure": {
                "active": {"found": 2, "total": 3},
                "archived": {"found": 1, "total": 2},
                "branch_only": {"found": 0, "total": 1},
            },
        }
        for tool in metrics.TOOLS
    ]

    metrics._print_analysis(analysis, summaries, [], [])

    output = capsys.readouterr().out
    assert "SYNTHETIC RECALL BY EXPOSURE (history: found/total)" in output
    assert "LeakLens | 2/3 | 1/2 | 0/1" in output
    assert "Gitleaks | 2/3 | 1/2 | 0/1" in output
    assert "TruffleHog | 2/3 | 1/2 | 0/1" in output


def test_triage_summary_joins_verdicts_and_prints_aggregate_only(
    capsys: Any,
    tmp_path: Path,
) -> None:
    candidate_path = tmp_path / "triage_candidates.csv"
    triage_path = tmp_path / "triage.csv"
    with candidate_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=metrics.TRIAGE_CANDIDATE_COLUMNS)
        writer.writeheader()
        writer.writerows(
            [
                {
                    "fingerprint12": "a" * 12,
                    "tool": "gitleaks",
                    "rule": "generic-api-key",
                    "repo": "tiny",
                    "file": "private/location.env",
                    "line": "987",
                    "venn_group": "Gitleaks only",
                },
                {
                    "fingerprint12": "b" * 12,
                    "tool": "gitleaks",
                    "rule": "generic-api-key",
                    "repo": "tiny",
                    "file": "private/another.env",
                    "line": "123",
                    "venn_group": "Gitleaks only",
                },
                {
                    "fingerprint12": "c" * 12,
                    "tool": "trufflehog",
                    "rule": "AWS",
                    "repo": "tiny",
                    "file": "private/aws.env",
                    "line": "55",
                    "venn_group": "TruffleHog only",
                },
            ]
        )
    with triage_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=metrics.TRIAGE_COLUMNS)
        writer.writeheader()
        writer.writerows(
            [
                {
                    "fingerprint12": "a" * 12,
                    "tool": "gitleaks",
                    "rule": "generic-api-key",
                    "verdict": "TP",
                    "reason": "reviewed",
                },
                {
                    "fingerprint12": "b" * 12,
                    "tool": "gitleaks",
                    "rule": "generic-api-key",
                    "verdict": "FP",
                    "reason": "reviewed",
                },
            ]
        )

    aggregates = metrics.aggregate_triage_summary(candidate_path, triage_path)
    metrics._print_triage_summary(aggregates)
    output = capsys.readouterr().out
    by_group = {(row.tool, row.venn_group, row.rule): row for row in aggregates}
    reviewed = by_group[("gitleaks", "Gitleaks only", "generic-api-key")]
    unreviewed = by_group[("trufflehog", "TruffleHog only", "AWS")]

    assert (reviewed.reviewed, reviewed.tp, reviewed.fp, reviewed.unreviewed) == (2, 1, 1, 0)
    assert reviewed.precision == 0.5
    assert reviewed.precision_low == pytest.approx(0.0945, abs=0.001)
    assert reviewed.precision_high == pytest.approx(0.9055, abs=0.001)
    assert (unreviewed.reviewed, unreviewed.tp, unreviewed.fp, unreviewed.unreviewed) == (
        0,
        0,
        0,
        1,
    )
    assert "Gitleaks only | generic-api-key | 2 | 1 | 1 | 0 | 0.500" in output
    assert "TruffleHog only | AWS | 0 | 0 | 0 | 1 | null" in output
    assert "private/" not in output
    assert "987" not in output and "123" not in output


def test_metrics_cli_triage_summary_option_uses_saved_files(
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "out"
    repo_dir = output_dir / "tiny"
    repo_dir.mkdir(parents=True)
    timestamp = "2026-12-02T11:00:00+00:00"
    (output_dir / "run.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "run_id": "run-one",
                        "mode": "synthetic",
                        "timestamp": timestamp,
                        "tool_versions": {"leaklens": "0.7.1"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    for tool, findings in _reports()["tiny"].items():
        (repo_dir / f"{tool}.json").write_text(
            json.dumps([asdict(finding) for finding in findings]),
            encoding="utf-8",
        )
        (repo_dir / f"{tool}-summary.json").write_text(
            json.dumps(
                {
                    "tool": tool,
                    "repo": "tiny",
                    "run_id": "run-one",
                    "timestamp": timestamp,
                    "status": "completed",
                }
            ),
            encoding="utf-8",
        )

    triage_path = tmp_path / "triage.csv"
    with triage_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=metrics.TRIAGE_COLUMNS)
        writer.writeheader()
        writer.writerow(
            {
                "fingerprint12": "f" * 12,
                "tool": "gitleaks",
                "rule": "g-only-rule",
                "verdict": "TP",
                "reason": "reviewed manually",
            }
        )
    monkeypatch.setattr(metrics, "__file__", str(tmp_path / "metrics.py"))

    assert metrics.main([str(output_dir), "--triage-summary"]) == 0

    output = capsys.readouterr().out
    assert f"RUN | run-one | {timestamp}" in output
    assert "TRIAGE SUMMARY" in output
    assert "Gitleaks | Gitleaks only | g-only-rule | 1 | 1 | 0 | 1" in output
    assert "PUBLIC FINDINGS" not in output
    assert "one.py" not in output


def test_run_provenance_rejects_mixed_and_legacy_summaries(tmp_path: Path) -> None:
    timestamp = "2026-12-02T11:00:00+00:00"
    (tmp_path / "run.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "run_id": "run-one",
                        "mode": "synthetic",
                        "timestamp": timestamp,
                        "tool_versions": {"leaklens": "0.7.1"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "tiny").mkdir()
    (tmp_path / "tiny" / "leaklens-summary.json").write_text(
        json.dumps({"run_id": "run-one", "timestamp": timestamp}),
        encoding="utf-8",
    )
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "gitleaks-summary.json").write_text(
        json.dumps({"run_id": "run-old", "timestamp": timestamp}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="different or unidentified run"):
        metrics.validate_run_provenance(tmp_path)


def test_synthetic_and_public_runs_share_manifest_provenance(tmp_path: Path) -> None:
    synthetic_timestamp = "2026-12-02T11:00:00+00:00"
    public_timestamp = "2026-12-02T12:00:00+00:00"
    run._write_run_manifest(
        tmp_path,
        "synthetic-run",
        synthetic_timestamp,
        "synthetic",
        ["leaklens"],
        ["demo"],
    )
    run._write_run_manifest(
        tmp_path,
        "public-run",
        public_timestamp,
        "public",
        ["gitleaks"],
        ["leaky-repo"],
    )

    for repo, tool, run_id, timestamp in (
        ("demo", "leaklens", "synthetic-run", synthetic_timestamp),
        ("leaky-repo", "gitleaks", "public-run", public_timestamp),
    ):
        repo_dir = tmp_path / repo
        repo_dir.mkdir()
        (repo_dir / f"{tool}-summary.json").write_text(
            json.dumps({"run_id": run_id, "timestamp": timestamp}),
            encoding="utf-8",
        )

    assert metrics.validate_run_provenance(tmp_path) == (
        "public-run",
        public_timestamp,
    )
    manifest = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))
    assert [record["mode"] for record in manifest["runs"]] == ["synthetic", "public"]
    assert manifest["runs"][0]["tool_versions"] == {"leaklens": __version__}
    assert manifest["runs"][1]["tool_versions"] == {
        "gitleaks": run.CORPUS.tools["gitleaks"].version
    }


def test_run_provenance_rejects_unknown_run_id(tmp_path: Path) -> None:
    timestamp = "2026-12-02T11:00:00+00:00"
    (tmp_path / "run.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "run_id": "known-run",
                        "mode": "synthetic",
                        "timestamp": timestamp,
                        "tool_versions": {"leaklens": "0.7.1"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()
    (repo_dir / "leaklens-summary.json").write_text(
        json.dumps({"run_id": "unknown-run", "timestamp": timestamp}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="different or unidentified run"):
        metrics.validate_run_provenance(tmp_path)


def test_synthetic_ground_truth_summaries_are_loaded_from_output_root(
    tmp_path: Path,
) -> None:
    summary = {
        "repo": "tiny-synthetic",
        "tool": "leaklens",
        "tp": 2,
        "fp": 1,
        "fn": 0,
        "precision": 2 / 3,
        "recall": 1.0,
        "f1": 0.8,
    }
    summary_dir = tmp_path / "synthetic-smoke"
    summary_dir.mkdir()
    (summary_dir / "tiny-synthetic-leaklens-summary.json").write_text(
        json.dumps(summary),
        encoding="utf-8",
    )
    repos_dir = tmp_path / "repos" / "clone"
    repos_dir.mkdir(parents=True)
    (repos_dir / "clone-summary.json").write_text("{", encoding="utf-8")

    assert metrics._load_synthetic_summaries(tmp_path) == [summary]


def test_triage_regeneration_preserves_verdicts_and_keeps_old_rows(
    tmp_path: Path,
) -> None:
    triage_path = tmp_path / "triage.csv"
    existing_candidate = _candidate("a" * 64, "gitleaks", "old-rule")
    removed_candidate = _candidate("b" * 64, "leaklens", "removed-rule")
    metrics.write_triage_skeleton(
        triage_path,
        [existing_candidate, removed_candidate],
    )

    with triage_path.open("r", encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source)
        rows = list(reader)
        columns = reader.fieldnames
    for row in rows:
        row["verdict"] = "FP"
        row["reason"] = "reviewed manually"
    with triage_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    updated_candidate = _candidate("a" * 64, "gitleaks", "updated-rule")
    new_candidate = _candidate("c" * 64, "trufflehog", "new-rule")
    metrics.write_triage_skeleton(
        triage_path,
        [updated_candidate, new_candidate],
    )

    with triage_path.open("r", encoding="utf-8", newline="") as source:
        updated_rows = list(csv.DictReader(source))
    by_key = {(row["tool"], row["fingerprint12"]): row for row in updated_rows}
    existing_key = ("gitleaks", existing_candidate.fingerprint12)
    removed_key = ("leaklens", removed_candidate.fingerprint12)
    new_key = ("trufflehog", new_candidate.fingerprint12)

    assert by_key[existing_key]["rule"] == "updated-rule"
    assert by_key[existing_key]["verdict"] == "FP"
    assert by_key[existing_key]["reason"] == "reviewed manually"
    assert by_key[removed_key]["verdict"] == "FP"
    assert by_key[removed_key]["reason"] == "reviewed manually"
    assert by_key[new_key]["verdict"] == ""
    assert by_key[new_key]["reason"] == ""
    assert [(row["tool"], row["fingerprint12"]) for row in updated_rows] == sorted(
        by_key
    )
