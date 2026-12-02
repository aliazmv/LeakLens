"""Benchmark finding matching and evaluation metrics.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

TOOLS = ("leaklens", "gitleaks", "trufflehog")
TOOL_LABELS = {
    "leaklens": "LeakLens",
    "gitleaks": "Gitleaks",
    "trufflehog": "TruffleHog",
}
VENN_GROUPS = (
    frozenset({"leaklens"}),
    frozenset({"gitleaks"}),
    frozenset({"trufflehog"}),
    frozenset({"leaklens", "gitleaks"}),
    frozenset({"leaklens", "trufflehog"}),
    frozenset({"gitleaks", "trufflehog"}),
    frozenset(TOOLS),
)
TRIAGE_CANDIDATE_COLUMNS = (
    "fingerprint12",
    "tool",
    "rule",
    "repo",
    "file",
    "line",
    "venn_group",
)
TRIAGE_COLUMNS = ("fingerprint12", "tool", "rule", "verdict", "reason")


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


@dataclass(frozen=True)
class TriageCandidate:
    """A tool-exclusive normalized finding, with only a short fingerprint for triage."""

    fingerprint12: str
    tool: str
    rule: str | None
    repo: str
    file: str
    line: int | None
    venn_group: str


@dataclass
class PublicAnalysis:
    """Aggregated public findings, agreement groups, and triage counts."""

    finding_counts: dict[str, dict[str, tuple[int, int]]]
    venn_by_repo: dict[str, dict[frozenset[str], int]]
    venn_total: dict[frozenset[str], int]
    location_venn_by_repo: dict[str, dict[frozenset[str], int]]
    location_venn_total: dict[frozenset[str], int]
    leaklens_only_by_rule: dict[str, Counter[str]]
    tool_only_by_rule: dict[str, dict[str, Counter[str]]]
    nearby_counts: dict[str, dict[str, tuple[int, int]]]
    candidates: list[TriageCandidate]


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


def location_venn_counts(
    findings_by_tool: Mapping[str, Sequence[NormalizedFinding]],
) -> dict[frozenset[str], int]:
    """Cluster cross-tool findings at the same repo/file within one line."""
    records = [
        (tool, finding)
        for tool, findings in findings_by_tool.items()
        for finding in findings
    ]
    parents = list(range(len(records)))

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(first: int, second: int) -> None:
        first_root = find(first)
        second_root = find(second)
        if first_root != second_root:
            parents[second_root] = first_root

    by_location: dict[tuple[str, str, int], list[int]] = defaultdict(list)
    for index, (tool, finding) in enumerate(records):
        if finding.line is None:
            continue
        for line in (finding.line - 1, finding.line, finding.line + 1):
            for other_index in by_location[(finding.repo, finding.file, line)]:
                if records[other_index][0] != tool:
                    union(index, other_index)
        by_location[(finding.repo, finding.file, finding.line)].append(index)

    tools_by_cluster: dict[int, set[str]] = defaultdict(set)
    for index, (tool, _finding) in enumerate(records):
        tools_by_cluster[find(index)].add(tool)
    counts = Counter(frozenset(tools) for tools in tools_by_cluster.values())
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


@dataclass(frozen=True)
class TriageAggregate:
    """Reviewed-triage counts and a Wilson interval, grouped without locations."""

    tool: str
    venn_group: str
    rule: str
    reviewed: int
    tp: int
    fp: int
    unreviewed: int
    precision: float | None
    precision_low: float | None
    precision_high: float | None


def _wilson_interval(successes: int, total: int) -> tuple[float, float] | None:
    """Return a two-sided 95% Wilson score interval for a binomial proportion."""
    if total == 0:
        return None
    z = 1.959963984540054
    proportion = successes / total
    denominator = 1 + z**2 / total
    center = (proportion + z**2 / (2 * total)) / denominator
    half_width = (
        z
        * (proportion * (1 - proportion) / total + z**2 / (4 * total**2)) ** 0.5
        / denominator
    )
    return center - half_width, center + half_width


def aggregate_triage_summary(
    candidate_path: Path,
    triage_path: Path,
) -> list[TriageAggregate]:
    """Join candidate metadata to human verdicts and group counts without locations."""
    with candidate_path.open("r", encoding="utf-8", newline="") as source:
        candidate_reader = csv.DictReader(source)
        required_candidates = {"fingerprint12", "tool", "rule", "venn_group"}
        if not required_candidates.issubset(candidate_reader.fieldnames or ()):
            raise ValueError(f"{candidate_path} is missing required triage candidate columns")
        candidates = list(candidate_reader)

    with triage_path.open("r", encoding="utf-8", newline="") as source:
        triage_reader = csv.DictReader(source)
        required_triage = {"fingerprint12", "tool", "verdict"}
        if not required_triage.issubset(triage_reader.fieldnames or ()):
            raise ValueError(f"{triage_path} is missing required triage columns")
        decisions: dict[tuple[str, str], str] = {}
        for row in triage_reader:
            key = (row["tool"], row["fingerprint12"])
            verdict = (row["verdict"] or "").strip().upper()
            if verdict not in {"", "TP", "FP"}:
                raise ValueError(f"{triage_path} contains unsupported verdict {verdict!r}")
            previous = decisions.get(key)
            if previous is not None and previous != verdict:
                raise ValueError(f"{triage_path} has conflicting verdicts for one triage key")
            decisions[key] = verdict

    counts: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    for candidate in candidates:
        key = (candidate["tool"], candidate["fingerprint12"])
        group_key = (
            candidate["tool"],
            candidate["venn_group"],
            candidate["rule"] or "<no rule>",
        )
        verdict = decisions.get(key, "")
        if verdict:
            counts[group_key]["reviewed"] += 1
            counts[group_key][verdict.lower()] += 1
        else:
            counts[group_key]["unreviewed"] += 1

    aggregates: list[TriageAggregate] = []
    for (tool, venn_group, rule), group_counts in sorted(counts.items()):
        tp = group_counts["tp"]
        fp = group_counts["fp"]
        reviewed = group_counts["reviewed"]
        interval = _wilson_interval(tp, tp + fp)
        aggregates.append(
            TriageAggregate(
                tool=tool,
                venn_group=venn_group,
                rule=rule,
                reviewed=reviewed,
                tp=tp,
                fp=fp,
                unreviewed=group_counts["unreviewed"],
                precision=tp / (tp + fp) if tp + fp else None,
                precision_low=interval[0] if interval else None,
                precision_high=interval[1] if interval else None,
            )
        )
    return aggregates


def _print_triage_summary(aggregates: Sequence[TriageAggregate]) -> None:
    """Print triage aggregates only; candidate file locations are never displayed."""
    print("TRIAGE SUMMARY")
    print("tool | venn_group | rule | reviewed | TP | FP | unreviewed | precision (95% Wilson)")
    for row in aggregates:
        precision = (
            "null"
            if row.precision is None
            else (
                f"{row.precision:.3f} "
                f"[{row.precision_low:.3f}, {row.precision_high:.3f}]"
            )
        )
        print(
            f"{TOOL_LABELS.get(row.tool, row.tool)} | {row.venn_group} | {row.rule} | "
            f"{row.reviewed} | {row.tp} | {row.fp} | {row.unreviewed} | {precision}"
        )


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"unable to read valid JSON from {path}") from exc


def validate_run_provenance(output_dir: Path) -> tuple[str, str]:
    """Validate every summary against a run recorded in the output manifest."""
    root = Path(output_dir)
    manifest_path = root / "run.json"
    manifest = _read_json(manifest_path)
    if not isinstance(manifest, Mapping) or not isinstance(manifest.get("runs"), list):
        raise ValueError(f"{manifest_path} must contain a runs list")
    runs_by_id: dict[str, Mapping[str, Any]] = {}
    for record in manifest["runs"]:
        if (
            not isinstance(record, Mapping)
            or not isinstance(record.get("run_id"), str)
            or not record["run_id"]
            or not isinstance(record.get("timestamp"), str)
            or not record["timestamp"]
        ):
            raise ValueError(f"{manifest_path} contains an invalid run record")
        if record["run_id"] in runs_by_id:
            raise ValueError(f"{manifest_path} contains duplicate run IDs")
        runs_by_id[record["run_id"]] = record
    if not runs_by_id:
        raise ValueError(f"{manifest_path} must contain at least one run")
    latest_run = manifest["runs"][-1]
    latest_run_id = latest_run["run_id"]
    latest_timestamp = latest_run["timestamp"]

    summary_paths = sorted(
        path
        for path in root.rglob("*-summary.json")
        if "repos" not in path.relative_to(root).parts
    )
    if not summary_paths:
        raise ValueError(f"{root} contains no run summaries to validate")

    for path in summary_paths:
        summary = _read_json(path)
        if not isinstance(summary, Mapping):
            raise ValueError(f"{path} must contain a run summary object")
        summary_run_id = summary.get("run_id")
        run_record = runs_by_id.get(summary_run_id) if isinstance(summary_run_id, str) else None
        if run_record is None or summary.get("timestamp") != run_record["timestamp"]:
            raise ValueError(
                f"{path} belongs to a different or unidentified run; "
                "its run_id and timestamp must match run.json"
            )

    for repo_dir in root.iterdir():
        if not repo_dir.is_dir() or repo_dir.name == "repos":
            continue
        for tool in TOOLS:
            findings_path = repo_dir / f"{tool}.json"
            if not findings_path.is_file():
                continue
            summary_path = repo_dir / f"{tool}-summary.json"
            if not summary_path.is_file():
                raise ValueError(
                    f"{findings_path} has no matching run summary"
                )
    return latest_run_id, latest_timestamp


def _load_normalized_findings(path: Path, repo: str, tool: str) -> list[NormalizedFinding]:
    records = _read_json(path)
    if not isinstance(records, list):
        raise ValueError(f"{path} must contain a list of normalized findings")

    expected_fields = {"tool", "repo", "file", "line", "rule", "fingerprint"}
    findings: list[NormalizedFinding] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping) or set(record) != expected_fields:
            raise ValueError(f"{path} record {index} is not a normalized finding")
        if (
            record["tool"] != tool
            or record["repo"] != repo
            or not isinstance(record["file"], str)
            or not record["file"]
            or (
                record["line"] is not None
                and (
                    not isinstance(record["line"], int)
                    or isinstance(record["line"], bool)
                )
            )
            or (record["rule"] is not None and not isinstance(record["rule"], str))
            or not isinstance(record["fingerprint"], str)
            or not record["fingerprint"]
        ):
            raise ValueError(f"{path} record {index} has invalid normalized fields")
        findings.append(
            NormalizedFinding(
                tool=tool,
                repo=repo,
                file=record["file"],
                line=record["line"],
                rule=record["rule"],
                fingerprint=record["fingerprint"],
            )
        )
    return findings


def load_public_findings(
    output_dir: Path,
) -> dict[str, dict[str, list[NormalizedFinding]]]:
    """Load only per-repository normalized tool reports, excluding cloned repositories."""
    root = Path(output_dir)
    if not root.is_dir():
        raise ValueError(f"benchmark output directory does not exist: {root}")

    reports: dict[str, dict[str, list[NormalizedFinding]]] = {}
    for repo_dir in sorted(root.iterdir()):
        if not repo_dir.is_dir() or repo_dir.name == "repos":
            continue
        report_paths = {
            tool: repo_dir / f"{tool}.json"
            for tool in TOOLS
            if (repo_dir / f"{tool}.json").is_file()
        }
        if not report_paths:
            continue
        reports[repo_dir.name] = {
            tool: _load_normalized_findings(path, repo_dir.name, tool)
            if (path := report_paths.get(tool)) is not None
            else []
            for tool in TOOLS
        }
    return reports


def _venn_group_name(tools: frozenset[str]) -> str:
    label = " + ".join(TOOL_LABELS[tool] for tool in TOOLS if tool in tools)
    return f"{label} only" if len(tools) == 1 else label


def analyze_public_findings(
    reports: Mapping[str, Mapping[str, list[NormalizedFinding]]],
) -> PublicAnalysis:
    """Calculate aggregate-only public metrics and tool-exclusive triage candidates."""
    finding_counts: dict[str, dict[str, tuple[int, int]]] = {}
    venn_by_repo: dict[str, dict[frozenset[str], int]] = {}
    location_venn_by_repo: dict[str, dict[frozenset[str], int]] = {}
    leaklens_only_by_rule: dict[str, Counter[str]] = {}
    tool_only_by_rule: dict[str, dict[str, Counter[str]]] = {}
    nearby_counts: dict[str, dict[str, tuple[int, int]]] = {}
    candidates: list[TriageCandidate] = []
    all_findings_by_tool: dict[str, list[NormalizedFinding]] = {
        tool: [] for tool in TOOLS
    }

    for repo, repo_reports in sorted(reports.items()):
        findings_by_tool = {tool: list(repo_reports.get(tool, [])) for tool in TOOLS}
        finding_counts[repo] = {
            tool: (
                len(findings_by_tool[tool]),
                len(
                    {
                        (finding.repo, finding.fingerprint)
                        for finding in findings_by_tool[tool]
                    }
                ),
            )
            for tool in TOOLS
        }
        for tool in TOOLS:
            all_findings_by_tool[tool].extend(findings_by_tool[tool])

        observed_venn = venn_counts(findings_by_tool)
        venn_by_repo[repo] = {
            group: observed_venn.get(group, 0) for group in VENN_GROUPS
        }
        observed_location_venn = location_venn_counts(findings_by_tool)
        location_venn_by_repo[repo] = {
            group: observed_location_venn.get(group, 0) for group in VENN_GROUPS
        }

        tools_by_finding: dict[tuple[str, str], set[str]] = defaultdict(set)
        for tool, findings in findings_by_tool.items():
            for finding in findings:
                tools_by_finding[(finding.repo, finding.fingerprint)].add(tool)

        rule_counts: Counter[str] = Counter()
        for finding in findings_by_tool["leaklens"]:
            group = tools_by_finding[(finding.repo, finding.fingerprint)]
            if group == {"leaklens"}:
                rule_counts[finding.rule or "<no rule>"] += 1
        leaklens_only_by_rule[repo] = rule_counts

        tool_rule_counts: dict[str, Counter[str]] = {}
        for tool in ("gitleaks", "trufflehog"):
            exclusive: Counter[str] = Counter()
            for finding in findings_by_tool[tool]:
                group = tools_by_finding[(finding.repo, finding.fingerprint)]
                if group == {tool}:
                    exclusive[finding.rule or "<no rule>"] += 1
            tool_rule_counts[tool] = exclusive
        tool_only_by_rule[repo] = tool_rule_counts

        repo_candidates: list[TriageCandidate] = []
        for tool in TOOLS:
            for finding in findings_by_tool[tool]:
                group = frozenset(tools_by_finding[(finding.repo, finding.fingerprint)])
                if len(group) != 1:
                    continue
                repo_candidates.append(
                    TriageCandidate(
                        fingerprint12=finding.fingerprint[:12],
                        tool=tool,
                        rule=finding.rule,
                        repo=finding.repo,
                        file=finding.file,
                        line=finding.line,
                        venn_group=_venn_group_name(group),
                    )
                )

        nearby_counts[repo] = {}
        for tool in TOOLS:
            other_findings = [
                finding
                for other_tool in TOOLS
                if other_tool != tool
                for finding in findings_by_tool[other_tool]
            ]
            near = 0
            not_near = 0
            for candidate in (item for item in repo_candidates if item.tool == tool):
                has_nearby = candidate.line is not None and any(
                    finding.repo == candidate.repo
                    and finding.file == candidate.file
                    and finding.line is not None
                    and abs(finding.line - candidate.line) <= 1
                    for finding in other_findings
                )
                if has_nearby:
                    near += 1
                else:
                    not_near += 1
            nearby_counts[repo][tool] = (near, not_near)
        candidates.extend(repo_candidates)

    total_venn_observed = venn_counts(all_findings_by_tool)
    venn_total = {
        group: total_venn_observed.get(group, 0) for group in VENN_GROUPS
    }
    total_location_venn_observed = location_venn_counts(all_findings_by_tool)
    location_venn_total = {
        group: total_location_venn_observed.get(group, 0) for group in VENN_GROUPS
    }
    return PublicAnalysis(
        finding_counts=finding_counts,
        venn_by_repo=venn_by_repo,
        venn_total=venn_total,
        location_venn_by_repo=location_venn_by_repo,
        location_venn_total=location_venn_total,
        leaklens_only_by_rule=leaklens_only_by_rule,
        tool_only_by_rule=tool_only_by_rule,
        nearby_counts=nearby_counts,
        candidates=sorted(
            candidates,
            key=lambda item: (
                item.repo,
                item.tool,
                item.file,
                item.line if item.line is not None else -1,
                item.rule or "",
                item.fingerprint12,
            ),
        ),
    )


def _load_synthetic_summaries(output_dir: Path) -> list[dict[str, Any]]:
    root = Path(output_dir)
    summaries_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    summary_paths = list(root.glob("*-summary.json"))
    for directory in root.iterdir():
        if directory.is_dir() and directory.name.startswith("synthetic-smoke"):
            summary_paths.extend(directory.glob("*-summary.json"))
    summary_paths.sort(key=lambda path: (len(path.relative_to(root).parts), str(path)))
    for path in summary_paths:
        summary = _read_json(path)
        if (
            not isinstance(summary, Mapping)
            or summary.get("tool") not in TOOLS
            or not isinstance(summary.get("repo"), str)
        ):
            raise ValueError(f"{path} is missing synthetic summary identifiers")
        key = (summary["repo"], summary["tool"])
        summaries_by_key.setdefault(key, dict(summary))
    return [summaries_by_key[key] for key in sorted(summaries_by_key)]


def _load_performance_summaries(output_dir: Path) -> list[dict[str, Any]]:
    root = Path(output_dir)
    summaries = {
        (summary["repo"], summary["tool"]): summary
        for summary in _load_synthetic_summaries(root)
    }
    for repo_dir in sorted(root.iterdir()):
        if (
            not repo_dir.is_dir()
            or repo_dir.name == "repos"
            or repo_dir.name.startswith("synthetic-smoke")
        ):
            continue
        for tool in TOOLS:
            path = repo_dir / f"{tool}-summary.json"
            if not path.is_file():
                continue
            summary = _read_json(path)
            if (
                not isinstance(summary, Mapping)
                or summary.get("repo") != repo_dir.name
                or summary.get("tool") != tool
            ):
                raise ValueError(f"{path} is missing performance summary identifiers")
            summaries[(repo_dir.name, tool)] = dict(summary)
    return [summaries[key] for key in sorted(summaries)]


def write_triage_candidates(path: Path, candidates: Sequence[TriageCandidate]) -> None:
    """Write exclusive finding metadata, keeping only the first 12 fingerprint characters."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=TRIAGE_CANDIDATE_COLUMNS)
        writer.writeheader()
        for candidate in candidates:
            writer.writerow(
                {
                    "fingerprint12": candidate.fingerprint12,
                    "tool": candidate.tool,
                    "rule": candidate.rule or "",
                    "repo": candidate.repo,
                    "file": candidate.file,
                    "line": "" if candidate.line is None else candidate.line,
                    "venn_group": candidate.venn_group,
                }
            )


def write_triage_skeleton(path: Path, candidates: Sequence[TriageCandidate]) -> None:
    """Merge candidates while preserving all existing triage decisions."""
    existing: dict[tuple[str, str], dict[str, str]] = {}
    if path.exists():
        with path.open("r", encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source)
            if tuple(reader.fieldnames or ()) != TRIAGE_COLUMNS:
                raise ValueError(f"{path} must have columns: {', '.join(TRIAGE_COLUMNS)}")
            for row in reader:
                key = (row["tool"], row["fingerprint12"])
                decision = {
                    "rule": row["rule"] or "",
                    "verdict": row["verdict"] or "",
                    "reason": row["reason"] or "",
                }
                previous = existing.get(key)
                if previous is None:
                    existing[key] = decision
                    continue
                for field in ("verdict", "reason"):
                    if (
                        previous[field]
                        and decision[field]
                        and previous[field] != decision[field]
                    ):
                        raise ValueError(
                            f"{path} has conflicting {field} values for one triage key"
                        )
                    previous[field] = previous[field] or decision[field]
                previous["rule"] = min(previous["rule"], decision["rule"])

    candidate_rules: dict[tuple[str, str], str] = {}
    for candidate in candidates:
        key = (candidate.tool, candidate.fingerprint12)
        rule = candidate.rule or ""
        candidate_rules[key] = min(candidate_rules.get(key, rule), rule)

    for key, rule in candidate_rules.items():
        if key in existing:
            existing[key]["rule"] = rule
        else:
            existing[key] = {"rule": rule, "verdict": "", "reason": ""}

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=TRIAGE_COLUMNS)
        writer.writeheader()
        for key, decision in sorted(existing.items()):
            writer.writerow(
                {
                    "fingerprint12": key[1],
                    "tool": key[0],
                    "rule": decision["rule"],
                    "verdict": decision["verdict"],
                    "reason": decision["reason"],
                }
            )


def _print_analysis(
    analysis: PublicAnalysis,
    synthetic: Sequence[Mapping[str, Any]],
    performance: Sequence[Mapping[str, Any]],
    skipped_provider_rules: Sequence[str],
) -> None:
    print("PUBLIC FINDINGS (findings / unique)")
    for repo, tool_counts in analysis.finding_counts.items():
        for tool in TOOLS:
            findings, unique = tool_counts[tool]
            print(f"{repo} | {TOOL_LABELS[tool]} | {findings} / {unique}")

    print("\nSTRICT FINGERPRINT VENN")
    for repo, counts in analysis.venn_by_repo.items():
        print(repo)
        for group in VENN_GROUPS:
            print(f"  {_venn_group_name(group)}: {counts[group]}")
    print("Total")
    for group in VENN_GROUPS:
        print(f"  {_venn_group_name(group)}: {analysis.venn_total[group]}")

    print("\nLOCATION-LEVEL VENN (same repo/file, cross-tool lines within +/-1)")
    for repo, counts in analysis.location_venn_by_repo.items():
        print(repo)
        for group in VENN_GROUPS:
            print(f"  {_venn_group_name(group)}: {counts[group]}")
    print("Total")
    for group in VENN_GROUPS:
        print(f"  {_venn_group_name(group)}: {analysis.location_venn_total[group]}")

    print("\nLEAKLENS-ONLY FINDINGS BY RULE")
    for repo, counts in analysis.leaklens_only_by_rule.items():
        if not counts:
            print(f"{repo} | no exclusive findings")
        for rule, count in sorted(counts.items()):
            print(f"{repo} | {rule} | {count}")
    total_rules: Counter[str] = Counter()
    for counts in analysis.leaklens_only_by_rule.values():
        total_rules.update(counts)
    for rule, count in sorted(total_rules.items()):
        print(f"Total | {rule} | {count}")

    print("\nTOOL-ONLY FINDINGS BY RULE")
    for repo, tools in analysis.tool_only_by_rule.items():
        for tool in ("gitleaks", "trufflehog"):
            counts = tools[tool]
            if not counts:
                print(f"{repo} | {TOOL_LABELS[tool]} | no exclusive findings")
            for rule, count in sorted(counts.items()):
                print(f"{repo} | {TOOL_LABELS[tool]} | {rule} | {count}")

    print("\nTOOL-ONLY ITEMS WITH ANOTHER TOOL IN SAME FILE WITHIN +/-1 LINE")
    totals: dict[str, list[int]] = {tool: [0, 0] for tool in TOOLS}
    for repo, tool_counts in analysis.nearby_counts.items():
        for tool in TOOLS:
            near, not_near = tool_counts[tool]
            totals[tool][0] += near
            totals[tool][1] += not_near
            print(
                f"{repo} | {TOOL_LABELS[tool]} | nearby {near} | "
                f"no nearby match {not_near}"
            )
    for tool in TOOLS:
        print(
            f"Total | {TOOL_LABELS[tool]} | nearby {totals[tool][0]} | "
            f"no nearby match {totals[tool][1]}"
        )

    print("\nPERFORMANCE")
    print(
        "repo | tool | seconds | seconds_excluding_startup | "
        "peak memory MB | findings | peak memory method | samples | commit_count | "
        "findings_per_1k_commits | seconds_per_1k_commits | status | error_reason"
    )
    for summary in performance:
        peak_memory = summary.get("peak_memory_bytes")
        if isinstance(peak_memory, (int, float)):
            peak_text = f"{peak_memory / 1_000_000:.2f}"
        else:
            reason = (
                summary.get("peak_memory_reason")
                or summary.get("skipped_reason")
                or "not recorded"
            )
            peak_text = f"null ({reason})"
        seconds = summary.get("seconds")
        excluding_startup = summary.get("seconds_excluding_startup")
        seconds_text = f"{seconds:.3f}" if isinstance(seconds, (int, float)) else "null"
        excluding_text = (
            f"{excluding_startup:.3f}"
            if isinstance(excluding_startup, (int, float))
            else "null"
        )
        finding_count = summary.get("finding_count")
        commit_count = summary.get("commit_count")
        rates = (
            performance_metrics(finding_count, commit_count, seconds)
            if summary.get("status", "completed") == "completed"
            and isinstance(finding_count, int)
            and isinstance(commit_count, int)
            and isinstance(seconds, (int, float))
            else None
        )
        rate_findings = (
            f"{rates['findings_per_1k_commits']:.2f}" if rates is not None else "null"
        )
        rate_seconds = (
            f"{rates['seconds_per_1k_commits']:.3f}" if rates is not None else "null"
        )
        print(
            f"{summary['repo']} | {TOOL_LABELS[summary['tool']]} | "
            f"{seconds_text} | {excluding_text} | {peak_text} | "
            f"{finding_count if finding_count is not None else 'null'} | "
            f"{summary.get('peak_memory_method') or 'null'} | "
            f"{summary.get('peak_memory_samples', 'null')} | "
            f"{commit_count if commit_count is not None else 'null'} | "
            f"{rate_findings} | {rate_seconds} | "
            f"{summary.get('status', 'unknown')} | "
            f"{summary.get('error_reason') or 'null'}"
        )

    if synthetic:
        print("\nSYNTHETIC GROUND-TRUTH METRICS")
        print("repo | tool | status | TP | FP | FN | precision | recall | F1")
        for summary in synthetic:
            if not all(
                isinstance(summary.get(key), (int, float))
                for key in ("tp", "fp", "fn", "precision", "recall", "f1")
            ):
                print(
                    f"{summary['repo']} | {TOOL_LABELS[summary['tool']]} | "
                    f"{summary.get('status', 'unknown')} | — | — | — | — | — | —"
                )
                continue
            print(
                f"{summary['repo']} | {TOOL_LABELS[summary['tool']]} | "
                f"{summary.get('status', 'unknown')} | "
                f"{int(summary['tp'])} | {int(summary['fp'])} | {int(summary['fn'])} | "
                f"{summary['precision']:.3f} | {summary['recall']:.3f} | "
                f"{summary['f1']:.3f}"
            )

    history_summaries = [summary for summary in synthetic if summary.get("repo") == "history"]
    if history_summaries:
        print("\nSYNTHETIC RECALL BY EXPOSURE (history: found/total)")
        print("tool | active | archived | branch_only")
        for summary in history_summaries:
            recalls = summary.get("recall_by_exposure")
            cells: list[str] = []
            for exposure in ("active", "archived", "branch_only"):
                item = recalls.get(exposure) if isinstance(recalls, Mapping) else None
                if (
                    isinstance(item, Mapping)
                    and isinstance(item.get("found"), int)
                    and isinstance(item.get("total"), int)
                ):
                    cells.append(f"{item['found']}/{item['total']}")
                else:
                    cells.append("null")
            print(f"{TOOL_LABELS[summary['tool']]} | " + " | ".join(cells))

    print("\nSYNTHETIC FALSE NEGATIVES (rule id | file path)")
    for summary in synthetic:
        repo = summary["repo"]
        tool = TOOL_LABELS[summary["tool"]]
        if summary.get("status") == "skipped":
            print(f"{repo} | {tool} | not run (skipped)")
            continue
        false_negatives = summary.get("false_negatives")
        if not isinstance(false_negatives, list):
            print(f"{repo} | {tool} | details not saved")
        elif not false_negatives:
            print(f"{repo} | {tool} | none")
        else:
            for item in false_negatives:
                if (
                    not isinstance(item, Mapping)
                    or not isinstance(item.get("rule"), str)
                    or not isinstance(item.get("file"), str)
                ):
                    raise ValueError("synthetic false-negative metadata is invalid")
                print(f"{repo} | {tool} | {item['rule']} | {item['file']}")

    print("\nPROVIDER RULES SKIPPED (no fake generator)")
    print(", ".join(skipped_provider_rules) if skipped_provider_rules else "none")


def main(argv: Sequence[str] | None = None) -> int:
    """Aggregate saved benchmark results without scanning repositories."""
    parser = argparse.ArgumentParser(
        description="Aggregate saved normalized benchmark records and synthetic metrics."
    )
    parser.add_argument("output_dir", type=Path, help="benchmark output directory")
    parser.add_argument(
        "--triage-summary",
        action="store_true",
        help="print reviewed triage aggregates only, with Wilson precision intervals",
    )
    args = parser.parse_args(argv)
    run_id, timestamp = validate_run_provenance(args.output_dir)
    print(f"RUN | {run_id} | {timestamp}")
    reports = load_public_findings(args.output_dir)
    analysis = analyze_public_findings(reports)
    synthetic = _load_synthetic_summaries(args.output_dir)
    performance = _load_performance_summaries(args.output_dir)
    from benchmark.synthetic import provider_rules_without_fake_generators

    write_triage_candidates(args.output_dir / "triage_candidates.csv", analysis.candidates)
    triage_path = Path(__file__).with_name("triage.csv")
    write_triage_skeleton(triage_path, analysis.candidates)
    if args.triage_summary:
        _print_triage_summary(
            aggregate_triage_summary(
                args.output_dir / "triage_candidates.csv",
                triage_path,
            )
        )
    else:
        _print_analysis(
            analysis,
            synthetic,
            performance,
            provider_rules_without_fake_generators(),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
