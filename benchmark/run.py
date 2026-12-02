"""Run LeakLens and optional secret-scanning tools against benchmark repositories.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.corpus import Corpus, PublicRepo, load_corpus  # noqa: E402
from benchmark.metrics import (  # noqa: E402
    GroundTruthItem,
    MatchResult,
    NormalizedFinding,
    match_findings,
    performance_metrics,
    precision_recall_f1,
    recall_by_exposure,
)
from benchmark.synthetic import (  # noqa: E402
    generate_history,
    generate_noisy,
    generate_providers,
)
from leaklens.masking import fingerprint  # noqa: E402
from leaklens.scanner import ScanOptions, scan_target  # noqa: E402

CORPUS: Corpus = load_corpus()
GITLEAKS_IMAGE: str | None = CORPUS.tools["gitleaks"].image
TRUFFLEHOG_IMAGE: str | None = CORPUS.tools["trufflehog"].image
_DOCKER_TOOLS = {"gitleaks", "trufflehog"}
_PUBLIC_REPOS_DIR = ROOT / "benchmark" / "out" / "repos"
_SYNTHETIC_GENERATORS = (
    ("noisy", generate_noisy),
    ("history", generate_history),
    ("providers", generate_providers),
)
_SYNTHETIC_SEEDS = {entry.name: entry.seed for entry in CORPUS.synthetic}


@dataclass(frozen=True)
class ToolRun:
    """Sanitized findings and execution metadata for one tool and repository."""

    tool: str
    findings: list[NormalizedFinding]
    seconds: float = 0.0
    peak_memory_bytes: int | None = None
    commit_count: int = 0
    skipped_reason: str | None = None

    @property
    def skipped(self) -> bool:
        """Whether the tool was not run."""
        return self.skipped_reason is not None


def _decode_json(json_data: str | dict[str, Any] | list[Any]) -> Any:
    if isinstance(json_data, str):
        return json.loads(json_data)
    return json_data


def _line_number(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def normalize_leaklens(
    json_data: str | dict[str, Any], repo: str
) -> list[NormalizedFinding]:
    """Normalize a LeakLens report, retaining its already-computed fingerprint."""
    report = _decode_json(json_data)
    if not isinstance(report, Mapping) or not isinstance(report.get("findings"), list):
        raise ValueError("LeakLens report must contain a findings list")

    findings: list[NormalizedFinding] = []
    for record in report["findings"]:
        if not isinstance(record, Mapping):
            continue
        path = _text(record.get("file"))
        digest = _text(record.get("fingerprint"))
        if path is None or digest is None:
            continue
        findings.append(
            NormalizedFinding(
                tool="leaklens",
                repo=repo,
                file=path,
                line=_line_number(record.get("line")),
                rule=_text(record.get("rule_id")),
                fingerprint=digest,
            )
        )
    return findings


def normalize_gitleaks(
    json_data: str | dict[str, Any] | list[Any], repo: str
) -> list[NormalizedFinding]:
    """Normalize Gitleaks JSON, hashing each matched Secret before retaining metadata."""
    report = _decode_json(json_data)
    records = report.get("findings", [report]) if isinstance(report, Mapping) else report
    if not isinstance(records, list):
        raise ValueError("Gitleaks report must be a JSON list or contain a findings list")

    findings: list[NormalizedFinding] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        secret = _text(record.get("Secret"))
        path = _text(record.get("File"))
        if secret is None or path is None:
            continue
        digest = fingerprint(secret)
        del secret
        findings.append(
            NormalizedFinding(
                tool="gitleaks",
                repo=repo,
                file=path,
                line=_line_number(record.get("StartLine")),
                rule=_text(record.get("RuleID")),
                fingerprint=digest,
            )
        )
    return findings


def _mapping_field(
    value: Mapping[str, Any], lower_name: str, upper_name: str
) -> Any:
    result = value.get(lower_name)
    return result if result is not None else value.get(upper_name)


def normalize_trufflehog(ndjson_text: str, repo: str) -> list[NormalizedFinding]:
    """Normalize TruffleHog NDJSON and immediately fingerprint each Raw value."""
    findings: list[NormalizedFinding] = []
    for line in ndjson_text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, Mapping):
            continue
        raw_value = _text(record.get("Raw"))
        detector = _text(record.get("DetectorName"))
        source = record.get("SourceMetadata")
        if raw_value is None or detector is None or not isinstance(source, Mapping):
            continue
        data = source.get("Data")
        if not isinstance(data, Mapping):
            continue
        location: Mapping[str, Any] | None = None
        for source_name in ("Git", "Filesystem"):
            candidate = data.get(source_name)
            if isinstance(candidate, Mapping):
                location = candidate
                break
        if location is None:
            continue
        path = _text(_mapping_field(location, "file", "File"))
        if path is None:
            continue

        digest = fingerprint(raw_value)
        del raw_value
        findings.append(
            NormalizedFinding(
                tool="trufflehog",
                repo=repo,
                file=path,
                line=_line_number(_mapping_field(location, "line", "Line")),
                rule=detector,
                fingerprint=digest,
            )
        )
    return findings


class _PeakMemory:
    """Optionally sample this process's peak RSS using psutil."""

    def __init__(self) -> None:
        self.peak_bytes: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        try:
            import psutil
        except ImportError:
            self._process = None
        else:
            self._process = psutil.Process(os.getpid())

    def _sample(self) -> None:
        if self._process is not None:
            resident_bytes = self._process.memory_info().rss
            self.peak_bytes = max(self.peak_bytes or 0, resident_bytes)

    def __enter__(self) -> _PeakMemory:
        if self._process is not None:
            self._sample()
            self._thread = threading.Thread(target=self._sample_until_stopped, daemon=True)
            self._thread.start()
        return self

    def _sample_until_stopped(self) -> None:
        while not self._stop.is_set():
            self._sample()
            self._stop.wait(0.01)

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._sample()


def _commit_count(repo_path: Path) -> int:
    result = subprocess.run(
        ["git", "rev-list", "--all", "--count"],
        cwd=repo_path,
        capture_output=True,
        check=False,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(f"unable to count commits (git exit code {result.returncode})")
    return int(result.stdout.strip())


def run_leaklens(repo_path: Path) -> ToolRun:
    """Run LeakLens in-process without enabling any network-backed checks."""
    path = Path(repo_path).resolve()
    started = time.perf_counter()
    with _PeakMemory() as memory:
        result = scan_target(
            str(path),
            options=ScanOptions(repo_name=path.name),
        )
    seconds = time.perf_counter() - started
    findings = [
        NormalizedFinding(
            tool="leaklens",
            repo=finding.repo,
            file=finding.file,
            line=finding.line,
            rule=finding.rule_id,
            fingerprint=finding.fingerprint,
        )
        for finding in result.findings
    ]
    return ToolRun(
        tool="leaklens",
        findings=findings,
        seconds=seconds,
        peak_memory_bytes=memory.peak_bytes,
        commit_count=_commit_count(path),
    )


def _skip_docker_tool(tool: str, image: str | None) -> str | None:
    if shutil.which("docker") is None:
        reason = "Docker is unavailable."
    elif not image:
        reason = f"set tools.{tool}.image in benchmark/corpus.yaml to a pinned image before use."
    elif ("@" not in image and ":" not in image.rsplit("/", 1)[-1]) or image.endswith(
        ":latest"
    ):
        reason = "the Docker image must be pinned to an exact version or digest."
    else:
        return None
    message = f"{tool} skipped: {reason}"
    print(message)
    return message


def _docker_repo_mount(repo_path: Path) -> str:
    return f"{Path(repo_path).resolve()}:/repo:ro"


def run_gitleaks(repo_path: Path, timeout: float | None = None) -> ToolRun:
    """Run pinned Gitleaks in Docker, keeping its raw report in a temporary directory."""
    image = GITLEAKS_IMAGE
    reason = _skip_docker_tool("gitleaks", image)
    if reason is not None:
        return ToolRun(tool="gitleaks", findings=[], skipped_reason=reason)
    assert image is not None

    path = Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix="leaklens-gitleaks-") as temp_dir:
        report_path = Path(temp_dir) / "findings.json"
        command = [
            "docker",
            "run",
            "--rm",
            "-v",
            _docker_repo_mount(path),
            "-v",
            f"{temp_dir}:/reports",
            image,
            "git",
            "/repo",
            "--report-format",
            "json",
            "--report-path",
            "/reports/findings.json",
            "--exit-code",
            "0",
        ]
        started = time.perf_counter()
        try:
            with _PeakMemory() as memory:
                process = subprocess.run(
                    command,
                    capture_output=True,
                    check=False,
                    text=True,
                    timeout=timeout,
                )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Gitleaks Docker run timed out after {timeout} seconds") from exc
        seconds = time.perf_counter() - started
        if process.returncode:
            raise RuntimeError(
                f"Gitleaks Docker run failed (exit code {process.returncode})"
            )
        raw_report = report_path.read_text(encoding="utf-8") if report_path.exists() else "[]"
        findings = normalize_gitleaks(raw_report, path.name)

    return ToolRun(
        tool="gitleaks",
        findings=findings,
        seconds=seconds,
        peak_memory_bytes=memory.peak_bytes,
        commit_count=_commit_count(path),
    )


def run_trufflehog(repo_path: Path, timeout: float | None = None) -> ToolRun:
    """Run pinned TruffleHog in Docker, keeping its raw NDJSON in a temporary directory."""
    image = TRUFFLEHOG_IMAGE
    reason = _skip_docker_tool("trufflehog", image)
    if reason is not None:
        return ToolRun(tool="trufflehog", findings=[], skipped_reason=reason)
    assert image is not None

    path = Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix="leaklens-trufflehog-") as temp_dir:
        report_path = Path(temp_dir) / "findings.ndjson"
        command = [
            "docker",
            "run",
            "--rm",
            "-v",
            _docker_repo_mount(path),
            image,
            "git",
            "file:///repo",
            "--json",
            "--no-verification",
        ]
        started = time.perf_counter()
        try:
            with _PeakMemory() as memory, report_path.open("w", encoding="utf-8") as output:
                process = subprocess.run(
                    command,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    check=False,
                    text=True,
                    timeout=timeout,
                )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"TruffleHog Docker run timed out after {timeout} seconds") from exc
        seconds = time.perf_counter() - started
        if process.returncode:
            raise RuntimeError(
                f"TruffleHog Docker run failed (exit code {process.returncode})"
            )
        ndjson_text = report_path.read_text(encoding="utf-8")
        findings = normalize_trufflehog(ndjson_text, path.name)

    return ToolRun(
        tool="trufflehog",
        findings=findings,
        seconds=seconds,
        peak_memory_bytes=memory.peak_bytes,
        commit_count=_commit_count(path),
    )


def _run_tool(
    tool: str,
    repo_path: Path,
    timeout: float | None = None,
) -> ToolRun:
    if tool == "leaklens":
        return run_leaklens(repo_path)
    if tool == "gitleaks":
        return run_gitleaks(repo_path, timeout)
    if tool == "trufflehog":
        return run_trufflehog(repo_path, timeout)
    raise ValueError(f"unknown benchmark tool: {tool}")


def _run_git(args: list[str], context: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args],
        capture_output=True,
        check=False,
        text=True,
    )
    if result.returncode:
        detail = result.stderr.strip()
        raise RuntimeError(f"{context} failed (git exit code {result.returncode}): {detail}")
    return result


def _delete_other_refs(repo_path: Path) -> None:
    refs = _run_git(
        ["-C", str(repo_path), "for-each-ref", "--format=%(refname)"],
        "listing repository refs",
    )
    for ref in refs.stdout.splitlines():
        if ref != "refs/heads/bench":
            _run_git(["-C", str(repo_path), "update-ref", "-d", ref], "deleting repository ref")


def _safe_rmtree(path: Path) -> None:
    resolved_path = Path(path).resolve()
    allowed_root = _PUBLIC_REPOS_DIR.resolve()
    try:
        relative_path = resolved_path.relative_to(allowed_root)
    except ValueError as exc:
        raise ValueError(
            f"refusing to remove path outside benchmark/out/repos: {resolved_path}"
        ) from exc
    if not relative_path.parts:
        raise ValueError("refusing to remove benchmark/out/repos itself")
    shutil.rmtree(resolved_path)


def fetch_public_repo(entry: PublicRepo, dest: Path) -> Path:
    """Fetch a public repository at its pinned commit with only the `bench` branch."""
    destination = Path(dest).resolve()
    if destination.exists():
        if not destination.is_dir() or any(destination.iterdir()):
            raise FileExistsError(f"refusing to overwrite non-empty repository path: {destination}")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.mkdir()

    _run_git(["init", str(destination)], f"initializing {entry.name}")
    _run_git(
        ["-C", str(destination), "config", "core.longpaths", "true"],
        f"configuring long paths for {entry.name}",
    )
    _run_git(
        ["-C", str(destination), "remote", "add", "origin", entry.url],
        f"adding remote for {entry.name}",
    )
    fetch = subprocess.run(
        ["git", "-C", str(destination), "fetch", "origin", entry.sha],
        capture_output=True,
        check=False,
        text=True,
    )
    if fetch.returncode:
        print(
            f"{entry.name}: fetch-by-SHA was refused; retrying with a full clone "
            f"and pinned checkout."
        )
        _safe_rmtree(destination)
        clone = subprocess.run(
            ["git", "clone", "--no-checkout", entry.url, str(destination)],
            capture_output=True,
            check=False,
            text=True,
        )
        if clone.returncode:
            detail = clone.stderr.strip()
            raise RuntimeError(
                f"full clone failed for {entry.name} (git exit code {clone.returncode}): {detail}"
            )
        _run_git(
            ["-C", str(destination), "config", "core.longpaths", "true"],
            f"configuring long paths for {entry.name}",
        )
        _run_git(
            ["-C", str(destination), "checkout", "-B", "bench", entry.sha],
            f"checking out pinned commit for {entry.name}",
        )
        _delete_other_refs(destination)
    else:
        _run_git(
            ["-C", str(destination), "checkout", "-B", "bench", "FETCH_HEAD"],
            f"checking out fetched commit for {entry.name}",
        )

    head = _run_git(["-C", str(destination), "rev-parse", "HEAD"], f"verifying {entry.name}")
    if head.stdout.strip() != entry.sha:
        raise RuntimeError(
            f"{entry.name} checkout mismatch: expected {entry.sha}, got {head.stdout.strip()}"
        )
    shallow = _run_git(
        ["-C", str(destination), "rev-parse", "--is-shallow-repository"],
        f"checking history depth for {entry.name}",
    )
    if shallow.stdout.strip() != "false":
        raise RuntimeError(f"{entry.name} checkout is shallow; full history is required")
    return destination


def _write_run(
    output_dir: Path,
    repo_name: str,
    run: ToolRun,
    truth: list[GroundTruthItem],
) -> tuple[Path, Path, MatchResult | None]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{repo_name}-{run.tool}"
    findings_path = output_dir / f"{stem}-findings.json"
    summary_path = output_dir / f"{stem}-summary.json"
    findings_path.write_text(
        json.dumps([asdict(finding) for finding in run.findings], indent=2) + "\n",
        encoding="utf-8",
    )

    match = None if run.skipped else match_findings(truth, run.findings)
    summary: dict[str, Any] = {
        "repo": repo_name,
        "tool": run.tool,
        "status": "skipped" if run.skipped else "completed",
        "skipped_reason": run.skipped_reason,
        "finding_count": len(run.findings),
        "commit_count": run.commit_count,
        "seconds": run.seconds,
        "peak_memory_bytes": run.peak_memory_bytes,
    }
    if match is not None:
        precision, recall, f1 = precision_recall_f1(match.tp, match.fp, match.fn)
        summary.update(
            {
                "tp": match.tp,
                "fp": match.fp,
                "fn": match.fn,
                "fingerprint_tp": match.fingerprint_tp,
                "fallback_tp": match.fallback_tp,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "recall_by_exposure": {
                    exposure: {"found": counts[0], "total": counts[1]}
                    for exposure, counts in recall_by_exposure(truth, match).items()
                },
                "performance": performance_metrics(
                    len({finding.fingerprint for finding in run.findings}),
                    run.commit_count,
                    run.seconds,
                ),
            }
        )
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return findings_path, summary_path, match


def _write_public_run(output_dir: Path, run: ToolRun) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    findings_path = output_dir / f"{run.tool}.json"
    findings_path.write_text(
        json.dumps([asdict(finding) for finding in run.findings], indent=2) + "\n",
        encoding="utf-8",
    )
    summary_path = output_dir / f"{run.tool}-summary.json"
    summary = {
        "tool": run.tool,
        "repo": run.findings[0].repo if run.findings else output_dir.name,
        "status": "skipped" if run.skipped else "completed",
        "skipped_reason": run.skipped_reason,
        "finding_count": len(run.findings),
        "seconds": run.seconds,
        "peak_memory_bytes": run.peak_memory_bytes,
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return findings_path, summary_path


def _parse_tools(value: str) -> list[str]:
    tools = [tool.strip().lower() for tool in value.split(",") if tool.strip()]
    unknown = sorted(set(tools) - {"leaklens", *_DOCKER_TOOLS})
    if not tools or unknown:
        raise argparse.ArgumentTypeError(
            "tools must be a comma-separated list of leaklens, gitleaks, and trufflehog"
        )
    return list(dict.fromkeys(tools))


def _parse_repos(value: str) -> list[str]:
    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names or len(names) != len(set(names)):
        raise argparse.ArgumentTypeError("repos must be a non-empty, duplicate-free name list")
    return names


def _parse_timeout(value: str) -> tuple[str, float]:
    tool, separator, raw_seconds = value.partition("=")
    if not separator or tool not in _DOCKER_TOOLS:
        raise argparse.ArgumentTypeError(
            "timeout must use TOOL=SECONDS for gitleaks or trufflehog"
        )
    try:
        seconds = float(raw_seconds)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout seconds must be a positive number") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout seconds must be a positive number")
    return tool, seconds


def _print_metrics(rows: list[tuple[str, str, ToolRun, MatchResult | None]]) -> None:
    print(f"{'repo':<12} {'tool':<12} {'precision':>10} {'recall':>10} {'F1':>10}")
    for repo_name, tool, _run, match in rows:
        if match is None:
            print(f"{repo_name:<12} {tool:<12} {'skipped':>10} {'-':>10} {'-':>10}")
            continue
        precision, recall, f1 = precision_recall_f1(match.tp, match.fp, match.fn)
        print(
            f"{repo_name:<12} {tool:<12} "
            f"{precision:>10.3f} {recall:>10.3f} {f1:>10.3f}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Run synthetic or public repository benchmark scans."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--synthetic-only",
        action="store_true",
        help="run the noisy, history, and provider synthetic repositories",
    )
    modes.add_argument(
        "--public-only",
        action="store_true",
        help="run configured public repositories at their pinned commits",
    )
    parser.add_argument(
        "--repos",
        type=_parse_repos,
        help="comma-separated public repository names (requires --public-only)",
    )
    parser.add_argument(
        "--tools",
        type=_parse_tools,
        default=_parse_tools("leaklens,gitleaks,trufflehog"),
        help="comma-separated tools to run",
    )
    parser.add_argument(
        "--timeout",
        action="append",
        type=_parse_timeout,
        default=[],
        metavar="TOOL=SECONDS",
        help="per-tool timeout; repeat for gitleaks and trufflehog",
    )
    parser.add_argument("--out", type=Path, default=Path("benchmark/out"))
    args = parser.parse_args(argv)
    if not args.synthetic_only and not args.public_only:
        parser.error("select either --synthetic-only or --public-only")
    if args.repos and not args.public_only:
        parser.error("--repos requires --public-only")
    timeout_names = [tool for tool, _ in args.timeout]
    if len(timeout_names) != len(set(timeout_names)):
        parser.error("specify each tool timeout at most once")
    timeouts = dict(args.timeout)

    output_dir = args.out.resolve()
    if args.synthetic_only:
        rows: list[tuple[str, str, ToolRun, MatchResult | None]] = []
        with tempfile.TemporaryDirectory(prefix="leaklens-benchmark-") as temp_dir:
            root = Path(temp_dir)
            for repo_name, generator in _SYNTHETIC_GENERATORS:
                repo_path = root / repo_name
                truth = generator(repo_path, seed=_SYNTHETIC_SEEDS[repo_name])
                for tool in args.tools:
                    run = _run_tool(tool, repo_path, timeouts.get(tool))
                    _, _, match = _write_run(output_dir, repo_name, run, truth)
                    rows.append((repo_name, tool, run, match))
        _print_metrics(rows)
        return 0

    selected_names = set(args.repos or ())
    available = {entry.name: entry for entry in CORPUS.public}
    unknown = selected_names - available.keys()
    if unknown:
        parser.error(f"unknown public repository name(s): {', '.join(sorted(unknown))}")
    selected_repos = [
        entry for entry in CORPUS.public if not selected_names or entry.name in selected_names
    ]
    for entry in selected_repos:
        repo_path = _PUBLIC_REPOS_DIR / entry.name
        if repo_path.exists():
            if repo_path.is_symlink() or not repo_path.is_dir():
                raise RuntimeError(f"refusing to replace unsafe repository path: {repo_path}")
            _safe_rmtree(repo_path)
        fetch_public_repo(entry, repo_path)
        for tool in args.tools:
            run = _run_tool(tool, repo_path, timeouts.get(tool))
            _write_public_run(output_dir / entry.name, run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
