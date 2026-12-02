"""Run LeakLens and optional secret-scanning tools against benchmark repositories.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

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
    demo_ground_truth,
    generate_history,
    generate_noisy,
    generate_providers,
)
from leaklens import __version__ as LEAKLENS_VERSION  # noqa: E402
from leaklens.masking import fingerprint  # noqa: E402

CORPUS: Corpus = load_corpus()
GITLEAKS_IMAGE: str | None = CORPUS.tools["gitleaks"].image
TRUFFLEHOG_IMAGE: str | None = CORPUS.tools["trufflehog"].image
_DOCKER_TOOLS = {"gitleaks", "trufflehog"}
_PUBLIC_REPOS_DIR = ROOT / "benchmark" / "out" / "repos"


def _generate_demo(destination: Path, seed: int) -> list[GroundTruthItem]:
    del seed
    return demo_ground_truth(destination)


_SYNTHETIC_GENERATORS = (
    ("noisy", generate_noisy),
    ("history", generate_history),
    ("providers", generate_providers),
    ("demo", _generate_demo),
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
    error_reason: str | None = None
    peak_memory_reason: str | None = None
    peak_memory_method: str | None = None
    peak_memory_samples: int = 0
    seconds_excluding_startup: float | None = None
    container_startup_baseline_seconds: float | None = None
    container_startup_baseline_samples: tuple[float, ...] = ()
    container_startup_baseline_reason: str | None = None

    @property
    def skipped(self) -> bool:
        """Whether the tool was not run."""
        return self.skipped_reason is not None


@dataclass(frozen=True)
class StartupBaseline:
    """Container startup timings and any reason a median could not be measured."""

    samples_seconds: tuple[float, ...]
    median_seconds: float | None
    reason: str | None = None


@dataclass(frozen=True)
class _DockerExecution:
    returncode: int
    seconds: float
    peak_memory_bytes: int | None
    peak_memory_reason: str | None
    peak_memory_method: str
    peak_memory_samples: int
    stderr: str


def _decode_json(json_data: str | dict[str, Any] | list[Any]) -> Any:
    if isinstance(json_data, str):
        return json.loads(json_data)
    return json_data


def _process_output(value: str | bytes | None) -> str:
    """Normalize subprocess output without relying on the Windows console encoding."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else ""


def _run_timestamp() -> str:
    """Return a sortable UTC timestamp for benchmark result provenance."""
    return datetime.now(UTC).isoformat(timespec="seconds")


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


class _PeakWorkingSet:
    """Sample the combined RSS of a LeakLens process and its recursive children."""

    def __init__(self, process_id: int) -> None:
        self.peak_bytes: int | None = None
        self.reason: str | None = None
        self.method = "psutil_process_tree_rss"
        self.samples = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._psutil: Any | None = None
        self._root: Any | None = None
        self._processes: dict[tuple[int, float], Any] = {}
        try:
            import psutil
        except ImportError:
            self.reason = "psutil is unavailable; install the benchmark optional extra"
        else:
            self._psutil = psutil
            try:
                self._root = psutil.Process(process_id)
            except psutil.Error as exc:
                self.reason = f"psutil could not open the LeakLens process ({type(exc).__name__})"

    def _sample(self) -> None:
        if self._root is None or self._psutil is None or self.reason is not None:
            return
        try:
            discovered: dict[tuple[int, float], Any] = {}
            ancestors = [self._root, *self._processes.values()]
            for ancestor in ancestors:
                try:
                    descendants = ancestor.children(recursive=True)
                except self._psutil.NoSuchProcess:
                    continue
                for process in [ancestor, *descendants]:
                    try:
                        identity = (process.pid, process.create_time())
                    except self._psutil.NoSuchProcess:
                        continue
                    discovered[identity] = process
            self._processes.update(discovered)

            total_rss = 0
            readable_processes = 0
            for process in self._processes.values():
                try:
                    total_rss += process.memory_info().rss
                except self._psutil.NoSuchProcess:
                    continue
                readable_processes += 1
            if readable_processes:
                self.samples += 1
                self.peak_bytes = max(self.peak_bytes or 0, total_rss)
        except self._psutil.Error as exc:
            self.reason = (
                "psutil could not sample the LeakLens process tree "
                f"({type(exc).__name__})"
            )

    def __enter__(self) -> _PeakWorkingSet:
        self._sample()
        if self._root is not None and self.reason is None:
            self._thread = threading.Thread(target=self._sample_until_stopped, daemon=True)
            self._thread.start()
        return self

    def _sample_until_stopped(self) -> None:
        while not self._stop.is_set() and self.reason is None:
            self._sample()
            self._stop.wait(0.02)

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._sample()
        if self.peak_bytes is None and self.reason is None:
            self.reason = "psutil did not capture a process-tree RSS sample"
        if self.reason is not None:
            self.peak_bytes = None


_DOCKER_MEMORY_PATTERN = re.compile(r"^\s*([\d.]+)\s*([A-Za-z]+)\s*$")


def _parse_docker_memory_usage(value: str) -> int:
    """Convert the usage half of Docker's MemUsage field to bytes."""
    usage = value.split("/", 1)[0].strip()
    match = _DOCKER_MEMORY_PATTERN.fullmatch(usage)
    if match is None:
        raise ValueError("docker stats returned an unparsable MemUsage value")
    amount = float(match.group(1))
    unit = match.group(2).casefold()
    factors = {
        "b": 1,
        "kb": 1000,
        "mb": 1000**2,
        "gb": 1000**3,
        "tb": 1000**4,
        "kib": 1024,
        "mib": 1024**2,
        "gib": 1024**3,
        "tib": 1024**4,
    }
    if unit not in factors:
        raise ValueError("docker stats returned an unsupported MemUsage unit")
    return int(amount * factors[unit])


def _docker_container_missing(stderr: str) -> bool:
    lowered = stderr.casefold()
    return (
        "no such container" in lowered
        or "no such object" in lowered
        or "is not running" in lowered
        or "not running" in lowered
    )


class _DockerPeakMemory:
    """Poll Docker's named-container memory usage until its run exits."""

    def __init__(self, container_name: str) -> None:
        self.minimum_samples = 2
        self.container_name = container_name
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._samples: list[int] = []
        self._errors: list[str] = []
        self._last_startup_error: str | None = None
        self.method = "docker_stats_polling"

    @property
    def samples(self) -> int:
        """Number of successful Docker memory samples."""
        return len(self._samples)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._poll, daemon=True)
        self._thread.start()

    def _poll(self) -> None:
        while not self._stop.is_set():
            try:
                result = subprocess.run(
                    [
                        "docker",
                        "stats",
                        "--no-stream",
                        "--format",
                        "{{.MemUsage}}",
                        self.container_name,
                    ],
                    capture_output=True,
                    check=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                if self._stop.is_set():
                    return
                if self._samples:
                    self._errors.append("docker stats polling timed out")
            except OSError as exc:
                if self._stop.is_set():
                    return
                self._last_startup_error = (
                    f"docker stats could not be run ({type(exc).__name__})"
                )
                if self._samples:
                    self._errors.append(self._last_startup_error)
            else:
                if self._stop.is_set():
                    return
                if result.returncode:
                    stderr = _process_output(result.stderr)
                    if self._samples and _docker_container_missing(stderr):
                        return
                    self._last_startup_error = (
                        f"docker stats exited with code {result.returncode}"
                    )
                    if self._samples:
                        self._errors.append(self._last_startup_error)
                else:
                    try:
                        self._samples.append(
                            _parse_docker_memory_usage(_process_output(result.stdout))
                        )
                    except ValueError as exc:
                        self._last_startup_error = str(exc)
                        if self._samples:
                            self._errors.append(self._last_startup_error)

            # Very short containers may be undersampled before the first stats poll.
            if self._stop.wait(0.2):
                return

    def stop(self) -> tuple[int | None, str | None]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=6)
            if self._thread.is_alive():
                return None, "docker stats sampler did not stop within 6 seconds"
        if self._errors:
            return None, self._errors[0]
        if not self._samples:
            reason = self._last_startup_error or (
                "no docker stats sample was captured; the container may have exited too quickly"
            )
            return None, reason
        if len(self._samples) < self.minimum_samples:
            return (
                None,
                f"captured {len(self._samples)} Docker stats sample(s); "
                f"at least {self.minimum_samples} are required",
            )
        return max(self._samples), None


def _measure_container_startup_baseline(
    tool: str,
    image: str,
    timeout: float | None = None,
) -> StartupBaseline:
    """Measure Docker startup with three version-only runs and take their median."""
    version_args = ["version"] if tool == "gitleaks" else ["--version"]
    samples: list[float] = []
    for attempt in range(1, 4):
        started = time.perf_counter()
        try:
            process = subprocess.run(
                ["docker", "run", "--rm", image, *version_args],
                capture_output=True,
                check=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return StartupBaseline(
                tuple(samples),
                None,
                f"version run {attempt}/3 timed out after {timeout} seconds",
            )
        except OSError as exc:
            return StartupBaseline(
                tuple(samples),
                None,
                f"unable to run Docker version check ({type(exc).__name__})",
            )
        seconds = time.perf_counter() - started
        if process.returncode:
            return StartupBaseline(
                tuple(samples),
                None,
                f"version run {attempt}/3 exited with code {process.returncode}",
            )
        samples.append(seconds)
    return StartupBaseline(tuple(samples), statistics.median(samples))


def _commit_count(repo_path: Path) -> int:
    result = subprocess.run(
        ["git", "rev-list", "--all", "--count"],
        cwd=repo_path,
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode:
        raise RuntimeError(f"unable to count commits (git exit code {result.returncode})")
    return int(result.stdout.strip())


def run_leaklens(repo_path: Path) -> ToolRun:
    """Run the LeakLens CLI in a child process for comparable peak-memory capture."""
    path = Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix="leaklens-cli-") as temp_dir:
        command = [
            sys.executable,
            "-c",
            "from leaklens.cli import app; app()",
            "scan",
            str(path),
            "--format",
            "json",
            "--out",
            temp_dir,
            "--fail-on",
            "none",
            "--quiet",
        ]
        started = time.perf_counter()
        try:
            process = subprocess.Popen(
                command,
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError as exc:
            raise RuntimeError(
                f"unable to start LeakLens CLI subprocess ({type(exc).__name__})"
            ) from exc
        with _PeakWorkingSet(process.pid) as memory:
            _stdout, _stderr = process.communicate()
        seconds = time.perf_counter() - started
        if process.returncode:
            raise RuntimeError(f"LeakLens CLI subprocess failed (exit code {process.returncode})")
        reports = list(Path(temp_dir).glob("*.json"))
        if len(reports) != 1:
            raise RuntimeError(f"expected one LeakLens JSON report, found {len(reports)}")
        findings = normalize_leaklens(reports[0].read_text(encoding="utf-8"), path.name)

    return ToolRun(
        tool="leaklens",
        findings=findings,
        seconds=seconds,
        peak_memory_bytes=memory.peak_bytes,
        commit_count=_commit_count(path),
        peak_memory_reason=memory.reason,
        peak_memory_method=memory.method,
        peak_memory_samples=memory.samples,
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


def _run_named_docker(
    command: list[str],
    container_name: str,
    tool: str,
    timeout: float | None,
    stdout_file: Any | None = None,
) -> _DockerExecution:
    """Run a detached named container and sample memory before it exits."""
    monitor = _DockerPeakMemory(container_name)
    started = time.perf_counter()
    if len(command) < 4 or command[:3] != ["docker", "run", "--rm"]:
        raise ValueError("benchmark Docker commands must start with docker run --rm")
    detached_command = [*command[:2], "-d", *command[3:]]
    process = subprocess.Popen(
        detached_command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        _launch_stdout, launch_stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        try:
            try:
                subprocess.run(
                    ["docker", "stop", "--time", "2", container_name],
                    capture_output=True,
                    check=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
            except (OSError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["docker", "kill", container_name],
                        capture_output=True,
                        check=False,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    process.kill()
        finally:
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
        raise RuntimeError(f"{tool} Docker startup timed out after {timeout} seconds") from exc

    if process.returncode:
        return _DockerExecution(
            returncode=process.returncode,
            seconds=time.perf_counter() - started,
            peak_memory_bytes=None,
            peak_memory_reason=f"docker run -d exited with code {process.returncode}",
            peak_memory_method=monitor.method,
            peak_memory_samples=0,
            stderr=_process_output(launch_stderr),
        )
    # Start polling as soon as Docker returns the detached container ID.
    monitor.start()
    remaining = None if timeout is None else max(
        0.001, timeout - (time.perf_counter() - started)
    )
    timed_out = False
    try:
        wait_result = subprocess.run(
            ["docker", "wait", container_name],
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=remaining,
        )
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            stopped = subprocess.run(
                ["docker", "stop", "--time", "2", container_name],
                capture_output=True,
                check=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            stopped = subprocess.CompletedProcess([], 1, "", "")
        if stopped.returncode:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(
                    ["docker", "kill", container_name],
                    capture_output=True,
                    check=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
        try:
            wait_result = subprocess.run(
                ["docker", "wait", container_name],
                capture_output=True,
                check=False,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            monitor.stop()
            raise RuntimeError(f"unable to stop timed-out {tool} container") from exc

    peak_memory_bytes, peak_memory_reason = monitor.stop()
    logs = subprocess.run(
        ["docker", "logs", container_name],
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    logs_stdout = _process_output(logs.stdout)
    logs_stderr = _process_output(logs.stderr)
    launch_stderr_text = _process_output(launch_stderr)
    if logs.returncode:
        log_error = logs_stderr.strip() or f"docker logs exited with code {logs.returncode}"
        tool_stderr = "\n".join(
            part for part in (launch_stderr_text, log_error) if part
        )
    else:
        tool_stderr = "\n".join(
            part for part in (launch_stderr_text, logs_stderr) if part
        )
        if stdout_file is not None:
            stdout_file.write(logs_stdout)

    removal = subprocess.run(
        ["docker", "rm", "-f", container_name],
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    if removal.returncode and not _docker_container_missing(
        _process_output(removal.stderr)
    ):
        raise RuntimeError(
            f"unable to remove {tool} container (docker rm exit code {removal.returncode})"
        )
    if timed_out:
        raise RuntimeError(f"{tool} Docker run timed out after {timeout} seconds")
    if wait_result.returncode:
        raise RuntimeError(
            f"docker wait failed for {tool} (exit code {wait_result.returncode})"
        )
    if logs.returncode:
        raise RuntimeError(f"docker logs failed for {tool} (exit code {logs.returncode})")
    try:
        tool_returncode = int(_process_output(wait_result.stdout).strip())
    except ValueError as exc:
        raise RuntimeError(f"docker wait returned an invalid exit code for {tool}") from exc

    return _DockerExecution(
        returncode=tool_returncode,
        seconds=time.perf_counter() - started,
        peak_memory_bytes=peak_memory_bytes,
        peak_memory_reason=peak_memory_reason,
        peak_memory_method=monitor.method,
        peak_memory_samples=monitor.samples,
        stderr=tool_stderr,
    )


def _docker_tool_run(
    tool: str,
    image: str,
    repo_path: Path,
    timeout: float | None,
    startup_baseline: StartupBaseline | None,
) -> ToolRun:
    path = Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix=f"leaklens-{tool}-") as temp_dir:
        report_path = Path(temp_dir) / (
            "findings.json" if tool == "gitleaks" else "findings.ndjson"
        )
        total_seconds = 0.0
        execution: _DockerExecution | None = None
        attempts = 0
        for attempt in range(2):
            container_name = f"leaklens-benchmark-{tool}-{uuid4().hex[:12]}"
            command = ["docker", "run", "--rm", "--name", container_name]
            if attempt:
                command.extend(
                    [
                        "-e",
                        "GIT_CONFIG_COUNT=1",
                        "-e",
                        "GIT_CONFIG_KEY_0=safe.directory",
                        "-e",
                        "GIT_CONFIG_VALUE_0=/repo",
                    ]
                )
            command.extend(["-v", _docker_repo_mount(path)])
            if tool == "gitleaks":
                command.extend(
                    [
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
                )
                current_execution = _run_named_docker(
                    command,
                    container_name,
                    tool,
                    timeout,
                )
            else:
                command.extend(
                    [
                        image,
                        "git",
                        "file:///repo",
                        "--json",
                        "--no-verification",
                    ]
                )
                with report_path.open("w", encoding="utf-8") as output:
                    current_execution = _run_named_docker(
                        command,
                        container_name,
                        tool,
                        timeout,
                        output,
                    )
            attempts += 1
            total_seconds += current_execution.seconds
            if "dubious ownership" in current_execution.stderr.casefold() and attempt == 0:
                print(f"{tool}: retrying with Git safe.directory environment settings")
                continue
            if current_execution.returncode:
                raise RuntimeError(
                    f"{tool} Docker run failed (exit code {current_execution.returncode})"
                )
            execution = current_execution
            break

        if execution is None:
            raise RuntimeError(f"{tool} Docker run failed after safe.directory retry")
        if tool == "gitleaks":
            raw_report = report_path.read_text(encoding="utf-8") if report_path.exists() else "[]"
            findings = normalize_gitleaks(raw_report, path.name)
        else:
            findings = normalize_trufflehog(report_path.read_text(encoding="utf-8"), path.name)

    baseline = startup_baseline or StartupBaseline(
        samples_seconds=(),
        median_seconds=None,
        reason="container startup baseline was not collected",
    )
    seconds_excluding_startup = (
        None
        if baseline.median_seconds is None
        else max(0.0, total_seconds - baseline.median_seconds * attempts)
    )
    return ToolRun(
        tool=tool,
        findings=findings,
        seconds=total_seconds,
        peak_memory_bytes=execution.peak_memory_bytes,
        commit_count=_commit_count(path),
        peak_memory_reason=execution.peak_memory_reason,
        peak_memory_method=execution.peak_memory_method,
        peak_memory_samples=execution.peak_memory_samples,
        seconds_excluding_startup=seconds_excluding_startup,
        container_startup_baseline_seconds=baseline.median_seconds,
        container_startup_baseline_samples=baseline.samples_seconds,
        container_startup_baseline_reason=baseline.reason,
    )


def run_gitleaks(
    repo_path: Path,
    timeout: float | None = None,
    startup_baseline: StartupBaseline | None = None,
) -> ToolRun:
    """Run pinned Gitleaks in a named Docker container."""
    image = GITLEAKS_IMAGE
    reason = _skip_docker_tool("gitleaks", image)
    if reason is not None:
        return ToolRun(
            tool="gitleaks",
            findings=[],
            skipped_reason=reason,
            peak_memory_reason=f"not measured because the tool was skipped: {reason}",
            peak_memory_method="docker_stats_polling",
            container_startup_baseline_reason="not measured because the tool was skipped",
        )
    assert image is not None
    return _docker_tool_run("gitleaks", image, repo_path, timeout, startup_baseline)


def run_trufflehog(
    repo_path: Path,
    timeout: float | None = None,
    startup_baseline: StartupBaseline | None = None,
) -> ToolRun:
    """Run pinned TruffleHog in a named Docker container."""
    image = TRUFFLEHOG_IMAGE
    reason = _skip_docker_tool("trufflehog", image)
    if reason is not None:
        return ToolRun(
            tool="trufflehog",
            findings=[],
            skipped_reason=reason,
            peak_memory_reason=f"not measured because the tool was skipped: {reason}",
            peak_memory_method="docker_stats_polling",
            container_startup_baseline_reason="not measured because the tool was skipped",
        )
    assert image is not None
    return _docker_tool_run("trufflehog", image, repo_path, timeout, startup_baseline)


def _run_tool(
    tool: str,
    repo_path: Path,
    timeout: float | None = None,
    startup_baseline: StartupBaseline | None = None,
) -> ToolRun:
    if tool == "leaklens":
        return run_leaklens(repo_path)
    if tool == "gitleaks":
        return run_gitleaks(repo_path, timeout, startup_baseline)
    if tool == "trufflehog":
        return run_trufflehog(repo_path, timeout, startup_baseline)
    raise ValueError(f"unknown benchmark tool: {tool}")


def _run_tool_safely(
    tool: str,
    repo_path: Path,
    commit_count: int,
    timeout: float | None = None,
    startup_baseline: StartupBaseline | None = None,
) -> ToolRun:
    """Convert one tool failure into an explicit result so the suite can continue."""
    started = time.perf_counter()
    try:
        result = _run_tool(tool, repo_path, timeout, startup_baseline)
    except Exception as exc:
        reason = f"{type(exc).__name__} during {tool} execution"
        print(f"{Path(repo_path).name} | {tool} | ERROR | {reason}")
        return ToolRun(
            tool=tool,
            findings=[],
            seconds=time.perf_counter() - started,
            commit_count=commit_count,
            error_reason=reason,
            peak_memory_reason=f"not measured because the tool failed: {reason}",
            peak_memory_method=(
                "psutil_process_tree_rss"
                if tool == "leaklens"
                else "docker_stats_polling"
            ),
        )
    return replace(result, commit_count=commit_count)


def _run_git(args: list[str], context: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args],
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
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

    def clear_read_only_after_scope_check(
        function: Any,
        candidate: str,
        error_info: tuple[Any, Any, Any],
    ) -> None:
        error = error_info[1]
        if not isinstance(error, PermissionError):
            raise error
        resolved_candidate = Path(candidate).resolve()
        try:
            candidate_relative = resolved_candidate.relative_to(allowed_root)
        except ValueError as exc:
            raise ValueError(
                f"refusing to change attributes outside benchmark/out/repos: {resolved_candidate}"
            ) from exc
        if not candidate_relative.parts:
            raise ValueError("refusing to change attributes on benchmark/out/repos itself")
        mode = os.stat(candidate).st_mode
        os.chmod(candidate, mode | stat.S_IWRITE)
        function(candidate)

    shutil.rmtree(resolved_path, onerror=clear_read_only_after_scope_check)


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
        encoding="utf-8",
        errors="replace",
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
            encoding="utf-8",
            errors="replace",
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


def _write_run_manifest(
    output_dir: Path,
    run_id: str,
    timestamp: str,
    mode: str,
    tools: Sequence[str],
    repos: Sequence[str],
) -> Path:
    """Append this invocation's identity to the output directory's run history."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "run.json"
    runs: list[dict[str, Any]] = []
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(existing, Mapping) and isinstance(existing.get("runs"), list):
            for record in existing["runs"]:
                if (
                    not isinstance(record, Mapping)
                    or not isinstance(record.get("run_id"), str)
                    or not record["run_id"]
                    or not isinstance(record.get("timestamp"), str)
                    or not record["timestamp"]
                ):
                    raise ValueError(f"{path} contains an invalid run record")
                runs.append(dict(record))
        elif (
            isinstance(existing, Mapping)
            and isinstance(existing.get("run_id"), str)
            and isinstance(existing.get("timestamp"), str)
        ):
            runs.append(
                {
                    "run_id": existing["run_id"],
                    "mode": existing.get("mode"),
                    "timestamp": existing["timestamp"],
                    "tool_versions": existing.get("tool_versions", {}),
                    "tools": existing.get("tools", []),
                    "repos": existing.get("repos", []),
                }
            )
        else:
            raise ValueError(f"{path} does not contain a valid run manifest")

    tool_versions = {
        tool: (
            LEAKLENS_VERSION
            if tool == "leaklens"
            else CORPUS.tools[tool].version
        )
        for tool in tools
    }
    runs.append(
        {
            "run_id": run_id,
            "mode": mode,
            "timestamp": timestamp,
            "tool_versions": tool_versions,
            "tools": list(tools),
            "repos": list(repos),
        }
    )
    path.write_text(
        json.dumps({"runs": runs}, indent=2) + "\n",
        encoding="utf-8",
    )
    return path


def _result_identity(run_id: str | None, timestamp: str | None) -> dict[str, str]:
    return {
        "run_id": run_id or uuid4().hex,
        "timestamp": timestamp or _run_timestamp(),
    }


def _write_run(
    output_dir: Path,
    repo_name: str,
    run: ToolRun,
    truth: list[GroundTruthItem],
    run_id: str | None = None,
    timestamp: str | None = None,
) -> tuple[Path, Path, MatchResult | None]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{repo_name}-{run.tool}"
    findings_path = output_dir / f"{stem}-findings.json"
    summary_path = output_dir / f"{stem}-summary.json"
    findings_path.write_text(
        json.dumps([asdict(finding) for finding in run.findings], indent=2) + "\n",
        encoding="utf-8",
    )

    match = (
        None
        if run.skipped or run.error_reason is not None
        else match_findings(truth, run.findings)
    )
    summary: dict[str, Any] = {
        **_result_identity(run_id, timestamp),
        "repo": repo_name,
        "tool": run.tool,
        "status": (
            "error"
            if run.error_reason is not None
            else "skipped"
            if run.skipped
            else "completed"
        ),
        "skipped_reason": run.skipped_reason,
        "error_reason": run.error_reason,
        "finding_count": len(run.findings),
        "commit_count": run.commit_count,
        "seconds": run.seconds,
        "seconds_excluding_startup": run.seconds_excluding_startup,
        "peak_memory_bytes": run.peak_memory_bytes,
        "peak_memory_reason": run.peak_memory_reason,
        "peak_memory_method": run.peak_memory_method,
        "peak_memory_samples": run.peak_memory_samples,
        "container_startup_baseline_seconds": run.container_startup_baseline_seconds,
        "container_startup_baseline_samples_seconds": list(
            run.container_startup_baseline_samples
        ),
        "container_startup_baseline_reason": run.container_startup_baseline_reason,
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
                "false_negatives": [
                    {"rule": item.rule, "file": item.file}
                    for item in match.unmatched_truth
                ],
                "performance": (
                    performance_metrics(len(run.findings), run.commit_count, run.seconds)
                    if run.error_reason is None and not run.skipped
                    else None
                ),
            }
        )
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return findings_path, summary_path, match


def _write_public_run(
    output_dir: Path,
    run: ToolRun,
    run_id: str | None = None,
    timestamp: str | None = None,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    findings_path = output_dir / f"{run.tool}.json"
    findings_path.write_text(
        json.dumps([asdict(finding) for finding in run.findings], indent=2) + "\n",
        encoding="utf-8",
    )
    summary_path = output_dir / f"{run.tool}-summary.json"
    summary = {
        **_result_identity(run_id, timestamp),
        "tool": run.tool,
        "repo": run.findings[0].repo if run.findings else output_dir.name,
        "status": (
            "error"
            if run.error_reason is not None
            else "skipped"
            if run.skipped
            else "completed"
        ),
        "skipped_reason": run.skipped_reason,
        "error_reason": run.error_reason,
        "finding_count": len(run.findings),
        "seconds": run.seconds,
        "seconds_excluding_startup": run.seconds_excluding_startup,
        "peak_memory_bytes": run.peak_memory_bytes,
        "peak_memory_reason": run.peak_memory_reason,
        "peak_memory_method": run.peak_memory_method,
        "peak_memory_samples": run.peak_memory_samples,
        "commit_count": run.commit_count,
        "performance": (
            performance_metrics(len(run.findings), run.commit_count, run.seconds)
            if run.error_reason is None and not run.skipped
            else None
        ),
        "container_startup_baseline_seconds": run.container_startup_baseline_seconds,
        "container_startup_baseline_samples_seconds": list(
            run.container_startup_baseline_samples
        ),
        "container_startup_baseline_reason": run.container_startup_baseline_reason,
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
    for repo_name, tool, tool_run, match in rows:
        if match is None:
            status = "error" if tool_run.error_reason is not None else "skipped"
            print(f"{repo_name:<12} {tool:<12} {status:>10} {'-':>10} {'-':>10}")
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
        help="run all four synthetic repositories, including demo",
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
    run_id = uuid4().hex
    timestamp = _run_timestamp()

    startup_baselines: dict[str, StartupBaseline] = {}
    for tool in args.tools:
        if tool not in _DOCKER_TOOLS:
            continue
        image = GITLEAKS_IMAGE if tool == "gitleaks" else TRUFFLEHOG_IMAGE
        if image is None:
            baseline = StartupBaseline((), None, f"no pinned image configured for {tool}")
        else:
            baseline = _measure_container_startup_baseline(
                tool,
                image,
                timeouts.get(tool),
            )
        startup_baselines[tool] = baseline
        if baseline.reason is not None:
            print(f"{tool} startup baseline unavailable: {baseline.reason}")

    output_dir = args.out.resolve()
    if args.synthetic_only:
        _write_run_manifest(
            output_dir,
            run_id,
            timestamp,
            "synthetic",
            args.tools,
            [name for name, _generator in _SYNTHETIC_GENERATORS],
        )
        rows: list[tuple[str, str, ToolRun, MatchResult | None]] = []
        with tempfile.TemporaryDirectory(prefix="leaklens-benchmark-") as temp_dir:
            root = Path(temp_dir)
            for repo_name, generator in _SYNTHETIC_GENERATORS:
                repo_path = root / repo_name
                truth = generator(repo_path, seed=_SYNTHETIC_SEEDS[repo_name])
                commit_count = _commit_count(repo_path)
                for tool in args.tools:
                    tool_run = _run_tool_safely(
                        tool,
                        repo_path,
                        commit_count,
                        timeouts.get(tool),
                        startup_baselines.get(tool),
                    )
                    _, _, match = _write_run(
                        output_dir,
                        repo_name,
                        tool_run,
                        truth,
                        run_id,
                        timestamp,
                    )
                    rows.append((repo_name, tool, tool_run, match))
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
    _write_run_manifest(
        output_dir,
        run_id,
        timestamp,
        "public",
        args.tools,
        [entry.name for entry in selected_repos],
    )
    for entry in selected_repos:
        repo_path = _PUBLIC_REPOS_DIR / entry.name
        if repo_path.exists():
            if repo_path.is_symlink() or not repo_path.is_dir():
                raise RuntimeError(f"refusing to replace unsafe repository path: {repo_path}")
            _safe_rmtree(repo_path)
        fetch_public_repo(entry, repo_path)
        commit_count = _commit_count(repo_path)
        for tool in args.tools:
            tool_run = _run_tool_safely(
                tool,
                repo_path,
                commit_count,
                timeouts.get(tool),
                startup_baselines.get(tool),
            )
            _write_public_run(
                output_dir / entry.name,
                tool_run,
                run_id,
                timestamp,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
