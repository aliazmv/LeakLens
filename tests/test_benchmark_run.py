"""Tests for sanitized benchmark tool normalizers and runner availability.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from benchmark import run
from leaklens import fakes
from leaklens.masking import fingerprint
from tests.conftest import assert_no_leak


def _serialized(findings: list[run.NormalizedFinding]) -> str:
    return json.dumps([asdict(finding) for finding in findings])


def test_external_tool_images_use_the_pinned_corpus_tags() -> None:
    assert run.GITLEAKS_IMAGE == "zricethezav/gitleaks:v8.30.1"
    assert run.TRUFFLEHOG_IMAGE == "trufflesecurity/trufflehog:3.100.1"


def test_leaklens_runner_uses_cli_subprocess_and_peak_wset(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    captured: dict[str, Any] = {}

    class FakeProcess:
        pid = 1234
        returncode = 0

        def communicate(self) -> tuple[str, str]:
            return "", ""

    class FakePeakWorkingSet:
        peak_bytes = 9876
        reason = None
        method = "psutil_process_tree_rss"
        samples = 1

        def __init__(self, process_id: int) -> None:
            assert process_id == 1234

        def __enter__(self) -> FakePeakWorkingSet:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def fake_popen(args: list[str], **kwargs: Any) -> FakeProcess:
        captured["args"] = args
        captured["kwargs"] = kwargs
        output_dir = Path(args[args.index("--out") + 1])
        (output_dir / "repo.json").write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "file": "src/config.py",
                            "line": 2,
                            "rule_id": "test-rule",
                            "fingerprint": "a" * 64,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        captured["output_dir_existed"] = output_dir.is_dir()
        return FakeProcess()

    monkeypatch.setattr(run.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run, "_PeakWorkingSet", FakePeakWorkingSet)
    monkeypatch.setattr(run, "_commit_count", lambda _: 1)

    result = run.run_leaklens(repo_path)

    args = captured["args"]
    assert args[1:4] == ["-c", "from leaklens.cli import app; app()", "scan"]
    assert args[4] == str(repo_path.resolve())
    assert args[5] == "--format" and args[6] == "json"
    assert args[7] == "--out" and captured["output_dir_existed"]
    assert args[9:] == ["--fail-on", "none", "--quiet"]
    assert result.findings[0].rule == "test-rule"
    assert result.peak_memory_bytes == 9876
    assert result.peak_memory_reason is None
    assert result.peak_memory_method == "psutil_process_tree_rss"
    assert result.peak_memory_samples == 1


def test_tool_failure_is_recorded_without_losing_commit_count(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fail_tool(*_args: Any, **_kwargs: Any) -> run.ToolRun:
        raise TypeError("bad output")

    monkeypatch.setattr(run, "_run_tool", fail_tool)

    failed = run._run_tool_safely("gitleaks", tmp_path, commit_count=17)
    _, summary_path = run._write_public_run(
        tmp_path / "repo",
        failed,
        run_id="run-one",
        timestamp="2026-12-02T11:00:00+00:00",
    )
    summary = json.loads(summary_path.read_text(encoding="utf-8"))

    assert summary["status"] == "error"
    assert summary["error_reason"] == "TypeError during gitleaks execution"
    assert summary["commit_count"] == 17
    assert summary["run_id"] == "run-one"
    assert summary["timestamp"] == "2026-12-02T11:00:00+00:00"
    assert summary["performance"] is None


def test_peak_working_set_sums_rss_for_process_and_child() -> None:
    pytest.importorskip("psutil")
    child_code = (
        "import time; block=bytearray(32 * 1024 * 1024); "
        "[(block.__setitem__(i, 1)) for i in range(0, len(block), 4096)]; "
        "time.sleep(0.6)"
    )
    parent_code = (
        "import subprocess,sys,time; "
        "block=bytearray(24 * 1024 * 1024); "
        "[(block.__setitem__(i, 1)) for i in range(0, len(block), 4096)]; "
        f"child=subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
        "time.sleep(0.6); child.wait()"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", parent_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    with run._PeakWorkingSet(process.pid) as memory:
        process.communicate(timeout=10)

    assert process.returncode == 0
    assert memory.peak_bytes is not None
    assert memory.peak_bytes > 48 * 1024 * 1024
    assert memory.method == "psutil_process_tree_rss"
    assert memory.samples > 0


def test_synthetic_summary_persists_only_false_negative_rule_and_file(
    tmp_path: Path,
) -> None:
    truth = [
        run.GroundTruthItem(
            repo="tiny",
            file="src/missed.py",
            line=14,
            rule="missing-rule",
            fingerprint="a" * 64,
            exposure="active",
        )
    ]
    tool_run = run.ToolRun(tool="leaklens", findings=[])

    _, summary_path, match = run._write_run(tmp_path, "tiny", tool_run, truth)

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert match is not None
    assert summary["false_negatives"] == [
        {"rule": "missing-rule", "file": "src/missed.py"}
    ]
    assert "fingerprint" not in summary["false_negatives"][0]


@pytest.mark.parametrize(
    ("tool", "image", "version_args"),
    [
        ("gitleaks", "zricethezav/gitleaks:v8.30.1", ["version"]),
        ("trufflehog", "trufflesecurity/trufflehog:3.100.1", ["--version"]),
    ],
)
def test_startup_baseline_is_median_of_three_version_runs(
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    image: str,
    version_args: list[str],
) -> None:
    commands: list[list[str]] = []
    time_values = iter((0.0, 1.0, 10.0, 13.0, 20.0, 22.0))

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(args)
        return subprocess.CompletedProcess(args, 0, "version output", "")

    monkeypatch.setattr(run.subprocess, "run", fake_run)
    monkeypatch.setattr(run.time, "perf_counter", lambda: next(time_values))

    baseline = run._measure_container_startup_baseline(tool, image, timeout=30)

    assert commands == [["docker", "run", "--rm", image, *version_args]] * 3
    assert baseline.samples_seconds == (1.0, 3.0, 2.0)
    assert baseline.median_seconds == 2.0
    assert baseline.reason is None


def test_docker_mem_usage_parser_converts_binary_units() -> None:
    assert run._parse_docker_memory_usage("2.5GiB / 8GiB") == int(2.5 * 1024**3)


def test_docker_stats_container_removal_keeps_captured_peak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class PollEvent(threading.Event):
        def wait(self, timeout: float | None = None) -> bool:
            return False

    responses = iter(
        [
            subprocess.CompletedProcess(
                ["docker", "stats"], 0, "5MiB / 8GiB", ""
            ),
            subprocess.CompletedProcess(
                ["docker", "stats"], 0, "6MiB / 8GiB", ""
            ),
            subprocess.CompletedProcess(
                ["docker", "stats"],
                1,
                "",
                "Error response from daemon: No such container: scan-123",
            ),
        ]
    )
    monkeypatch.setattr(run.subprocess, "run", lambda *args, **kwargs: next(responses))
    monitor = run._DockerPeakMemory("scan-123")
    monitor._stop = PollEvent()

    monitor._poll()

    assert monitor.stop() == (6 * 1024**2, None)
    assert monitor.method == "docker_stats_polling"
    assert monitor.samples == 2


def test_docker_peak_requires_multiple_samples_and_reports_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class PollEvent(threading.Event):
        def wait(self, timeout: float | None = None) -> bool:
            return False

    responses = iter(
        [
            subprocess.CompletedProcess(["docker", "stats"], 0, "5MiB / 8GiB", ""),
            subprocess.CompletedProcess(
                ["docker", "stats"], 1, "", "container is not running"
            ),
        ]
    )
    monkeypatch.setattr(run.subprocess, "run", lambda *args, **kwargs: next(responses))
    monitor = run._DockerPeakMemory("scan-quick")
    monitor._stop = PollEvent()
    monitor._poll()

    peak, reason = monitor.stop()
    assert peak is None
    assert reason == "captured 1 Docker stats sample(s); at least 2 are required"
    assert monitor.method == "docker_stats_polling"
    assert monitor.samples == 1


def test_named_docker_run_detaches_and_captures_logs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []
    launched: list[list[str]] = []
    launch_options: list[dict[str, Any]] = []

    class FakeProcess:
        returncode = 0

        def communicate(
            self, timeout: float | None = None
        ) -> tuple[bytes, bytes]:
            return b"container-id\n", b"launch \x81\n"

    class FakeMonitor:
        method = "docker_stats_polling"
        samples = 3

        def __init__(self, _container_name: str) -> None:
            pass

        def start(self) -> None:
            return None

        def stop(self) -> tuple[int, None]:
            return 4096, None

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(args)
        assert kwargs["encoding"] == "utf-8"
        assert kwargs["errors"] == "replace"
        if args[1] == "wait":
            return subprocess.CompletedProcess(args, 0, "0\n", "")
        if args[1] == "logs":
            return subprocess.CompletedProcess(args, 0, b"tool output \x81\n", b"")
        return subprocess.CompletedProcess(args, 0, "container-id\n", "")

    def fake_popen(args: list[str], **kwargs: Any) -> FakeProcess:
        launched.append(args)
        launch_options.append(kwargs)
        return FakeProcess()

    monkeypatch.setattr(run.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(run.subprocess, "run", fake_run)
    monkeypatch.setattr(run, "_DockerPeakMemory", FakeMonitor)
    output = io.StringIO()

    result = run._run_named_docker(
        ["docker", "run", "--rm", "--name", "scan-123", "image", "git", "/repo"],
        "scan-123",
        "gitleaks",
        timeout=30,
        stdout_file=output,
    )

    assert launched == [
        ["docker", "run", "-d", "--name", "scan-123", "image", "git", "/repo"]
    ]
    assert launch_options[0]["encoding"] == "utf-8"
    assert launch_options[0]["errors"] == "replace"
    assert [command[1] for command in commands] == ["wait", "logs", "rm"]
    assert output.getvalue() == "tool output \ufffd\n"
    assert result.returncode == 0
    assert result.peak_memory_bytes == 4096
    assert result.peak_memory_method == "docker_stats_polling"
    assert result.peak_memory_samples == 3
    assert "\ufffd" in result.stderr


def test_normalize_leaklens_uses_existing_fingerprint() -> None:
    value = fakes.make("github-pat", seed=7)
    digest = fingerprint(value)
    report: dict[str, Any] = {
        "findings": [
            {
                "file": "src/settings.py",
                "line": 12,
                "rule_id": "provider-rule",
                "fingerprint": digest,
                "secret_masked": "masked display value",
            }
        ]
    }

    findings = run.normalize_leaklens(report, "fixture")

    assert findings == [
        run.NormalizedFinding(
            tool="leaklens",
            repo="fixture",
            file="src/settings.py",
            line=12,
            rule="provider-rule",
            fingerprint=digest,
        )
    ]
    assert_no_leak(_serialized(findings), value)


def test_normalize_gitleaks_hashes_value_and_discards_raw_data() -> None:
    value = fakes.make("github-pat", seed=19)
    report = [
        {
            "Secret": value,
            "File": "src/settings.py",
            "StartLine": 8,
            "RuleID": "provider-rule",
        }
    ]

    findings = run.normalize_gitleaks(report, "fixture")

    assert len(findings) == 1
    assert findings[0].fingerprint == fingerprint(value)
    assert findings[0].file == "src/settings.py"
    assert findings[0].line == 8
    assert findings[0].rule == "provider-rule"
    assert_no_leak(_serialized(findings), value)


def test_normalize_trufflehog_skips_logs_and_hashes_git_metadata() -> None:
    value = fakes.make("github-pat", seed=23)
    output = "\n".join(
        [
            "scanner startup message",
            "{not json}",
            json.dumps(
                {
                    "Raw": value,
                    "DetectorName": "ProviderRule",
                    "SourceMetadata": {
                        "Data": {"Git": {"file": "src/settings.py", "line": 21}}
                    },
                }
            ),
            json.dumps({"DetectorName": "not a finding"}),
        ]
    )

    findings = run.normalize_trufflehog(output, "fixture")

    assert len(findings) == 1
    assert findings[0].tool == "trufflehog"
    assert findings[0].file == "src/settings.py"
    assert findings[0].line == 21
    assert findings[0].rule == "ProviderRule"
    assert findings[0].fingerprint == fingerprint(value)
    assert_no_leak(_serialized(findings), value)


def test_normalize_trufflehog_supports_filesystem_metadata() -> None:
    value = fakes.make("github-pat", seed=29)
    output = json.dumps(
        {
            "Raw": value,
            "DetectorName": "ProviderRule",
            "SourceMetadata": {
                "Data": {"Filesystem": {"File": "src/settings.py", "Line": 4}}
            },
        }
    )

    findings = run.normalize_trufflehog(output, "fixture")

    assert len(findings) == 1
    assert findings[0].file == "src/settings.py"
    assert findings[0].line == 4
    assert findings[0].fingerprint == fingerprint(value)
    assert_no_leak(_serialized(findings), value)


def test_external_normalizers_match_the_leaklens_fingerprint() -> None:
    value = fakes.make("github-pat", seed=31)
    digest = fingerprint(value)
    leaklens_report = {"findings": [{"file": "src/settings.py", "fingerprint": digest}]}
    gitleaks_report = [{"Secret": value, "File": "src/settings.py"}]

    leaklens_findings = run.normalize_leaklens(leaklens_report, "fixture")
    gitleaks_findings = run.normalize_gitleaks(gitleaks_report, "fixture")

    assert leaklens_findings[0].fingerprint == gitleaks_findings[0].fingerprint


def test_docker_runner_skips_when_docker_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(run.shutil, "which", lambda _: None)

    result = run.run_gitleaks(tmp_path)

    assert result.skipped
    assert result.findings == []
    assert result.skipped_reason is not None
    assert "Docker is unavailable" in result.skipped_reason
