"""Tests for sanitized benchmark tool normalizers and runner availability.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import json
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
