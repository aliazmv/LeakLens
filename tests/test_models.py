"""Tests for core models and configuration loading.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

from pathlib import Path

import pytest

from leaklens.config import LeakLensConfig, load_config
from leaklens.models import ExposureStatus, Finding, ScanResult, Severity


def _finding(sev: Severity, exposure: ExposureStatus) -> Finding:
    return Finding(
        id="LL-1",
        rule_id="r",
        rule_name="R",
        category="api-key",
        secret_masked="abcd****yz",
        fingerprint="0" * 64,
        repo="demo",
        file="a.py",
        line=1,
        commit_sha="deadbeef",
        author="dev",
        severity=sev,
        exposure_status=exposure,
    )


def test_severity_ordering_and_raise() -> None:
    assert Severity.LOW.rank < Severity.MEDIUM.rank < Severity.HIGH.rank < Severity.CRITICAL.rank
    assert Severity.HIGH.raised() == Severity.CRITICAL
    assert Severity.CRITICAL.raised() == Severity.CRITICAL
    assert Severity.LOW.at_least(Severity.MEDIUM) == Severity.MEDIUM
    assert Severity.parse("HIGH") == Severity.HIGH


def test_scan_result_summary() -> None:
    result = ScanResult(
        repo="demo",
        findings=[
            _finding(Severity.CRITICAL, ExposureStatus.ACTIVE),
            _finding(Severity.MEDIUM, ExposureStatus.ARCHIVED),
        ],
    )
    s = result.summary
    assert s.total == 2
    assert s.active == 1 and s.archived == 1
    assert s.by_severity["critical"] == 1
    assert s.highest_severity == Severity.CRITICAL
    dumped = result.model_dump(mode="json")
    assert dumped["summary"]["total"] == 2


def test_config_defaults_and_load(tmp_path: Path) -> None:
    assert LeakLensConfig().fail_on == Severity.HIGH
    (tmp_path / ".leaklens.yml").write_text(
        "fail_on: critical\nallowlist:\n  paths: ['docs/**']\n", encoding="utf-8"
    )
    cfg = load_config(repo_path=tmp_path)
    assert cfg.fail_on == Severity.CRITICAL
    assert cfg.allowlist.paths == ["docs/**"]


def test_config_rejects_unknown_keys(tmp_path: Path) -> None:
    p = tmp_path / "c.yml"
    p.write_text("fail_onn: high\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown config key"):
        load_config(path=p)
