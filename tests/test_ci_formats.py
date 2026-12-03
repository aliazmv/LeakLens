"""Tests for the GitLab Code Quality and JUnit report writers.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

import pytest

from leaklens import fakes
from leaklens.masking import fingerprint, mask_secret
from leaklens.models import ExposureStatus, Finding, ScanResult, Severity
from leaklens.reporting import parse_formats, write_reports
from leaklens.reporting.codequality import build_codequality, to_codequality
from leaklens.reporting.junit import build_junit
from tests.conftest import assert_no_leak, commit_file, requires_git


def _finding(
    i: int,
    sev: str = "high",
    exposure: str = "active",
    file: str = "app.py",
    line: int = 1,
    confidence: float = 0.9,
) -> Finding:
    secret = fakes.make("github-pat", seed=i)
    return Finding(
        id=f"LL-{i:012x}",
        rule_id="github-pat",
        rule_name="GitHub Personal Access Token (classic)",
        category="vcs-token",
        secret_masked=mask_secret(secret),
        fingerprint=fingerprint(secret),
        repo="repo",
        file=file,
        line=line,
        commit_sha="a" * 40,
        author="dev",
        commit_date=datetime(2026, 3, 2, tzinfo=UTC),
        first_seen_commit="a" * 40,
        first_seen_date=datetime(2026, 3, 2, tzinfo=UTC),
        severity=Severity(sev),
        exposure_status=ExposureStatus(exposure),
        confidence=confidence,
    )


# ------------------------------------------------------------------ Code Quality


def test_codequality_fields_and_severity_mapping() -> None:
    findings = [_finding(1, "critical"), _finding(2, "high"), _finding(3, "medium"),
                _finding(4, "low")]
    doc = build_codequality(ScanResult(repo="repo", findings=findings))
    expected = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor"}
    for f, obj in zip(findings, doc, strict=True):
        assert obj["check_name"] == f.rule_id
        assert obj["fingerprint"] == f.id
        assert obj["severity"] == expected[f.severity.value]
        assert obj["location"]["path"] == f.file
        assert obj["location"]["lines"]["begin"] == f.line
        assert "ACTIVE secret" in obj["description"]
        assert "2026-03-02" in obj["description"]
        assert "a" * 8 in obj["description"]


def test_codequality_archived_description() -> None:
    f = _finding(1, exposure="archived")
    obj = to_codequality(f)
    assert obj["description"].startswith("ARCHIVED (history only):")


def test_codequality_never_contains_secret_masked_or_hash() -> None:
    secret = fakes.make("github-pat", seed=42)
    fp = fingerprint(secret)
    masked = mask_secret(secret)
    f = Finding(
        id="LL-abcdef123456",
        rule_id="github-pat",
        rule_name="GitHub Personal Access Token (classic)",
        category="vcs-token",
        secret_masked=masked,
        fingerprint=fp,
        repo="repo",
        file="app.py",
        line=7,
        commit_sha="b" * 40,
        author="dev",
        first_seen_commit="b" * 40,
        first_seen_date=datetime(2026, 3, 2, tzinfo=UTC),
        severity=Severity.HIGH,
        exposure_status=ExposureStatus.ACTIVE,
    )
    text = json.dumps(build_codequality(ScanResult(repo="repo", findings=[f])))
    assert_no_leak(text, secret)      # no full secret
    assert masked not in text         # no masked value
    assert fp not in text             # no secret SHA-256
    assert f.id in text               # the stable finding id is the fingerprint


@requires_git
def test_codequality_fingerprint_stable_across_scans(make_repo, tmp_path: Path) -> None:
    from leaklens.scanner import scan_target

    repo = make_repo("stable")
    secret = fakes.make("github-pat", seed=1)
    commit_file(repo, "app.py", f'TOKEN = "{secret}"\n', "token")
    first = build_codequality(scan_target(str(repo)))
    commit_file(repo, "README.md", "unrelated\n", "docs")  # new commit, same leak
    second = build_codequality(scan_target(str(repo)))
    assert [o["fingerprint"] for o in first] == [o["fingerprint"] for o in second]
    assert first[0]["fingerprint"].startswith("LL-")
    assert_no_leak(json.dumps(first), secret)


# ------------------------------------------------------------------ JUnit


def _cases(suite: ET.Element) -> list[ET.Element]:
    return list(suite.iter("testcase"))


def test_junit_failures_and_skips_match_gate() -> None:
    findings = [_finding(1, "critical"), _finding(2, "high"), _finding(3, "medium"),
                _finding(4, "low")]
    result = ScanResult(repo="repo", findings=findings)
    high = build_junit(result, "high")
    assert high.get("tests") == "4"
    assert high.get("failures") == "2"      # critical + high
    assert high.get("skipped") == "2"       # medium + low
    none = build_junit(result, "none")
    assert none.get("failures") == "0"
    assert none.get("skipped") == "4"
    critical = build_junit(result, "critical")
    assert critical.get("failures") == "1"
    assert critical.get("skipped") == "3"


def test_junit_min_confidence_marks_skipped() -> None:
    result = ScanResult(repo="repo", findings=[_finding(1, "critical", confidence=0.3)])
    suite = build_junit(result, "high", min_confidence=0.5)
    assert suite.get("failures") == "0" and suite.get("skipped") == "1"


def test_junit_empty_findings_single_passing_case() -> None:
    suite = build_junit(ScanResult(repo="repo"), "high")
    cases = _cases(suite)
    assert len(cases) == 1
    assert cases[0].get("name") == "LeakLens policy gate"
    assert suite.get("tests") == "1"
    assert suite.get("failures") == "0"
    assert suite.get("skipped") == "0"


def test_junit_testcase_fields_and_structure() -> None:
    f = _finding(1, "high")
    suite = build_junit(ScanResult(repo="repo", findings=[f]), "high")
    case = _cases(suite)[0]
    assert case.get("classname") == "github-pat"
    assert case.get("name") == f"app.py:1 ({f.id})"
    assert case.get("file") == "app.py"
    failure = case.find("failure")
    assert failure is not None and "ACTIVE secret" in (failure.text or "")


def test_junit_escapes_special_filename_chars() -> None:
    weird = 'we<ird>&"name".py'
    suite = build_junit(ScanResult(repo="repo", findings=[_finding(1, "high", file=weird)]),
                        "high")
    text = ET.tostring(suite, encoding="unicode")
    parsed = ET.fromstring(text)            # round-trips through the XML parser
    case = parsed.find("testcase")
    assert case is not None
    assert case.get("name").startswith(f"{weird}:1 (")


def test_junit_never_contains_secret_masked_or_hash() -> None:
    secret = fakes.make("github-pat", seed=7)
    fp = fingerprint(secret)
    f = Finding(
        id="LL-1234abcd5678",
        rule_id="github-pat",
        rule_name="GitHub Personal Access Token (classic)",
        category="vcs-token",
        secret_masked=mask_secret(secret),
        fingerprint=fp,
        repo="repo",
        file="app.py",
        line=1,
        commit_sha="c" * 40,
        author="dev",
        first_seen_commit="c" * 40,
        first_seen_date=datetime(2026, 3, 2, tzinfo=UTC),
        severity=Severity.HIGH,
        exposure_status=ExposureStatus.ACTIVE,
    )
    text = ET.tostring(build_junit(ScanResult(repo="repo", findings=[f]), "high"),
                       encoding="unicode")
    assert_no_leak(text, secret)
    assert mask_secret(secret) not in text
    assert fp not in text
    assert f.id in text


# ------------------------------------------------------------------ integration


def test_parse_formats_includes_ci_formats() -> None:
    assert parse_formats("codequality,junit") == ["codequality", "junit"]
    assert parse_formats("json, CodeQuality, JUNIT") == ["json", "codequality", "junit"]
    with pytest.raises(ValueError, match="unknown format"):
        parse_formats("codequality,pdf")


def test_write_reports_ci_format_filenames(tmp_path: Path) -> None:
    result = ScanResult(repo="my-repo", findings=[_finding(1, "high")])
    paths = write_reports(result, tmp_path, ["codequality", "junit"])
    assert [p.name for p in paths] == ["my-repo.codequality.json", "my-repo.junit.xml"]
    assert json.loads(paths[0].read_text(encoding="utf-8"))[0]["severity"] == "critical"
    suite = ET.parse(paths[1]).getroot().find("testsuite")
    assert suite is not None and suite.get("failures") == "1"


def test_write_reports_junit_defaults_to_settings_gate(tmp_path: Path) -> None:
    result = ScanResult(
        repo="my-repo",
        findings=[_finding(1, "high")],
        settings={"fail_on": "critical", "min_confidence": 0.0},
    )
    (path,) = write_reports(result, tmp_path, ["junit"])
    suite = ET.parse(path).getroot().find("testsuite")
    assert suite is not None and suite.get("failures") == "0" and suite.get("skipped") == "1"


# ------------------------------------------------------------------ risk score + baseline


def test_junit_risk_gate_turns_low_severity_finding_into_failure() -> None:
    risky = _finding(1, "low").model_copy(update={"risk_score": 85})
    calm = _finding(2, "low").model_copy(update={"risk_score": 20})
    suite = build_junit(
        ScanResult(repo="repo", findings=[risky, calm]), fail_on="high", fail_on_risk=80
    )
    by_id = {c.get("name").split("(")[-1].rstrip(")"): c for c in _cases(suite)}
    assert by_id[risky.id].find("failure") is not None
    assert by_id[calm.id].find("skipped") is not None
    assert suite.get("failures") == "1" and suite.get("skipped") == "1"


def test_junit_finding_failing_both_gates_counts_once() -> None:
    f = _finding(1, "critical").model_copy(update={"risk_score": 95})
    suite = build_junit(ScanResult(repo="repo", findings=[f]), fail_on="high", fail_on_risk=80)
    assert suite.get("failures") == "1" and suite.get("skipped") == "0"


def test_junit_baselined_finding_is_skipped_and_labelled() -> None:
    f = _finding(1, "critical").model_copy(update={"baselined": True, "risk_score": 90})
    suite = build_junit(ScanResult(repo="repo", findings=[f]), fail_on="high", fail_on_risk=50)
    (case,) = _cases(suite)
    skipped = case.find("skipped")
    assert skipped is not None and case.find("failure") is None
    assert "accepted in baseline" in skipped.get("message")
    assert "risk 90/100" in skipped.get("message")


def test_codequality_description_has_risk_and_baseline() -> None:
    active = _finding(1).model_copy(update={"risk_score": 72})
    accepted = _finding(2, exposure="archived").model_copy(
        update={"risk_score": 31, "baselined": True}
    )
    first, second = build_codequality(ScanResult(repo="repo", findings=[active, accepted]))
    assert "risk 72/100" in first["description"]
    assert "baseline" not in first["description"]
    assert second["description"].startswith("ARCHIVED (history only)")
    assert "risk 31/100" in second["description"]
    assert second["description"].endswith("accepted in baseline")


def test_write_reports_junit_uses_risk_gate_from_settings(tmp_path: Path) -> None:
    result = ScanResult(
        repo="my-repo",
        findings=[_finding(1, "low").model_copy(update={"risk_score": 88})],
        settings={"fail_on": "critical", "min_confidence": 0.0, "fail_on_risk": 80},
    )
    (path,) = write_reports(result, tmp_path, ["junit"])
    suite = ET.parse(path).getroot().find("testsuite")
    assert suite is not None and suite.get("failures") == "1"


@requires_git
def test_cli_scan_records_risk_gate_for_junit_and_json(make_repo, tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from leaklens.cli import app

    repo = make_repo("riskgate")
    commit_file(repo, "app.py", f'TOKEN = "{fakes.make("github-pat", seed=4)}"\n', "token")
    out = tmp_path / "out"
    res = CliRunner().invoke(
        app,
        ["scan", str(repo), "-f", "json,junit", "-o", str(out), "--fail-on", "none",
         "--fail-on-risk", "1", "-q"],
    )
    assert res.exit_code == 1, res.output
    data = json.loads((out / "riskgate.json").read_text(encoding="utf-8"))
    assert data["settings"]["fail_on"] == "none"
    assert data["settings"]["fail_on_risk"] == 1
    suite = ET.parse(out / "riskgate.junit.xml").getroot().find("testsuite")
    assert suite is not None and int(suite.get("failures")) >= 1


# ------------------------------------------------------------------ release helper


def test_check_version_script() -> None:
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "scripts" / "check_version.py"
    spec = importlib.util.spec_from_file_location("check_version", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.tag_matches("v0.7.1", "0.7.1")
    assert mod.tag_matches("0.7.1", "0.7.1")
    assert not mod.tag_matches("v1.0.0", "0.7.1")
    assert not mod.tag_matches("v0.7.1-rc1", "0.7.1")

    version = mod.project_version()
    assert mod.main([f"v{version}"]) == 0
    assert mod.main(["v99.99.99"]) == 1
    assert mod.main([]) == 2
