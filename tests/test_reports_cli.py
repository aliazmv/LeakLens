"""Tests for JSON/HTML/SARIF reports, the policy gate and the CLI.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.reporting import parse_formats, safe_stem, write_reports
from leaklens.reporting.json_report import load_json
from leaklens.reporting.policy import evaluate_gate
from leaklens.reporting.sarif import build_sarif
from leaklens.scanner import scan_target
from tests.conftest import assert_no_leak, commit_file, requires_git

runner = CliRunner()


@pytest.fixture
def leaky_repo(make_repo) -> tuple[Path, list[str]]:
    repo = make_repo("leaky")
    gh = fakes.make("github-pat", seed=21)
    slack = fakes.make("slack-webhook", seed=21)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "token")
    commit_file(repo, "notify.py", f'URL = "{slack}"\n', "hook")
    commit_file(repo, "notify.py", None, "drop hook")
    return repo, [gh, slack]


@requires_git
def test_all_reports_written_and_masked(leaky_repo, tmp_path: Path) -> None:
    repo, secrets = leaky_repo
    result = scan_target(str(repo))
    paths = write_reports(result, tmp_path / "out", ["json", "html", "sarif"])
    assert [p.suffix for p in paths] == [".json", ".html", ".sarif"]
    for p in paths:
        text = p.read_text(encoding="utf-8")
        for s in secrets:
            assert_no_leak(text, s)
    loaded = load_json(paths[0])
    assert loaded.summary.total == 2
    html = paths[1].read_text(encoding="utf-8")
    assert "LeakLens" in html and "ACTIVE" in html and "ARCHIVED" in html
    sarif = json.loads(paths[2].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert {r["ruleId"] for r in run["results"]} == {"github-pat", "slack-webhook"}
    for res in run["results"]:
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


@requires_git
def test_policy_gate(leaky_repo) -> None:
    result = scan_target(str(leaky_repo[0]))
    assert evaluate_gate(result, "critical").violated  # active PAT -> critical
    assert not evaluate_gate(result, "none").violated
    assert not evaluate_gate(result, "high", min_confidence=0.99).violated
    with pytest.raises(ValueError):
        evaluate_gate(result, "severe")


def test_sarif_empty_result() -> None:
    from leaklens.models import ScanResult

    sarif = build_sarif(ScanResult(repo="x"))
    assert sarif["runs"][0]["results"] == []


def test_format_helpers() -> None:
    assert parse_formats("json, HTML,sarif") == ["json", "html", "sarif"]
    with pytest.raises(ValueError):
        parse_formats("pdf")
    assert safe_stem("org/repo name") == "org_repo_name"


@requires_git
def test_cli_scan_exit_codes(leaky_repo, tmp_path: Path) -> None:
    repo, secrets = leaky_repo
    out = tmp_path / "r"
    res = runner.invoke(app, ["scan", str(repo), "--out", str(out), "--format", "json,sarif"])
    assert res.exit_code == 1, res.output
    for s in secrets:
        assert_no_leak(res.output, s)
    assert (out / "leaky.json").exists() and (out / "leaky.sarif").exists()
    res = runner.invoke(app, ["scan", str(repo), "--out", str(out), "--fail-on", "none", "-q"])
    assert res.exit_code == 0
    res = runner.invoke(app, ["scan", str(tmp_path / "missing"), "--out", str(out)])
    assert res.exit_code == 2
    res = runner.invoke(app, ["scan", str(repo), "--fail-on", "bogus"])
    assert res.exit_code == 2


@requires_git
def test_cli_report_rerender(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "r"
    runner.invoke(app, ["scan", str(repo), "--out", str(out), "--format", "json"])
    res = runner.invoke(app, ["report", str(out / "leaky.json"), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert (out / "leaky.html").exists() and (out / "leaky.sarif").exists()


def test_cli_rules_list_and_version() -> None:
    res = runner.invoke(app, ["rules", "list"])
    assert res.exit_code == 0 and "github-pat" in res.output
    assert runner.invoke(app, ["--version"]).exit_code == 0
