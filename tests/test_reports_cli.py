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


#: fields DefectDojo's "Generic Findings Import" parser accepts (dojo/tools/generic/json_parser.py)
DEFECTDOJO_ALLOWED = {
    "title",
    "severity",
    "description",
    "date",
    "cwe",
    "cve",
    "epss_score",
    "epss_percentile",
    "cvssv3",
    "cvssv3_score",
    "cvssv4",
    "cvssv4_score",
    "mitigation",
    "impact",
    "steps_to_reproduce",
    "severity_justification",
    "references",
    "active",
    "verified",
    "false_p",
    "out_of_scope",
    "risk_accepted",
    "under_review",
    "is_mitigated",
    "thread_id",
    "mitigated",
    "numerical_severity",
    "param",
    "payload",
    "line",
    "file_path",
    "component_name",
    "component_version",
    "static_finding",
    "dynamic_finding",
    "scanner_confidence",
    "unique_id_from_tool",
    "vuln_id_from_tool",
    "sast_source_object",
    "sast_sink_object",
    "sast_source_line",
    "sast_source_file_path",
    "nb_occurences",
    "publish_date",
    "service",
    "planned_remediation_date",
    "planned_remediation_version",
    "effort_for_fixing",
    "tags",
    "kev_date",
    "known_exploited",
    "ransomware_used",
    "fix_available",
    "fix_version",
}


@requires_git
def test_defectdojo_report_is_importable_and_masked(leaky_repo, tmp_path: Path) -> None:
    repo, secrets = leaky_repo
    result = scan_target(str(repo))
    (path,) = write_reports(result, tmp_path / "out", ["defectdojo"])
    assert path.name.endswith(".defectdojo.json")
    text = path.read_text(encoding="utf-8")
    for s in secrets:
        assert_no_leak(text, s)
    doc = json.loads(text)
    assert doc["name"] == "LeakLens" and len(doc["findings"]) == 2
    by_rule = {f["vuln_id_from_tool"]: f for f in doc["findings"]}
    for f in doc["findings"]:
        assert {"title", "severity", "description"} <= set(f) <= DEFECTDOJO_ALLOWED
        assert f["severity"] in {"Critical", "High", "Medium", "Low", "Info"}
        assert f["cwe"] == 798 and f["static_finding"] is True
    # final (exposure-adjusted) severity and exposure in the title, per finding
    for finding in result.findings:
        dd = by_rule[finding.rule_id]
        assert dd["severity"] == finding.severity.value.capitalize()
        assert dd["title"].endswith(f"({finding.exposure_status.value})")
        assert f"exposure-{finding.exposure_status.value}" in dd["tags"]


@requires_git
def test_defectdojo_dedup_fields_are_stable_across_scans(leaky_repo) -> None:
    """DefectDojo hashes title+cwe+line+file_path+description: they must not drift."""
    from leaklens.reporting.defectdojo import build_defectdojo

    repo, _ = leaky_repo
    first = build_defectdojo(scan_target(str(repo)))
    commit_file(repo, "README.md", "unrelated change\n", "docs")  # new commit, same leaks
    second = build_defectdojo(scan_target(str(repo)))
    key = ("title", "cwe", "line", "file_path", "description")
    assert [tuple(f[k] for k in key) for f in first["findings"]] == [
        tuple(f[k] for k in key) for f in second["findings"]
    ]


def test_defectdojo_upload_request_and_errors(tmp_path: Path) -> None:
    import httpx

    from leaklens.reporting.defectdojo import (
        DefectDojoError,
        upload_defectdojo,
        upload_summary,
    )

    report = tmp_path / "repo.defectdojo.json"
    report.write_text('{"findings": []}', encoding="utf-8")
    key = "k" + "ey-for-tests"
    seen: dict = {}

    def ok(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["Authorization"]
        seen["body"] = request.content.decode("utf-8", "replace")
        return httpx.Response(
            201, json={"product_id": 7, "statistics": {"after": {"total": {"total": 3}}}}
        )

    with httpx.Client(transport=httpx.MockTransport(ok)) as client:
        resp = upload_defectdojo(report, "http://dd.local/", key, "my-repo", client=client)
    assert seen["url"] == "http://dd.local/api/v2/reimport-scan/"
    assert seen["auth"] == f"Token {key}"
    fields = ("Generic Findings Import", "my-repo", "auto_create_context", "close_old_findings")
    for field in fields:
        assert field in seen["body"]
    assert upload_summary(resp) == {"imported": 3}

    def denied(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Invalid token."})

    with (
        httpx.Client(transport=httpx.MockTransport(denied)) as client,
        pytest.raises(DefectDojoError, match="HTTP 403"),
    ):
        upload_defectdojo(report, "http://dd.local", key, "my-repo", client=client)


def test_defectdojo_upload_cli_prints_link(tmp_path: Path, monkeypatch) -> None:
    from leaklens.reporting import defectdojo

    report = tmp_path / "repo.defectdojo.json"
    report.write_text('{"findings": []}', encoding="utf-8")
    monkeypatch.setattr(
        defectdojo,
        "upload_defectdojo",
        lambda *a, **k: {
            "product_id": 3,
            "engagement_id": 4,
            "test_id": 9,
            "statistics": {"after": {"total": {"total": 5}}},
        },
    )
    res = runner.invoke(
        app,
        ["defectdojo-upload", str(report), "--product", "repo"],
        env={"DD_URL": "http://dd.local/", "DD_API_KEY": "k" + "ey"},
    )
    assert res.exit_code == 0, res.output
    assert "{'imported': 5}" in res.output
    assert "Open: http://dd.local/test/9" in res.output


@requires_git
def test_scan_with_defectdojo_and_open(leaky_repo, tmp_path: Path, monkeypatch) -> None:
    import webbrowser

    from leaklens.reporting import defectdojo

    repo, secrets = leaky_repo
    out = tmp_path / "out"
    # without DD_URL / DD_API_KEY it fails fast, before scanning
    monkeypatch.delenv("DD_URL", raising=False)
    monkeypatch.delenv("DD_API_KEY", raising=False)
    res = runner.invoke(app, ["scan", str(repo), "--out", str(out), "--defectdojo"])
    assert res.exit_code == 2 and "DD_URL" in res.output and not out.exists()

    sent: dict = {}

    def fake_upload(report, url, key, product, *a, **k):
        sent.update(report=report, product=product, text=report.read_text(encoding="utf-8"))
        return {
            "product_id": 1,
            "engagement_id": 1,
            "test_id": 42,
            "statistics": {"after": {"total": {"total": 2}}},
        }

    opened: list[str] = []
    monkeypatch.setattr(defectdojo, "upload_defectdojo", fake_upload)
    monkeypatch.setattr(webbrowser, "open", lambda u: opened.append(u) or True)
    res = runner.invoke(
        app,
        ["scan", str(repo), "--out", str(out), "-f", "json,html", "--defectdojo", "--open"],
        env={"DD_URL": "http://dd.local", "DD_API_KEY": "k" + "ey"},
    )
    assert res.exit_code == 1, res.output  # the gate still decides the exit code
    assert sent["product"] == "leaky" and sent["report"].name == "leaky.defectdojo.json"
    for s in secrets:
        assert_no_leak(sent["text"], s)
    assert "Open: http://dd.local/test/42" in res.output
    assert opened == ["http://dd.local/test/42"]


@requires_git
def test_same_secret_in_two_files_counts_once_as_unique(make_repo) -> None:
    from rich.console import Console

    from leaklens.reporting.terminal import print_summary

    repo = make_repo("copies")
    gh = fakes.make("github-pat", seed=77)
    commit_file(repo, "a.py", f'TOKEN = "{gh}"\n', "a")
    commit_file(repo, "b.py", f'TOKEN = "{gh}"\n', "b")
    result = scan_target(str(repo))
    assert result.summary.total == 2 and result.summary.unique_secrets == 1
    console = Console(record=True, width=200)
    print_summary(result, console)
    text = console.export_text()
    fp = result.findings[0].fingerprint[:6]
    # Each finding row appears once overall and once in its per-branch table,
    # so the same secret id shows up on both rows (2 rows x 2 tables = 4).
    assert text.count(f"#{fp}") == 4  # same id on both rows = same secret
    assert "2 findings = 1 unique secrets" in text
    assert_no_leak(text, gh)
