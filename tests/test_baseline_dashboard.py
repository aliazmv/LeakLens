"""Dashboard API integration for baseline mode.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

Checks ``/api/findings?baselined=`` and the ``new`` / ``baselined`` counters in
``/api/overview``, and that the baseline filter composes with the existing exposure and
severity filters instead of replacing them.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from leaklens import baseline as bl
from leaklens import fakes
from leaklens.baseline import Baseline
from leaklens.dashboard.app import create_app
from leaklens.reporting.json_report import write_json
from leaklens.scanner import Scanner, ScanOptions
from tests.conftest import commit_file, requires_git


@pytest.fixture
def client(make_repo, tmp_path: Path) -> TestClient:
    """Dashboard over one report: app.py baselined, other.py new, gone.py archived."""
    repo = make_repo("dash")
    first = fakes.make("github-pat", seed=91)
    second = fakes.make("slack-webhook", seed=92)
    third = fakes.make("stripe-live-secret-key", seed=93)
    commit_file(repo, "app.py", f'TOKEN = "{first}"\n', "a")
    commit_file(repo, "other.py", f'URL = "{second}"\n', "b")
    commit_file(repo, "gone.py", f'KEY = "{third}"\n', "c")
    commit_file(repo, "gone.py", None, "remove")

    plain = Scanner().scan(str(repo))
    entries = [bl.adopt(f) for f in plain.findings if f.file == "app.py"]
    result = Scanner(options=ScanOptions(baseline=Baseline(entries=entries))).scan(str(repo))
    reports = tmp_path / "reports"
    write_json(result, reports / "dash.json")
    return TestClient(create_app(reports))


def files(payload: dict) -> set[str]:
    return {row["file"] for row in payload["findings"]}


def test_overview_reports_new_and_baselined(client: TestClient) -> None:
    body = client.get("/api/overview").json()
    assert body["total"] == 3
    assert body["new"] == 2 and body["baselined"] == 1
    # existing counters keep working
    assert body["active"] == 2 and body["archived"] == 1
    assert body["by_severity"]["critical"] >= 1


def test_findings_baselined_false_returns_only_new(client: TestClient) -> None:
    body = client.get("/api/findings", params={"baselined": "false"}).json()
    assert files(body) == {"other.py", "gone.py"}
    assert all(row["baselined"] is False for row in body["findings"])


def test_findings_baselined_true_returns_only_accepted(client: TestClient) -> None:
    body = client.get("/api/findings", params={"baselined": "true"}).json()
    assert files(body) == {"app.py"}
    assert all(row["baselined"] is True for row in body["findings"])


def test_findings_without_the_filter_returns_everything(client: TestClient) -> None:
    assert client.get("/api/findings").json()["total"] == 3


def test_baseline_filter_composes_with_exposure_and_severity(client: TestClient) -> None:
    archived = client.get(
        "/api/findings", params={"baselined": "false", "exposure": "archived"}
    ).json()
    assert files(archived) == {"gone.py"}

    active = client.get(
        "/api/findings", params={"baselined": "false", "exposure": "active"}
    ).json()
    assert files(active) == {"other.py"}

    none = client.get(
        "/api/findings", params={"baselined": "true", "severity": "low"}
    ).json()
    assert none["total"] == 0 and none["findings"] == []


def test_report_summary_exposes_the_split(client: TestClient) -> None:
    [row] = client.get("/api/reports").json()
    assert row["summary"]["new"] == 2 and row["summary"]["baselined"] == 1


def test_finding_detail_carries_the_baseline_state(client: TestClient) -> None:
    [row] = client.get("/api/findings", params={"baselined": "true"}).json()["findings"]
    assert row["baselined"] is True
    assert row["exposure_status"] in {"active", "archived"}
    assert "secret_masked" in row and "fingerprint" in row


@requires_git
def test_branch_exposure_is_still_reported_after_a_baseline_scan(make_repo, tmp_path: Path):
    """A secret removed from HEAD but alive on a branch stays active, baselined or not."""
    repo = make_repo("branches")
    token = fakes.make("github-pat", seed=94)
    commit_file(repo, "app.py", f'TOKEN = "{token}"\n', "add token")
    git_branch = ["git", "-C", str(repo)]
    import subprocess

    subprocess.run([*git_branch, "checkout", "-q", "-b", "release"], check=True)
    subprocess.run([*git_branch, "checkout", "-q", "main"], check=True)
    commit_file(repo, "app.py", "TOKEN = None\n", "remove from main")

    result = Scanner().scan(str(repo))
    [finding] = result.findings
    assert finding.exposure_status.value == "active"
    assert finding.active_refs == ["release"]
    assert finding.impact_radius.in_head is False

    reports = tmp_path / "reports"
    write_json(result, reports / "branches.json")
    row = TestClient(create_app(reports)).get("/api/findings").json()["findings"][0]
    assert row["active_refs"] == ["release"]
    assert row["impact_radius"]["in_head"] is False
