"""Tests for the FastAPI dashboard API.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from datetime import UTC

from fastapi.testclient import TestClient

from leaklens.dashboard.app import create_app
from leaklens.demo import build_demo_repo, demo_secrets
from leaklens.reporting import write_reports
from leaklens.scanner import scan_target
from tests.conftest import assert_no_leak, requires_git


@pytest.fixture(scope="module")
def client(tmp_path_factory: pytest.TempPathFactory) -> TestClient:
    root = tmp_path_factory.mktemp("dash")
    repo = root / "demo-repo"
    build_demo_repo(repo)
    reports = root / "reports"
    write_reports(scan_target(str(repo)), reports, ["json"])
    (reports / "leaklens-multi-summary.json").write_text('{"repos": []}', "utf-8")
    (reports / "broken.json").write_text("{not json", "utf-8")
    return TestClient(create_app(reports))


@requires_git
def test_index_and_security_headers(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200 and "LeakLens" in res.text
    assert "default-src 'self'" in res.headers["content-security-policy"]
    assert client.get("/static/app.js").status_code == 200


@requires_git
def test_reports_and_overview(client: TestClient) -> None:
    reports = client.get("/api/reports").json()
    assert [r["id"] for r in reports] == ["demo-repo"]  # summary + broken files skipped
    ov = client.get("/api/overview").json()
    assert ov["total"] == 14 and ov["active"] == 8 and ov["archived"] == 6
    # New format includes risk fields
    assert "risk_score" in ov and "risk_classification" in ov
    split = ov["severity_by_exposure"]
    assert sum(v["active"] + v["archived"] for v in split.values()) == 14
    assert client.get("/api/reports/demo-repo").json()["repo"] == "demo-repo"
    assert client.get("/api/reports/..%2F..%2Fetc").status_code == 404


@requires_git
def test_findings_filters(client: TestClient) -> None:
    all_ = client.get("/api/findings").json()
    assert all_["total"] == 14
    crit = client.get("/api/findings", params={"severity": ["critical"]}).json()
    assert crit["total"] and all(f["severity"] == "critical" for f in crit["findings"])
    arch = client.get("/api/findings", params={"exposure": "archived"}).json()
    assert arch["total"] == 6
    q = client.get("/api/findings", params={"q": "settings.py"}).json()
    assert {f["rule_id"] for f in q["findings"]} == {"aws-access-key-id", "aws-secret-access-key"}
    for s in demo_secrets().values():
        assert_no_leak(client.get("/api/findings").text, s)


@requires_git
def test_remediation_endpoints(client: TestClient) -> None:
    assert client.get("/api/remediation/aws").json()["title"].startswith("Rotate")
    assert len(client.get("/api/remediation").json()) >= 10


def test_missing_reports_dir_is_empty(tmp_path: Path) -> None:
    c = TestClient(create_app(tmp_path / "nope"))
    assert c.get("/api/reports").json() == []
    assert c.get("/api/overview").json()["total"] == 0


def test_timeline_buckets_cover_every_period() -> None:
    from datetime import datetime
    from types import SimpleNamespace

    from leaklens.dashboard.app import _timeline

    def f(y: int, m: int, exposure: str) -> SimpleNamespace:
        d = datetime(y, m, 15, tzinfo=UTC)
        return SimpleNamespace(first_seen_date=d, commit_date=d,
                               exposure_status=SimpleNamespace(value=exposure))

    # > 3 years and the last month earlier in the year than the first: yearly buckets
    t = _timeline([f(2019, 11, "active"), f(2026, 3, "archived"), f(2022, 6, "active")])
    assert t["granularity"] == "year"
    assert [b["period"] for b in t["buckets"]] == [str(y) for y in range(2019, 2027)]
    assert sum(b["active"] + b["archived"] for b in t["buckets"]) == 3
    # short span: monthly buckets with empty months filled in
    t = _timeline([f(2025, 11, "active"), f(2026, 2, "active")])
    assert [b["period"] for b in t["buckets"]] == ["2025-11", "2025-12", "2026-01", "2026-02"]
    assert _timeline([])["buckets"] == []
