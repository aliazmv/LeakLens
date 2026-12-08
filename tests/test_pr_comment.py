"""Tests for the GitHub PR comment writer (``leaklens pr-comment``).

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

All network access is mocked with ``httpx.MockTransport``; no test reaches the
internet.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.masking import fingerprint, mask_secret
from leaklens.models import ExposureStatus, Finding, ScanResult, Severity
from leaklens.reporting import pr_comment
from leaklens.reporting.pr_comment import MARKER, post_pr_comment, pr_number_from_event
from tests.conftest import assert_no_leak

runner = CliRunner()
TOKEN = "ghx_" + "a1b2c3d4e5f6g7h8"  # not a real token format, never matches a rule
ENV_BASE = {
    "GITHUB_TOKEN": TOKEN,
    "GITHUB_REPOSITORY": "acme/demo",
}


def _finding(secret: str) -> Finding:
    return Finding(
        id="LL-deadbeef0001",
        rule_id="github-pat",
        rule_name="GitHub Personal Access Token (classic)",
        category="vcs-token",
        secret_masked=mask_secret(secret),
        fingerprint=fingerprint(secret),
        repo="demo",
        file="app.py",
        line=1,
        commit_sha="d" * 40,
        author="dev",
        severity=Severity.CRITICAL,
        exposure_status=ExposureStatus.ACTIVE,
        confidence=0.95,
    )


def _report(tmp_path: Path, secret: str | None = None) -> tuple[Path, str]:
    secret = secret or fakes.make("github-pat", seed=3)
    result = ScanResult(repo="demo", findings=[_finding(secret)])
    path = tmp_path / "demo.json"
    path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return path, secret


def _event(tmp_path: Path, payload: dict) -> Path:
    p = tmp_path / "event.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return p


def _env(tmp_path: Path, event: dict | None = None) -> dict[str, str]:
    env = dict(ENV_BASE)
    if event is not None:
        env["GITHUB_EVENT_PATH"] = str(_event(tmp_path, event))
    return env


PR_EVENT = {"number": 7, "pull_request": {"number": 7, "html_url": "https://example/pull/7"}}


def test_pr_number_from_event() -> None:
    assert pr_number_from_event({"GITHUB_EVENT_PATH": None}) is None
    assert pr_number_from_event({}) is None
    assert pr_number_from_event({"GITHUB_EVENT_PATH": "/missing.json"}) is None


def test_pr_number_requires_pull_request_event(tmp_path: Path) -> None:
    assert pr_number_from_event(_env(tmp_path, PR_EVENT)) == 7
    push = {"ref": "refs/heads/main", "after": "abc", "number": 7}  # no pull_request key
    assert pr_number_from_event(_env(tmp_path, push)) is None


def test_upsert_posts_when_no_marker_comment(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append({"method": request.method, "path": request.url.path})
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(201, json={"id": 1})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert status == "created"
    assert calls[0] == {"method": "GET", "path": "/repos/acme/demo/issues/7/comments"}
    assert calls[1]["method"] == "POST"


def test_upsert_patches_existing_marker_comment(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append({"method": request.method, "path": request.url.path})
        if request.method == "GET":
            return httpx.Response(200, json=[{"id": 42, "body": f"{MARKER} old report"}])
        return httpx.Response(200, json={"id": 42})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert status == "updated"
    assert calls[-1] == {"method": "PATCH", "path": "/repos/acme/demo/issues/comments/42"}


def test_upsert_finds_marker_comment_on_a_later_page(tmp_path: Path) -> None:
    """A busy PR: the LeakLens comment is on page 2, so it must be updated, not duplicated."""
    report, _ = _report(tmp_path)
    calls: list[tuple[str, str]] = []
    page1 = [{"id": i, "body": "review comment"} for i in range(1, 101)]
    page2 = [{"id": 142, "body": f"{MARKER} old report"}]

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if request.method == "GET":
            if request.url.params.get("page") == "2":
                return httpx.Response(200, json=page2)
            assert request.url.params.get("per_page") == "100"
            nxt = "https://api.github.com/repos/acme/demo/issues/7/comments?per_page=100&page=2"
            return httpx.Response(200, json=page1, headers={"Link": f'<{nxt}>; rel="next"'})
        return httpx.Response(200, json={"id": 142})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert status == "updated"
    assert [m for m, _ in calls] == ["GET", "GET", "PATCH"]
    assert calls[-1][1].endswith("/repos/acme/demo/issues/comments/142")


def test_comment_body_is_masked_and_has_marker(tmp_path: Path) -> None:
    secret = fakes.make("github-pat", seed=9)
    report, _ = _report(tmp_path, secret)
    bodies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        bodies.append(json.loads(request.content)["body"])
        return httpx.Response(201, json={"id": 1})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert bodies and MARKER in bodies[0]
    assert "LeakLens" in bodies[0]
    assert_no_leak(bodies[0], secret)
    assert mask_secret(secret) in bodies[0]      # masked value is fine
    assert fingerprint(secret) not in bodies[0]  # secret SHA-256 must not leak


def _capture_body(tmp_path: Path, report: Path, **kwargs) -> str:
    bodies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        bodies.append(json.loads(request.content)["body"])
        return httpx.Response(201, json={"id": 1})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT), **kwargs)
    return bodies[0]


def _risk_report(tmp_path: Path, settings: dict, baselined: bool = False) -> Path:
    f = _finding(fakes.make("github-pat", seed=5)).model_copy(
        update={"severity": Severity.LOW, "risk_score": 85, "baselined": baselined}
    )
    path = tmp_path / "risk.json"
    result = ScanResult(repo="demo", findings=[f], settings=settings)
    path.write_text(result.model_dump_json(), encoding="utf-8")
    return path


def test_comment_gate_uses_risk_threshold_from_report(tmp_path: Path) -> None:
    report = _risk_report(tmp_path, {"fail_on": "high", "fail_on_risk": 80})
    assert "FAILED" in _capture_body(tmp_path, report)


def test_comment_gate_risk_override_and_baseline(tmp_path: Path) -> None:
    report = _risk_report(tmp_path, {"fail_on": "high"})
    assert "PASSED" in _capture_body(tmp_path, report)
    assert "FAILED" in _capture_body(tmp_path, report, fail_on_risk=80)
    accepted = _risk_report(tmp_path, {"fail_on": "high", "fail_on_risk": 80}, baselined=True)
    assert "PASSED" in _capture_body(tmp_path, accepted)


def test_fork_403_returns_warning_status(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(403, json={"message": "Resource not accessible by integration"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert status == "fork-read-only"


def test_timeout_returns_warning_status(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, PR_EVENT))
    assert status == "request-failed"


def test_non_pull_request_event_makes_no_requests(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"no request expected, got {request.method} {request.url}")

    push = {"ref": "refs/heads/main", "after": "abc"}
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = post_pr_comment(report, client=client, env=_env(tmp_path, push))
    assert status == "not-a-pull-request"


def test_missing_configuration_returns_status(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)
    status = post_pr_comment(report, env={"GITHUB_EVENT_PATH": str(_event(tmp_path, PR_EVENT))})
    assert status == "missing-configuration"


def test_cli_warning_does_not_fail_job(tmp_path: Path, monkeypatch) -> None:
    report, _ = _report(tmp_path)
    monkeypatch.setattr(pr_comment, "post_pr_comment", lambda *a, **k: "fork-read-only")
    res = runner.invoke(app, ["pr-comment", str(report)], env=ENV_BASE)
    assert res.exit_code == 0, res.output
    assert "::warning" in res.output
    assert TOKEN not in res.output


def test_cli_never_prints_the_token(tmp_path: Path, monkeypatch) -> None:
    report, _ = _report(tmp_path)
    for status in ("created", "updated", "fork-read-only", "request-failed", "http-error",
                   "not-a-pull-request", "missing-configuration"):
        monkeypatch.setattr(pr_comment, "post_pr_comment", lambda *a, k=status, **_: k)
        res = runner.invoke(app, ["pr-comment", str(report)], env=ENV_BASE)
        assert res.exit_code == 0
        assert TOKEN not in res.output
