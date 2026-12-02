"""Scans started from the dashboard: request guards, target validation and the full flow.

Author/Owner: Ali Azimzada (UX, Dashboard & Documentation)
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from leaklens import fakes
from leaklens.dashboard.app import create_app
from leaklens.dashboard.jobs import validate_target
from tests.conftest import assert_no_leak, commit_file, requires_git

LOCAL = "http://127.0.0.1:8000"
HDR = {"X-LeakLens": "scan"}
DD_KEY = "dd" + "-key-for-tests"
TG_TOKEN = "123" + ":tg-test"


def _client(tmp_path: Path, allow_scan: bool = True, base: str = LOCAL) -> TestClient:
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    return TestClient(create_app(reports, allow_scan=allow_scan), base_url=base)


def _wait(client: TestClient, job_id: str, timeout: float = 60.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        job = client.get(f"/api/scans/{job_id}").json()
        if job["status"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


@pytest.fixture
def secret_repo(make_repo) -> tuple[Path, list[str]]:
    repo = make_repo("webapp")
    gh = fakes.make("github-pat", seed=33)
    aws = fakes.make("aws-access-key-id", seed=33)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "token")
    commit_file(repo, "cfg.py", f'KEY = "{aws}"\n', "key")
    commit_file(repo, "cfg.py", None, "drop key")
    return repo, [gh, aws]


def test_target_validation() -> None:
    assert validate_target(" github.com/org/repo ") == "https://github.com/org/repo"
    assert validate_target("https://gitlab.example.org:8443/g/sub/r.git") == (
        "https://gitlab.example.org:8443/g/sub/r.git"
    )
    bad = [
        "",
        "-oProxyCommand=calc",
        "--upload-pack=touch /tmp/x",
        "ext::sh -c id",
        "file:///etc",
        "http://github.com/o/r",
        "git@github.com:o/r.git",
        "https://github.com/o/r; rm -rf /",
        "relative/path",
        "https://x/" + "a" * 400,
    ]
    for target in bad:
        with pytest.raises(ValueError):
            validate_target(target)


def test_scanning_disabled_by_default(tmp_path: Path) -> None:
    client = _client(tmp_path, allow_scan=False)
    assert client.get("/api/scans/config").json() == {"enabled": False}
    r = client.post("/api/scans", json={"target": "github.com/o/r"}, headers=HDR)
    assert r.status_code == 404


def test_request_guards(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DD_URL", "http://user:pw@dd.local:9080/")
    monkeypatch.setenv("DD_API_KEY", DD_KEY)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TG_TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "42")
    client = _client(tmp_path)
    cfg = client.get("/api/scans/config")
    assert cfg.status_code == 200
    body = cfg.json()
    assert body["enabled"] and body["defectdojo"] and "telegram" in body["channels"]
    assert body["defectdojo_url"] == "http://dd.local:9080"  # no user:password
    for value in (DD_KEY, TG_TOKEN, "pw@"):
        assert value not in cfg.text

    ok = {"target": "github.com/o/r"}
    assert client.post("/api/scans", json=ok).status_code == 403  # no custom header
    r = client.post("/api/scans", json=ok, headers={**HDR, "Origin": "https://evil.example"})
    assert r.status_code == 403  # cross-site page
    rebind = _client(tmp_path, base="http://attacker.example:8000")  # DNS rebinding
    assert rebind.post("/api/scans", json=ok, headers=HDR).status_code == 403
    assert rebind.get("/api/scans/config").status_code == 403
    r = client.post("/api/scans", json={"target": "--upload-pack=x"}, headers=HDR)
    assert r.status_code == 400 and "https://" in r.json()["detail"]
    r = client.post("/api/scans", json={**ok, "notify": ["slack"]}, headers=HDR)
    assert r.status_code == 400 and "not configured" in r.json()["detail"]
    assert client.get("/api/scans/nope").status_code == 404


@requires_git
def test_full_flow_scan_defectdojo_and_alert(secret_repo, tmp_path: Path, monkeypatch) -> None:
    from leaklens import notify
    from leaklens.reporting import defectdojo

    repo, secrets = secret_repo
    monkeypatch.setenv("DD_URL", "http://dd.local:9080")
    monkeypatch.setenv("DD_API_KEY", DD_KEY)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TG_TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "42")
    uploaded: dict = {}

    def fake_upload(path, url, key, product, *a, **k):
        uploaded.update(text=Path(path).read_text(encoding="utf-8"), product=product, key=key)
        return {"product_id": 1, "test_id": 7, "statistics": {"after": {"total": {"total": 2}}}}

    sent: list = []
    monkeypatch.setattr(defectdojo, "upload_defectdojo", fake_upload)
    monkeypatch.setattr(
        notify,
        "send",
        lambda ch, alert, env=None, client=None: sent.append(
            (ch, notify.render_text(alert, "telegram"))
        ),
    )

    client = _client(tmp_path)
    r = client.post(
        "/api/scans",
        headers=HDR,
        json={"target": str(repo), "defectdojo": True, "notify": ["telegram"]},
    )
    assert r.status_code == 202, r.text
    job = _wait(client, r.json()["id"])
    assert job["status"] == "done", job
    assert [s["key"] for s in job["steps"]] == ["scan", "report", "defectdojo", "alert"]
    assert all(s["state"] == "done" for s in job["steps"]), job["steps"]
    assert job["report_id"] == "webapp" and job["result"]["total"] == 2
    assert job["result"]["active"] == 1 and job["result"]["archived"] == 1
    assert job["links"]["DefectDojo"] == "http://dd.local:9080/test/7"
    assert uploaded["product"] == "webapp" and uploaded["key"] == DD_KEY
    assert sent and sent[0][0] == "telegram" and "http://dd.local:9080/test/7" in sent[0][1]

    # the new repository is in the dashboard right away
    assert "webapp" in [x["id"] for x in client.get("/api/reports").json()]
    assert client.get("/api/scans/latest").json()["id"] == job["id"]
    assert (tmp_path / "reports" / "webapp.html").is_file()
    assert not list((tmp_path / "reports").glob("*.defectdojo.json"))  # kept out of the folder

    everything = json.dumps(job) + uploaded["text"] + "".join(t for _, t in sent)
    everything += client.get("/api/findings").text
    for s in secrets:
        assert_no_leak(everything, s)


@requires_git
def test_one_scan_at_a_time(secret_repo, tmp_path: Path, monkeypatch) -> None:
    from leaklens import scanner

    repo, _ = secret_repo
    gate = threading.Event()
    real_scan = scanner.Scanner.scan

    def slow_scan(self, target):
        gate.wait(10)
        return real_scan(self, target)

    monkeypatch.setattr(scanner.Scanner, "scan", slow_scan)
    client = _client(tmp_path)
    first = client.post("/api/scans", json={"target": str(repo)}, headers=HDR)
    assert first.status_code == 202
    assert client.get("/api/scans/config").json()["busy"] is True
    second = client.post("/api/scans", json={"target": str(repo)}, headers=HDR)
    assert second.status_code == 409
    gate.set()
    assert _wait(client, first.json()["id"])["status"] == "done"
    again = client.post("/api/scans", json={"target": str(repo)}, headers=HDR)
    assert again.status_code == 202
    _wait(client, again.json()["id"])


@requires_git
def test_clone_failure_is_reported_quickly(tmp_path: Path) -> None:
    client = _client(tmp_path)
    r = client.post(
        "/api/scans", json={"target": "https://127.0.0.1:1/org/missing.git"}, headers=HDR
    )
    assert r.status_code == 202
    job = _wait(client, r.json()["id"], timeout=60)
    assert job["status"] == "failed"
    clone = job["steps"][0]
    assert clone["key"] == "clone" and clone["state"] == "failed"
    assert "clone failed" in job["error"]
