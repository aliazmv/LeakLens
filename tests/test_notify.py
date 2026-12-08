"""Alerts to Telegram / Slack / Discord / webhooks: content, masking, delivery and CLI.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Delivery is tested twice: with ``httpx.MockTransport`` (exact requests) and end-to-end
over real HTTP against a local server, so no test ever reaches the internet.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.models import ExposureStatus, Finding, ScanResult, Severity
from leaklens.notify import (
    LIMITS,
    NotifyError,
    build_alert,
    ci_run_url,
    fit_text,
    missing_env,
    parse_channels,
    render_text,
    send,
    should_notify,
    webhook_payload,
)
from leaklens.scanner import scan_target
from tests.conftest import assert_no_leak, commit_file, requires_git

runner = CliRunner()
TOKEN = "123" + ":test-token"  # not a real token format, never matches a rule
TG_ENV = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "42"}


def _finding(i: int, sev: str = "high", exposure: str = "active", fp: str | None = None,
             file: str = "app.py") -> Finding:
    return Finding(
        id=f"f{i}", rule_id="github-pat", rule_name="GitHub Token", category="vcs",
        secret_masked="ghp_****Zz", fingerprint=fp or f"{i:02x}" * 32, repo="repo", file=file,
        line=i + 1, commit_sha="a" * 40, author="dev", severity=Severity(sev),
        exposure_status=ExposureStatus(exposure), confidence=0.9,
    )


def _result(findings: list[Finding], repo: str = "repo") -> ScanResult:
    return ScanResult(repo=repo, findings=findings)


@pytest.fixture
def leaky_repo(make_repo) -> tuple[Path, list[str]]:
    repo = make_repo("leaky")
    gh = fakes.make("github-pat", seed=5)
    tg = fakes.make("telegram-bot-token", seed=5)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "token")
    commit_file(repo, "bot.py", f'BOT = "{tg}"\n', "bot")
    commit_file(repo, "bot.py", None, "drop bot")
    return repo, [gh, tg]


class _Hook:
    """A tiny local HTTP server that records requests and answers like Telegram."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, str]] = []
        hook = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, body: bytes) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", 0))
                hook.requests.append(("POST", self.path, self.rfile.read(n).decode("utf-8")))
                self._reply(b'{"ok": true}')

            def do_GET(self) -> None:
                hook.requests.append(("GET", self.path, ""))
                chat = {"id": 777, "type": "private", "first_name": "Ali"}
                self._reply(json.dumps({"ok": True, "result": [
                    {"update_id": 1, "message": {"chat": chat, "text": "hi"}}]}).encode())

            def log_message(self, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def hook():
    h = _Hook()
    yield h
    h.close()


# ------------------------------------------------------------------ pure logic


def test_channel_parsing_env_and_triggers() -> None:
    assert parse_channels(" Telegram, slack,telegram ") == ["telegram", "slack"]
    assert parse_channels(None) == []
    with pytest.raises(ValueError, match="unknown alert channel"):
        parse_channels("pager")
    assert missing_env(["telegram", "webhook"], {"TELEGRAM_BOT_TOKEN": "x"}) == [
        "TELEGRAM_CHAT_ID", "LEAKLENS_WEBHOOK_URL"]
    assert should_notify("findings", 1, False) and not should_notify("findings", 0, False)
    assert should_notify("fail", 3, True) and not should_notify("fail", 3, False)
    assert should_notify("always", 0, False)
    with pytest.raises(ValueError):
        should_notify("sometimes", 0, False)


def test_ci_run_links() -> None:
    gh = {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r",
          "GITHUB_RUN_ID": "9"}
    assert ci_run_url(gh) == "https://github.com/o/r/actions/runs/9"
    assert ci_run_url({"CI_PIPELINE_URL": "https://gl/p/1"}) == "https://gl/p/1"
    assert ci_run_url({"BUILD_URL": "https://ci/job/2/"}) == "https://ci/job/2/"
    assert ci_run_url({}) is None


def test_alert_ranks_active_critical_first_and_counts_unique_secrets() -> None:
    same = "f" * 64
    findings = [
        _finding(1, "medium", "archived"),
        _finding(2, "critical", "archived"),
        _finding(3, "critical", "active"),
        _finding(4, "high", "active", fp=same, file="a.py"),
        _finding(5, "high", "active", fp=same, file="b.py"),  # same secret, second file
    ]
    alert = build_alert([_result(findings)], True, "Policy gate FAILED", "high", top=3)
    assert [f.id for f in alert.top] == ["f3", "f2", "f4"]
    assert alert.total == 5 and alert.unique == 4 and alert.more == 1
    assert (alert.active, alert.archived, alert.status) == (3, 2, "failed")
    text = render_text(alert, "plain")
    assert "5 findings" in text and "4 unique secrets" in text
    assert "critical 2" in text and "+ 1 more in the report" in text
    assert "#030303" in text  # short fingerprint id

    clean = build_alert([_result([])], False, "Policy gate PASSED", "high")
    assert clean.status == "clean" and "No secrets found." in render_text(clean)


def test_repository_text_is_escaped_for_every_target() -> None:
    evil = _finding(1, "critical", file="<b>x</b>_*@everyone*.py")
    alert = build_alert([_result([evil], repo="r&d")], True, "FAILED <now>", "high")
    tg = render_text(alert, "telegram")
    assert "<b>x</b>" not in tg and "&lt;b&gt;x&lt;/b&gt;" in tg and "r&amp;d" in tg
    assert "&lt;now&gt;" in render_text(alert, "slack")
    assert "\\*@everyone\\*" not in render_text(alert, "discord")  # inside a code span
    assert "`<b>x</b>_*@everyone*.py:2`" in render_text(alert, "discord")


def test_branch_name_in_exposure_is_escaped() -> None:
    """Git allows & < > in branch names; Telegram's HTML parser rejects a raw "&b"."""
    f = _finding(1, "critical")
    f.active_refs = ["feature/a&b<x>"]
    f.impact_radius.in_head = False
    alert = build_alert([_result([f])], True, "Policy gate FAILED", "high")
    tg = render_text(alert, "telegram")
    assert "active on feature/a&amp;b&lt;x&gt;" in tg and "a&b<x>" not in tg
    assert "a&amp;b&lt;x&gt;" in render_text(alert, "slack")


def test_branch_name_with_a_pipe_keeps_the_markdown_table() -> None:
    from leaklens.reporting.markdown import render_markdown
    from leaklens.reporting.policy import evaluate_gate

    f = _finding(1, "critical")
    f.active_refs = ["fix|table"]
    f.impact_radius.in_head = False
    result = _result([f])
    md = render_markdown([result], evaluate_gate(result, "high"))
    row = next(line for line in md.splitlines() if line.startswith("| ") and "app.py" in line)
    assert r"active@fix\|table" in row and row.count(" | ") == 6


def test_messages_fit_the_service_limits() -> None:
    many = [_finding(i, "critical", file="deep/" * 30 + f"f{i}.py") for i in range(60)]
    alert = build_alert([_result(many)], True, "Policy gate FAILED", "high", top=60)
    for style in ("telegram", "slack", "discord"):
        text = fit_text(alert, style, LIMITS[style])
        assert len(text) <= LIMITS[style]
        assert "more in the report" in text


@requires_git
def test_alert_content_never_contains_a_full_secret(leaky_repo) -> None:
    repo, secrets = leaky_repo
    result = scan_target(str(repo))
    assert len(result.findings) >= 2
    alert = build_alert([result], True, "Policy gate FAILED", "high")
    outputs = [render_text(alert, s) for s in ("telegram", "slack", "discord", "plain")]
    outputs.append(json.dumps(webhook_payload(alert)))
    for text in outputs:
        for s in secrets:
            assert_no_leak(text, s)
    payload = webhook_payload(alert)
    assert payload["status"] == "failed" and payload["summary"]["total"] == len(result.findings)
    assert {"rule_id", "secret_masked", "exposure", "fingerprint_short"} <= set(
        payload["top_findings"][0])


# ------------------------------------------------------------------ delivery


def test_telegram_request_and_errors_never_reveal_the_token() -> None:
    alert = build_alert([_result([_finding(1, "critical")])], True, "FAILED", "high")
    seen: dict = {}

    def ok(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["json"] = json.loads(request.content)
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(ok)) as client:
        send("telegram", alert, TG_ENV, client)
    assert seen["path"] == f"/bot{TOKEN}/sendMessage"
    assert seen["json"]["chat_id"] == "42" and seen["json"]["parse_mode"] == "HTML"
    assert "<b>CRITICAL</b>" in seen["json"]["text"]

    def denied(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"ok": False, "description": "Unauthorized"})

    with (
        httpx.Client(transport=httpx.MockTransport(denied)) as client,
        pytest.raises(NotifyError) as err,
    ):
        send("telegram", alert, TG_ENV, client)
    assert "HTTP 401 Unauthorized" in str(err.value) and TOKEN not in str(err.value)

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}")

    with (
        httpx.Client(transport=httpx.MockTransport(down)) as client,
        pytest.raises(NotifyError) as err,
    ):
        send("telegram", alert, TG_ENV, client)
    assert "ConnectError" in str(err.value) and TOKEN not in str(err.value)

    with pytest.raises(NotifyError, match="set TELEGRAM_CHAT_ID"):
        send("telegram", alert, {"TELEGRAM_BOT_TOKEN": TOKEN})


def test_slack_discord_and_webhook_requests() -> None:
    alert = build_alert([_result([_finding(1, "critical")])], True, "FAILED", "high")
    got: dict[str, dict] = {}

    def record(request: httpx.Request) -> httpx.Response:
        got[request.url.host] = json.loads(request.content)
        return httpx.Response(204 if request.url.host == "discord.test" else 200)

    env = {"SLACK_WEBHOOK_URL": "https://slack.test/h", "DISCORD_WEBHOOK_URL":
           "https://discord.test/h", "LEAKLENS_WEBHOOK_URL": "https://hook.test/h"}
    with httpx.Client(transport=httpx.MockTransport(record)) as client:
        for ch in ("slack", "discord", "webhook"):
            send(ch, alert, env, client)
    assert "*CRITICAL*" in got["slack.test"]["text"]
    assert got["discord.test"]["allowed_mentions"] == {"parse": []}
    assert got["hook.test"]["tool"] == "LeakLens" and got["hook.test"]["text"]

    with (
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as client,
        pytest.raises(NotifyError) as err,
    ):
        send("slack", alert, env, client)
    assert "HTTP 404" in str(err.value) and "slack.test" not in str(err.value)


# ------------------------------------------------------------------ CLI


@requires_git
def test_scan_notify_fails_fast_without_configuration(leaky_repo, tmp_path: Path,
                                                      monkeypatch) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "out"
    for var in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(var, raising=False)
    res = runner.invoke(app, ["scan", str(repo), "--out", str(out), "--notify", "telegram"])
    assert res.exit_code == 2 and "TELEGRAM_BOT_TOKEN" in res.output and not out.exists()
    res = runner.invoke(app, ["scan", str(repo), "--out", str(out), "--notify", "pager"])
    assert res.exit_code == 2 and "unknown alert channel" in res.output


@requires_git
def test_scan_sends_alerts_over_http_end_to_end(leaky_repo, hook, tmp_path: Path) -> None:
    repo, secrets = leaky_repo
    env = {**TG_ENV, "TELEGRAM_API_URL": hook.url, "LEAKLENS_WEBHOOK_URL": hook.url + "/hook",
           "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r",
           "GITHUB_RUN_ID": "77"}
    res = runner.invoke(
        app, ["scan", str(repo), "--out", str(tmp_path / "out"), "--notify", "telegram,webhook"],
        env=env,
    )
    assert res.exit_code == 1, res.output          # the gate still decides the exit code
    assert "Alert sent: telegram" in res.output and "Alert sent: webhook" in res.output
    paths = [p for _, p, _ in hook.requests]
    assert paths == [f"/bot{TOKEN}/sendMessage", "/hook"]
    tg = json.loads(hook.requests[0][2])
    assert "LeakLens" in tg["text"] and "actions/runs/77" in tg["text"]
    for _, _, body in hook.requests:
        for s in secrets:
            assert_no_leak(body, s)
    assert TOKEN not in res.output


@requires_git
def test_failed_alert_is_only_a_warning(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    with socket.socket() as s:  # a port that nothing listens on
        s.bind(("127.0.0.1", 0))
        dead = f"http://127.0.0.1:{s.getsockname()[1]}/secret-path"
    res = runner.invoke(
        app, ["scan", str(repo), "--out", str(tmp_path / "out"), "--notify", "webhook"],
        env={"LEAKLENS_WEBHOOK_URL": dead},
    )
    assert res.exit_code == 1, res.output
    assert "alert not sent - webhook: request failed" in res.output
    assert "secret-path" not in res.output


@requires_git
def test_notify_command_from_report_and_test_mode(leaky_repo, hook, tmp_path: Path,
                                                  monkeypatch) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "out"
    runner.invoke(app, ["scan", str(repo), "--out", str(out), "--format", "json", "-q"])
    report = out / "leaky.json"
    env = {**TG_ENV, "TELEGRAM_API_URL": hook.url}

    res = runner.invoke(app, ["notify", str(report), "--to", "telegram", "--link",
                              "DefectDojo=http://dd.local/test/9"], env=env)
    assert res.exit_code == 0, res.output
    assert "http://dd.local/test/9" in json.loads(hook.requests[-1][2])["text"]

    # --notify-on fail only alerts when the gate fails; a disabled gate never fails
    sent = len(hook.requests)
    res = runner.invoke(app, ["notify", str(report), "--to", "telegram", "--fail-on",
                              "none", "--notify-on", "fail"], env=env)
    assert res.exit_code == 0 and "alert skipped" in res.output
    assert len(hook.requests) == sent

    # --test without a chat id lists the chats that wrote to the bot
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    res = runner.invoke(app, ["notify", "--test", "--to", "telegram"],
                        env={"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_API_URL": hook.url})
    assert "777 (Ali)" in res.output and res.exit_code == 2
    res = runner.invoke(app, ["notify", "--test", "--to", "telegram"], env=env)
    assert res.exit_code == 0 and "Test alert sent: telegram" in res.output
