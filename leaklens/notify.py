"""Scan alerts to chat apps and webhooks: Telegram, Slack, Discord and a generic webhook.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Opt-in (``--notify`` on ``scan`` / ``scan-multi``, or ``leaklens notify``). Configuration
comes only from environment variables, so tokens never land in shell history, process
lists or CI logs:

==========  =======================================================================
telegram    ``TELEGRAM_BOT_TOKEN``, ``TELEGRAM_CHAT_ID`` (optional ``TELEGRAM_API_URL``
            for a self-hosted Bot API server)
slack       ``SLACK_WEBHOOK_URL`` (incoming webhook)
discord     ``DISCORD_WEBHOOK_URL``
webhook     ``LEAKLENS_WEBHOOK_URL``: JSON POST with a ``text`` field, so Mattermost /
            Rocket.Chat hooks work as-is and n8n / Zapier / SOAR flows get the full data
==========  =======================================================================

Security:

* messages carry only masked values and short fingerprints, like every LeakLens output;
* bot tokens and webhook URLs are credentials themselves, so error messages never contain
  the request URL, and ``httpx`` request logging (which prints URLs) is silenced;
* text from the scanned repository (file names, rule names) is escaped for each target,
  and Discord mentions are disabled, so a crafted file name cannot ping ``@everyone``;
* every request has a timeout; a failed alert is reported as a warning and never changes
  the scan's exit code.
"""

from __future__ import annotations

import html
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from leaklens import __version__
from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    Finding,
    ScanResult,
    Severity,
    summarize,
)

CHANNELS: tuple[str, ...] = ("telegram", "slack", "discord", "webhook")
NOTIFY_ON: tuple[str, ...] = ("findings", "fail", "always")
REQUIRED_ENV: dict[str, tuple[str, ...]] = {
    "telegram": ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"),
    "slack": ("SLACK_WEBHOOK_URL",),
    "discord": ("DISCORD_WEBHOOK_URL",),
    "webhook": ("LEAKLENS_WEBHOOK_URL",),
}
#: hard message limits of each service (characters)
LIMITS: dict[str, int] = {"telegram": 4096, "slack": 3900, "discord": 2000, "webhook": 8000}
TELEGRAM_API = "https://api.telegram.org"
DEFAULT_TIMEOUT = 10.0

_STATUS_ICON = {"failed": "\U0001f534", "findings": "\U0001f7e0", "clean": "\U0001f7e2"}


class NotifyError(RuntimeError):
    """An alert could not be delivered. The message never contains tokens or URLs."""


@dataclass
class Alert:
    """Everything an alert says, computed once and rendered per channel."""

    subject: str
    status: str  # failed | findings | clean
    gate_message: str
    threshold: str
    total: int = 0
    unique: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    active: int = 0
    archived: int = 0
    repos: list[str] = field(default_factory=list)
    advisories: int = 0
    top: list[Finding] = field(default_factory=list)
    more: int = 0
    links: dict[str, str] = field(default_factory=dict)
    test: bool = False


def parse_channels(value: str | None) -> list[str]:
    """Parse ``telegram,slack`` into a validated, de-duplicated list."""
    if not value:
        return []
    out: list[str] = []
    for part in value.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in CHANNELS:
            raise ValueError(f"unknown alert channel '{name}' (choose from {', '.join(CHANNELS)})")
        if name not in out:
            out.append(name)
    return out


def missing_env(channels: list[str], env: Mapping[str, str] | None = None) -> list[str]:
    """Return the environment variables the given channels still need."""
    env = os.environ if env is None else env
    return [var for ch in channels for var in REQUIRED_ENV[ch] if not env.get(var)]


def should_notify(notify_on: str, total: int, gate_violated: bool) -> bool:
    """Decide whether a scan result is worth an alert."""
    if notify_on not in NOTIFY_ON:
        raise ValueError(f"--notify-on must be one of {', '.join(NOTIFY_ON)}")
    if notify_on == "always":
        return True
    if notify_on == "fail":
        return gate_violated
    return total > 0


def ci_run_url(env: Mapping[str, str] | None = None) -> str | None:
    """Link to the current CI run (GitHub Actions, GitLab CI, Jenkins), if any."""
    env = os.environ if env is None else env
    if env.get("GITHUB_RUN_ID") and env.get("GITHUB_REPOSITORY"):
        server = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        return f"{server}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    return env.get("CI_PIPELINE_URL") or env.get("BUILD_URL") or None


def _priority(f: Finding) -> tuple[int, int, int, float]:
    """Highest risk first; severity, exposure and confidence break ties."""
    return (
        f.risk_score, f.severity.rank, f.exposure_status == ExposureStatus.ACTIVE, f.confidence
    )


def build_alert(
    results: list[ScanResult],
    gate_violated: bool,
    gate_message: str,
    threshold: str,
    links: Mapping[str, str] | None = None,
    top: int = 3,
) -> Alert:
    """Summarise one or many scan results into an :class:`Alert`."""
    findings = [f for r in results for f in r.findings]
    summary = summarize("", findings)
    # one line per secret: the same value in several files is one thing to rotate
    seen: set[str] = set()
    ranked: list[Finding] = []
    for f in sorted(findings, key=_priority, reverse=True):
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            ranked.append(f)
    repos = [r.repo for r in results]
    status = "failed" if gate_violated else ("findings" if findings else "clean")
    return Alert(
        subject=repos[0] if len(repos) == 1 else f"{len(repos)} repositories",
        status=status,
        gate_message=gate_message,
        threshold=threshold,
        total=summary.total,
        unique=summary.unique_secrets,
        by_severity=summary.by_severity,
        active=summary.active,
        archived=summary.archived,
        repos=repos,
        advisories=sum(len(r.dependency_advisories) for r in results),
        top=ranked[:top],
        more=max(len(ranked) - top, 0),
        links=dict(links or {}),
    )


def ping_alert() -> Alert:
    """A harmless message used by ``leaklens notify --test``."""
    return Alert(
        subject="test message", status="clean", threshold="-", test=True,
        gate_message="Notifications are configured correctly.",
    )


# ------------------------------------------------------------------ rendering


def _esc(text: str, style: str) -> str:
    if style == "telegram":
        return html.escape(text, quote=False)
    if style == "slack":
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if style == "discord":
        # backslash-escape markdown so file names cannot format or hide text
        return "".join("\\" + c if c in "\\*_~`|>#[]()" else c for c in text)
    return text


def _code(text: str, style: str) -> str:
    if style == "telegram":
        return f"<code>{html.escape(text, quote=False)}</code>"
    if style == "plain":
        return text
    clean = text.replace("`", "'")
    return f"`{_esc(clean, 'slack') if style == 'slack' else clean}`"


def _bold(text: str, style: str) -> str:
    text = _esc(text, style)
    if style == "telegram":
        return f"<b>{text}</b>"
    if style == "slack":
        return f"*{text}*"
    if style == "discord":
        return f"**{text}**"
    return text


def _finding_lines(f: Finding, style: str, multi: bool) -> list[str]:
    exposure = "active" if f.exposure_status == ExposureStatus.ACTIVE else "archived"
    if f.exposure_status == ExposureStatus.ACTIVE and f.active_refs and not f.impact_radius.in_head:
        exposure = f"active on {f.active_refs[0]}"
    where = f"{f.repo}/{f.file}" if multi else f.file
    lines = [
        f"• {_bold(f.severity.value.upper(), style)} · risk {f.risk_score}"
        f" · {_esc(f.rule_name, style)} · {_esc(exposure, style)}",
        f"   {_code(f'{where}:{f.line}', style)} {_code(f.secret_masked, style)} "
        f"#{f.fingerprint[:6]}",
    ]
    breach: list[str] = []
    if f.breach_status == BreachStatus.FOUND:
        seen = f" {f.breach_count:,}x" if f.breach_count else ""
        breach.append(f"password in breach dumps{seen}")
    if f.account_breach_status == BreachStatus.FOUND and f.breached_accounts:
        breach.append(
            f"account {f.breached_accounts[0]} in {len(f.account_breaches)} breach(es)"
        )
    if breach:
        lines.append("   ⚠ " + _esc("; ".join(breach), style))
    return lines


def render_text(alert: Alert, style: str = "plain", top: int | None = None) -> str:
    """Render an alert for ``telegram`` (HTML), ``slack`` (mrkdwn), ``discord`` or plain."""
    icon = "✅" if alert.test else _STATUS_ICON[alert.status]
    title = "LeakLens · " + alert.subject  # no backslash inside f-strings (3.11)
    lines = [f"{icon} {_bold(title, style)}", _esc(alert.gate_message, style)]
    if alert.test:
        return "\n".join(lines)
    lines.append("")
    if alert.total:
        sev = " · ".join(
            f"{name} {alert.by_severity.get(name, 0)}"
            for name in (s.value for s in reversed(list(Severity)))
        )
        lines += [
            f"{_bold(str(alert.total), style)} findings · {alert.unique} unique secrets",
            sev,
            f"active {alert.active} · archived (history only) {alert.archived}",
        ]
    else:
        lines.append("No secrets found.")
    if alert.advisories:
        lines.append(f"{alert.advisories} vulnerable dependency advisory record(s)")
    if len(alert.repos) > 1:
        lines.append(_esc("Repositories: " + ", ".join(alert.repos), style))
    shown = alert.top if top is None else alert.top[:top]
    if shown:
        lines += ["", _bold("Fix first:", style)]
        for f in shown:
            lines += _finding_lines(f, style, multi=len(alert.repos) > 1)
        hidden = alert.more + len(alert.top) - len(shown)
        if hidden:
            lines.append(f"+ {hidden} more in the report")
    if alert.links:
        lines.append("")
        for label, url in alert.links.items():
            target = f"<{url}|open>" if style == "slack" else _esc(url, style)
            lines.append(f"{_esc(label, style)}: {target}")
    return "\n".join(lines)


def fit_text(alert: Alert, style: str, limit: int) -> str:
    """Render with as many top findings as fit into ``limit`` characters."""
    for n in range(len(alert.top), -1, -1):
        text = render_text(alert, style, top=n)
        if len(text) <= limit:
            return text
    return text[: limit - 1] + "…"


def webhook_payload(alert: Alert) -> dict[str, Any]:
    """Structured JSON for the generic webhook (masked values only)."""
    return {
        "tool": "LeakLens",
        "version": __version__,
        "event": "test" if alert.test else "scan.completed",
        "status": alert.status,
        "subject": alert.subject,
        "gate": {"threshold": alert.threshold, "message": alert.gate_message,
                 "violated": alert.status == "failed"},
        "summary": {"total": alert.total, "unique_secrets": alert.unique,
                    "by_severity": alert.by_severity, "active": alert.active,
                    "archived": alert.archived, "dependency_advisories": alert.advisories},
        "repos": alert.repos,
        "top_findings": [
            {"id": f.id, "repo": f.repo, "rule_id": f.rule_id, "rule_name": f.rule_name,
             "severity": f.severity.value, "risk_score": f.risk_score,
             "exposure": f.exposure_status.value,
             "file": f.file, "line": f.line, "secret_masked": f.secret_masked,
             "fingerprint_short": f.fingerprint[:6]}
            for f in alert.top
        ],
        "links": alert.links,
        "text": fit_text(alert, "plain", LIMITS["webhook"]),
    }


# ------------------------------------------------------------------ delivery


def _post(client: Any, channel: str, url: str, payload: dict[str, Any]) -> Any:
    import httpx

    try:
        return client.post(url, json=payload)
    except httpx.HTTPError as exc:  # message would include the URL: report the type only
        raise NotifyError(f"{channel}: request failed ({type(exc).__name__})") from None


def _check(channel: str, resp: Any) -> None:
    if resp.status_code >= 400:
        reason = getattr(resp, "reason_phrase", "") or ""
        raise NotifyError(f"{channel}: HTTP {resp.status_code} {reason}".rstrip())


def send(
    channel: str,
    alert: Alert,
    env: Mapping[str, str] | None = None,
    client: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> None:
    """Deliver ``alert`` to one channel. Raises :class:`NotifyError` on failure."""
    import httpx

    env = os.environ if env is None else env
    missing = missing_env([channel], env)
    if missing:
        raise NotifyError(f"{channel}: set {', '.join(missing)}")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines print URLs
    own = client is None
    client = client or httpx.Client(timeout=timeout)
    try:
        if channel == "telegram":
            api = env.get("TELEGRAM_API_URL", TELEGRAM_API).rstrip("/")
            resp = _post(client, channel, f"{api}/bot{env['TELEGRAM_BOT_TOKEN']}/sendMessage", {
                "chat_id": env["TELEGRAM_CHAT_ID"],
                "text": fit_text(alert, "telegram", LIMITS["telegram"]),
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            })
            if resp.status_code >= 400:
                try:  # Telegram explains itself ("chat not found", "Unauthorized")
                    detail = str(resp.json().get("description", ""))[:120]
                except ValueError:
                    detail = ""
                raise NotifyError(f"telegram: HTTP {resp.status_code} {detail}".rstrip())
        elif channel == "slack":
            text = fit_text(alert, "slack", LIMITS["slack"])
            _check(channel, _post(client, channel, env["SLACK_WEBHOOK_URL"], {"text": text}))
        elif channel == "discord":
            _check(channel, _post(client, channel, env["DISCORD_WEBHOOK_URL"], {
                "content": fit_text(alert, "discord", LIMITS["discord"]),
                "allowed_mentions": {"parse": []},
            }))
        elif channel == "webhook":
            _check(channel, _post(client, channel, env["LEAKLENS_WEBHOOK_URL"],
                                  webhook_payload(alert)))
        else:
            raise NotifyError(f"unknown alert channel '{channel}'")
    finally:
        if own:
            client.close()


def notify_all(
    channels: list[str],
    alert: Alert,
    env: Mapping[str, str] | None = None,
    client: Any = None,
) -> dict[str, str | None]:
    """Send to every channel; returns ``{channel: None (sent) | error message}``."""
    outcome: dict[str, str | None] = {}
    for ch in channels:
        try:
            send(ch, alert, env, client)
            outcome[ch] = None
        except NotifyError as exc:
            outcome[ch] = str(exc)
    return outcome


def telegram_chats(env: Mapping[str, str] | None = None, client: Any = None) -> list[str]:
    """Chats that recently messaged the bot (``getUpdates``), as ``"<id> (<name>)"``.

    Used to find ``TELEGRAM_CHAT_ID``: message the bot once, then run
    ``leaklens notify --test --to telegram``.
    """
    import httpx

    env = os.environ if env is None else env
    if not env.get("TELEGRAM_BOT_TOKEN"):
        raise NotifyError("telegram: set TELEGRAM_BOT_TOKEN")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    api = env.get("TELEGRAM_API_URL", TELEGRAM_API).rstrip("/")
    own = client is None
    client = client or httpx.Client(timeout=DEFAULT_TIMEOUT)
    try:
        try:
            resp = client.get(f"{api}/bot{env['TELEGRAM_BOT_TOKEN']}/getUpdates")
        except httpx.HTTPError as exc:
            raise NotifyError(f"telegram: request failed ({type(exc).__name__})") from None
        _check("telegram", resp)
        chats: dict[str, str] = {}
        for upd in resp.json().get("result", []):
            msg = upd.get("message") or upd.get("channel_post") or upd.get("my_chat_member") or {}
            chat = msg.get("chat") or {}
            if "id" in chat:
                name = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
                chats[str(chat["id"])] = f"{chat['id']} ({name})" if name else str(chat["id"])
        return list(chats.values())
    finally:
        if own:
            client.close()
