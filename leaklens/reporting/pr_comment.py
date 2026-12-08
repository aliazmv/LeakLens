"""Post or update a LeakLens report comment on a GitHub pull request.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Configuration comes only from environment variables, so the token never lands in
shell history, process lists or logs:

* ``GITHUB_TOKEN`` - the ``secrets.GITHUB_TOKEN`` (needs ``pull-requests: write``);
* ``GITHUB_REPOSITORY`` - ``owner/repo``;
* ``GITHUB_EVENT_PATH`` - the event payload JSON; the PR number is its ``number``.

The comment body carries a hidden marker (``<!-- leaklens-report -->``); on every
push the previous comment is found and *updated* instead of appending a new one.
On a fork PR ``GITHUB_TOKEN`` can read but not write, so a ``403`` degrades to a
``::warning::`` and never fails the job. Network calls use ``httpx`` with a
timeout; a failure is a warning, not an error.

Endpoints follow the GitHub REST "issue comments" API (a PR is an issue):

    https://docs.github.com/en/rest/issues/comments
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx

from leaklens.models import ScanResult
from leaklens.reporting.json_report import load_json
from leaklens.reporting.markdown import render_markdown
from leaklens.reporting.policy import GateResult, evaluate_gate

MARKER = "<!-- leaklens-report -->"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_TIMEOUT = 15.0
#: 100 comments per page: enough for any real pull request
MAX_COMMENT_PAGES = 20


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def pr_number_from_event(env: Any = None) -> int | None:
    """Return the pull-request number from ``GITHUB_EVENT_PATH``, or ``None``.

    Returns ``None`` for any event that is not a pull request (no ``pull_request``
    key), so nothing is sent for push / schedule events.
    """
    env = os.environ if env is None else env
    event_path = env.get("GITHUB_EVENT_PATH")
    if not event_path:
        return None
    try:
        data = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not data.get("pull_request"):
        return None
    number = data.get("number")
    return number if isinstance(number, int) else None


def render_comment(result: ScanResult, gate: GateResult, top: int = 10) -> str:
    """The comment body: a hidden marker followed by the masked Markdown summary."""
    return f"{MARKER}\n{render_markdown([result], gate, top=top)}"


def list_comments(
    client: httpx.Client,
    token: str,
    repository: str,
    number: int,
    api_url: str = DEFAULT_API_URL,
) -> list[dict[str, Any]]:
    """List all issue comments on the PR (issue) via the GitHub REST API.

    GitHub returns 30 comments per page by default. Every page is read (100 per request,
    following the ``Link: rel="next"`` header), otherwise on a busy PR the previous LeakLens
    comment is not found and a duplicate is posted on every push. At most
    ``MAX_COMMENT_PAGES`` pages are read.
    """
    comments: list[dict[str, Any]] = []
    url: str | None = f"{api_url}/repos/{repository}/issues/{number}/comments"
    params: dict[str, int] | None = {"per_page": 100}
    for _ in range(MAX_COMMENT_PAGES):
        if url is None:
            break
        resp = client.get(url, headers=_headers(token), params=params)
        resp.raise_for_status()
        comments.extend(resp.json())
        url = resp.links.get("next", {}).get("url")
        params = None  # the "next" URL already carries per_page and page
    return comments


def create_comment(
    client: httpx.Client,
    token: str,
    repository: str,
    number: int,
    body: str,
    api_url: str = DEFAULT_API_URL,
) -> None:
    """Create an issue comment on the PR."""
    client.post(
        f"{api_url}/repos/{repository}/issues/{number}/comments",
        json={"body": body},
        headers=_headers(token),
    ).raise_for_status()


def update_comment(
    client: httpx.Client,
    token: str,
    repository: str,
    comment_id: int,
    body: str,
    api_url: str = DEFAULT_API_URL,
) -> None:
    """Update an existing issue comment by id."""
    client.patch(
        f"{api_url}/repos/{repository}/issues/comments/{comment_id}",
        json={"body": body},
        headers=_headers(token),
    ).raise_for_status()


def find_marker_comment(
    client: httpx.Client,
    token: str,
    repository: str,
    number: int,
    api_url: str = DEFAULT_API_URL,
) -> int | None:
    """Return the id of the previous LeakLens comment, or ``None``."""
    for comment in list_comments(client, token, repository, number, api_url):
        if MARKER in (comment.get("body") or ""):
            return comment["id"]
    return None


def upsert_comment(
    client: httpx.Client,
    token: str,
    repository: str,
    number: int,
    body: str,
    api_url: str = DEFAULT_API_URL,
) -> str:
    """Update the previous LeakLens comment, or create a new one.

    Returns ``"updated"`` or ``"created"``. Raises :class:`httpx.HTTPError` on
    network failures or non-2xx responses.
    """
    existing = find_marker_comment(client, token, repository, number, api_url)
    if existing is not None:
        update_comment(client, token, repository, existing, body, api_url)
        return "updated"
    create_comment(client, token, repository, number, body, api_url)
    return "created"


def post_pr_comment(
    report_file: Path,
    fail_on: str | None = None,
    fail_on_risk: int | None = None,
    *,
    env: Any = None,
    client: httpx.Client | None = None,
    api_url: str = DEFAULT_API_URL,
) -> str:
    """Post/update the PR comment for a saved report; returns a status string.

    Never raises on a network failure or a ``403`` (fork PR): those return a
    status the CLI turns into a ``::warning::``, so the job is not failed by a
    comment it could not write.
    """
    env = os.environ if env is None else env
    token = env.get("GITHUB_TOKEN", "")
    repository = env.get("GITHUB_REPOSITORY", "")
    number = pr_number_from_event(env)
    if number is None:
        return "not-a-pull-request"
    if not token or not repository:
        return "missing-configuration"

    result = load_json(report_file)
    threshold = fail_on if fail_on is not None else result.settings.get("fail_on", "high")
    risk = fail_on_risk if fail_on_risk is not None else result.settings.get("fail_on_risk")
    min_conf = result.settings.get("min_confidence", 0.0)
    gate = evaluate_gate(result, threshold, min_conf, risk)
    body = render_comment(result, gate)

    own = client is None
    http = client or httpx.Client(timeout=DEFAULT_TIMEOUT)
    try:
        return upsert_comment(http, token, repository, number, body, api_url)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 403:
            return "fork-read-only"
        return "http-error"
    except httpx.HTTPError:
        return "request-failed"
    finally:
        if own:
            http.close()
