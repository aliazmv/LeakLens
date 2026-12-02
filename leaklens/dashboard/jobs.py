"""Scans started from the dashboard: clone, scan, reports, DefectDojo upload and alerts.

Author/Owner: Ali Azimzada (UX, Dashboard & Documentation)

The dashboard can scan a git URL (or a local repository) typed into the browser, write the
reports into the folder it serves (so the new repository appears at once), upload the
result to DefectDojo and send an alert. This is a local, single-user feature:

* it is enabled only when the dashboard listens on loopback, or explicitly with ``--scan``;
* targets are ``https://`` URLs matching a strict pattern, or an existing local directory.
  Nothing that starts with ``-`` reaches git, so a target cannot become a git option;
* one scan runs at a time; private repositories fail fast instead of waiting for a
  password prompt (``GIT_TERMINAL_PROMPT=0`` in :func:`leaklens.git.history.clone_repo`);
* DefectDojo keys and alert tokens stay in the server's environment. The browser only
  learns *whether* they are configured, never their values;
* the request checks (custom header, loopback ``Host``, same-origin) live in ``app.py``.
"""

from __future__ import annotations

import os
import re
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

URL_RE = re.compile(
    r"^https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?"
    r"(?:/[A-Za-z0-9._~%+-]+)+/?$"
)
BARE_HOST_RE = re.compile(r"^(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/")
MAX_JOBS = 20
STEP_LABELS = {
    "clone": "Clone",
    "scan": "Scan history",
    "report": "Reports",
    "defectdojo": "DefectDojo",
    "alert": "Alert",
}


class BusyError(RuntimeError):
    """Another scan is still running."""


def validate_target(raw: str) -> str:
    """Return a safe scan target or raise ``ValueError`` with a message for the user."""
    target = (raw or "").strip()
    if not target or len(target) > 300:
        raise ValueError("Enter a repository URL, e.g. https://github.com/org/repo")
    if BARE_HOST_RE.match(target):
        target = "https://" + target
    if URL_RE.match(target):
        return target
    if not target.startswith("-"):
        path = Path(target).expanduser()
        if path.is_absolute() and path.is_dir():
            return str(path)
    raise ValueError(
        "Use an https:// git URL (e.g. https://github.com/org/repo) or the full path of a "
        "local repository folder."
    )


def _safe_url(url: str) -> str:
    """Show a configured URL without any user:password part."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    return f"{parts.scheme}://{host}{f':{parts.port}' if parts.port else ''}" if host else ""


@dataclass
class Step:
    key: str
    label: str
    state: str = "pending"  # pending | running | done | failed | skipped
    detail: str = ""


@dataclass
class Job:
    id: str
    target: str
    branches: list[str]
    steps: list[Step]
    status: str = "running"  # running | done | failed
    created: float = field(default_factory=time.time)
    finished: float | None = None
    report_id: str | None = None
    result: dict[str, Any] | None = None
    links: dict[str, str] = field(default_factory=dict)
    error: str | None = None

    def step(self, key: str) -> Step | None:
        return next((s for s in self.steps if s.key == key), None)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["elapsed"] = round((self.finished or time.time()) - self.created, 1)
        return data


class ScanJobs:
    """Runs dashboard scans one at a time in a background thread."""

    def __init__(self, reports_dir: Path, env: Mapping[str, str] | None = None) -> None:
        self.dir = Path(reports_dir)
        self._env = env
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        self._running: str | None = None

    @property
    def env(self) -> Mapping[str, str]:
        return os.environ if self._env is None else self._env

    def config(self) -> dict[str, Any]:
        """What the browser may know: which integrations are configured (no values)."""
        from leaklens.notify import CHANNELS, missing_env

        env = self.env
        dd = bool(env.get("DD_URL") and env.get("DD_API_KEY"))
        return {
            "defectdojo": dd,
            "defectdojo_url": _safe_url(env.get("DD_URL", "")) if dd else "",
            "channels": [ch for ch in CHANNELS if not missing_env([ch], env)],
            "busy": self._running is not None,
        }

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def latest(self) -> Job | None:
        """The most recent scan (shown again after a page reload)."""
        return next(reversed(self._jobs.values()), None)

    def start(
        self,
        raw_target: str,
        defectdojo: bool = False,
        channels: list[str] | None = None,
        branches: str = "",
    ) -> Job:
        """Validate and start a scan; raises ``ValueError`` or :class:`BusyError`."""
        target = validate_target(raw_target)
        channels = list(dict.fromkeys(channels or []))
        cfg = self.config()
        if defectdojo and not cfg["defectdojo"]:
            raise ValueError(
                "DefectDojo is not configured: start the dashboard with DD_URL and DD_API_KEY set."
            )
        missing = [c for c in channels if c not in cfg["channels"]]
        if missing:
            raise ValueError(f"Alert channel not configured: {', '.join(missing)}")
        keys = ["clone"] if target.startswith("https://") else []
        keys += ["scan", "report"]
        keys += ["defectdojo"] if defectdojo else []
        keys += ["alert"] if channels else []
        job = Job(
            id=uuid.uuid4().hex[:12],
            target=target,
            branches=[b.strip() for b in branches.split(",") if b.strip()],
            steps=[Step(k, STEP_LABELS[k]) for k in keys],
        )
        job.steps[0].state = "running"  # the browser shows progress immediately
        with self._lock:
            if self._running is not None:
                raise BusyError("a scan is already running")
            self._running = job.id
            self._jobs[job.id] = job
            for old in list(self._jobs)[:-MAX_JOBS]:
                del self._jobs[old]
        thread = threading.Thread(
            target=self._run,
            args=(job, defectdojo, channels),
            name=f"leaklens-scan-{job.id}",
            daemon=True,
        )
        thread.start()
        return job

    # ------------------------------------------------------------------ worker

    def _run(self, job: Job, defectdojo: bool, channels: list[str]) -> None:
        try:
            self._work(job, defectdojo, channels)
        except Exception as exc:  # a worker must never die silently
            job.status, job.error = "failed", f"unexpected error: {type(exc).__name__}"
            for s in job.steps:
                if s.state == "running":
                    s.state = "failed"
        finally:
            job.finished = time.time()
            with self._lock:
                self._running = None

    def _work(self, job: Job, defectdojo: bool, channels: list[str]) -> None:
        from leaklens.config import load_config
        from leaklens.git.history import GitError
        from leaklens.reporting import safe_stem, write_reports
        from leaklens.reporting.policy import evaluate_gate
        from leaklens.scanner import Scanner, ScanOptions

        clone, scan = job.step("clone"), job.step("scan")
        assert scan is not None
        (clone or scan).state = "running"

        def progress(n: int) -> None:
            if clone is not None and clone.state == "running":
                clone.state = "done"
                scan.state = "running"
            scan.detail = f"{n:,} commits"

        local = Path(job.target)
        try:
            cfg = load_config(None, repo_path=local if local.is_dir() else None)
            result = Scanner(
                cfg,
                ScanOptions(branches=job.branches),
                progress=progress,
            ).scan(job.target)
        except (GitError, FileNotFoundError, ValueError, OSError) as exc:
            failed = clone if clone is not None and clone.state == "running" else scan
            failed.state, failed.detail = "failed", str(exc)[:300]
            job.status, job.error = "failed", failed.detail
            return
        if clone is not None:
            clone.state = "done"
        scan.state = "done"
        scan.detail = f"{result.commits_scanned:,} commits · {len(result.findings)} findings"

        report = job.step("report")
        assert report is not None
        report.state = "running"
        written = write_reports(result, self.dir, ["json", "html"])
        report.state, report.detail = "done", ", ".join(p.name for p in written)
        job.report_id = safe_stem(result.repo)
        gate = evaluate_gate(result, cfg.fail_on.value, cfg.min_confidence)
        s = result.summary
        job.result = {
            "repo": result.repo,
            "commits": result.commits_scanned,
            "total": s.total,
            "unique": s.unique_secrets,
            "by_severity": s.by_severity,
            "active": s.active,
            "archived": s.archived,
            "gate": gate.message,
            "violated": gate.violated,
            "duration": round(result.duration_seconds, 1),
        }

        if defectdojo:
            self._defectdojo(job, result)
        if channels:
            self._alert(job, result, gate, channels)
        job.status = "done"

    def _defectdojo(self, job: Job, result: Any) -> None:
        from leaklens.reporting import safe_stem
        from leaklens.reporting.defectdojo import (
            DefectDojoError,
            upload_defectdojo,
            upload_summary,
            write_defectdojo,
        )

        step = job.step("defectdojo")
        assert step is not None
        step.state = "running"
        env = self.env
        url = env["DD_URL"].rstrip("/")
        try:
            with tempfile.TemporaryDirectory(prefix="leaklens-dd-") as tmp:
                name = f"{safe_stem(result.repo)}.defectdojo.json"
                path = write_defectdojo(result, Path(tmp) / name)
                resp = upload_defectdojo(
                    path,
                    url,
                    env["DD_API_KEY"],
                    result.repo,
                    env.get("DD_PRODUCT_TYPE", "LeakLens"),
                    env.get("DD_ENGAGEMENT", "Secrets (CI)"),
                )
        except (DefectDojoError, OSError) as exc:
            step.state, step.detail = "failed", str(exc)[:300]
            return
        total = resp.get("statistics", {}).get("after", {}).get("total", {}).get("total")
        step.state = "done"
        changes = ", ".join(f"{n} {what}" for what, n in upload_summary(resp).items())
        step.detail = f"{total if total is not None else '?'} findings in asset '{result.repo}'" + (
            f" ({changes})" if changes else ""
        )
        if resp.get("test_id"):
            job.links["DefectDojo"] = f"{url}/test/{resp['test_id']}"

    def _alert(self, job: Job, result: Any, gate: Any, channels: list[str]) -> None:
        from leaklens.notify import build_alert, notify_all

        step = job.step("alert")
        assert step is not None
        step.state = "running"
        alert = build_alert([result], gate.violated, gate.message, gate.threshold, job.links)
        outcome = notify_all(channels, alert, self.env)
        sent = [c for c, err in outcome.items() if err is None]
        errors = [err for err in outcome.values() if err]
        step.state = "done" if sent else "failed"
        step.detail = "; ".join(([f"sent: {', '.join(sent)}"] if sent else []) + errors)
