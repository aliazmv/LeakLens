"""FastAPI results dashboard reading LeakLens JSON reports.

Author/Owner: Ali Azimzada (UX, Dashboard & Documentation)

Run with ``leaklens dashboard --reports reports/``. The dashboard binds to 127.0.0.1 by
default and serves only masked data (reports never contain full secrets). When it listens
on loopback it can also start scans (``/api/scans``, see ``jobs.py``): those requests must
carry the ``X-LeakLens: scan`` header (a cross-site page cannot add it without a CORS
preflight, which is never granted), a loopback ``Host`` (defeats DNS rebinding) and, if
present, a loopback ``Origin``. All report text is rendered client-side with
``textContent`` (never ``innerHTML``) because file names, authors and
snippets come from scanned repositories and are untrusted.
"""

from __future__ import annotations

import json
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from leaklens import __version__
from leaklens.models import SEVERITY_ORDER, ScanResult, Severity, summarize
from leaklens.remediation.guides import all_guides, get_guide

LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


class ScanRequest(BaseModel):
    """Body of ``POST /api/scans``."""

    target: str = Field(max_length=500)
    defectdojo: bool = False
    notify: list[str] = Field(default_factory=list, max_length=4)


def _host_only(value: str) -> str:
    """``127.0.0.1:8000`` -> ``127.0.0.1``; ``[::1]:8000`` -> ``::1``."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[1:].split("]", 1)[0]
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


class ReportStore:
    """Loads ``*.json`` scan reports from a directory, re-reading changed files."""

    def __init__(self, reports_dir: Path) -> None:
        self.dir = Path(reports_dir)
        self._cache: dict[Path, tuple[float, ScanResult | None]] = {}

    def load(self) -> dict[str, ScanResult]:
        """Return ``{report_id: ScanResult}`` for every valid report (latest per repo)."""
        out: dict[str, ScanResult] = {}
        if not self.dir.is_dir():
            return out
        for path in sorted(self.dir.glob("*.json")):
            mtime = path.stat().st_mtime
            cached = self._cache.get(path)
            if cached is None or cached[0] != mtime:
                self._cache[path] = (mtime, self._parse(path))
            result = self._cache[path][1]
            if result is not None:
                out[path.stem] = result
        return out

    @staticmethod
    def _parse(path: Path) -> ScanResult | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or "findings" not in raw:
                return None  # e.g. leaklens-multi-summary.json
            return ScanResult.model_validate(raw)
        except (ValueError, OSError):
            return None


def _timeline(findings: list[Any]) -> dict[str, Any]:
    """Findings per period of first commit, split by exposure, with empty periods filled.

    Months for spans up to three years, otherwise years, so the axis stays readable.
    """
    dated = [(f.first_seen_date or f.commit_date, f) for f in findings]
    dated = [(d, f) for d, f in dated if d is not None]
    if not dated:
        return {"granularity": "month", "buckets": []}
    lo = min(d for d, _ in dated)
    hi = max(d for d, _ in dated)
    months = (hi.year - lo.year) * 12 + hi.month - lo.month
    by_month = months <= 36

    def key(d: Any) -> str:
        return f"{d.year:04d}-{d.month:02d}" if by_month else f"{d.year:04d}"

    periods: list[str] = []
    if by_month:
        y, m = lo.year, lo.month
        while (y, m) <= (hi.year, hi.month):
            periods.append(f"{y:04d}-{m:02d}")
            y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    else:
        periods = [f"{y:04d}" for y in range(lo.year, hi.year + 1)]
    counts = {k: {"period": k, "active": 0, "archived": 0} for k in periods}
    for d, f in dated:
        counts[key(d)][f.exposure_status.value] += 1
    return {"granularity": "month" if by_month else "year", "buckets": list(counts.values())}


def _finding_row(report_id: str, f: Any) -> dict[str, Any]:
    row = f.model_dump(mode="json")
    row["report_id"] = report_id
    row["confidence_label"] = f.confidence_label
    return row


def _risk_overview(findings: list[Any]) -> dict[str, Any]:
    """``max_risk``, ``avg_risk`` and ``risk_buckets`` for ``/api/overview``."""
    s = summarize("", findings)
    return {"max_risk": s.max_risk, "avg_risk": s.avg_risk, "risk_buckets": s.risk_buckets}


def create_app(reports_dir: Path, allow_scan: bool = False) -> FastAPI:
    """Build the dashboard application for a reports directory.

    ``allow_scan`` enables starting scans from the browser (local use only).
    """
    from leaklens.dashboard.jobs import BusyError, ScanJobs

    store = ReportStore(reports_dir)
    jobs = ScanJobs(Path(reports_dir)) if allow_scan else None
    app = FastAPI(title="LeakLens Dashboard", version=__version__, docs_url="/api/docs")
    static_dir = resources.files("leaklens.dashboard").joinpath("static")
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        resp: Response = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(str(static_dir.joinpath("index.html")))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "reports_dir": str(store.dir)}

    @app.get("/api/reports")
    def list_reports() -> list[dict[str, Any]]:
        rows = []
        for rid, r in store.load().items():
            rows.append(
                {
                    "id": rid,
                    "repo": r.repo,
                    "repo_path": r.repo_path,
                    "scan_mode": r.scan_mode,
                    "scanned_at": r.scanned_at.isoformat(),
                    "commits_scanned": r.commits_scanned,
                    "duration_seconds": r.duration_seconds,
                    "summary": r.summary.model_dump(mode="json"),
                    "advisories": len(r.dependency_advisories),
                }
            )
        rows.sort(key=lambda x: (-x["summary"]["total"], x["repo"]))
        return rows

    @app.get("/api/reports/{report_id}")
    def get_report(report_id: str) -> dict[str, Any]:
        reports = store.load()
        if report_id not in reports:  # never used as a path: no traversal possible
            raise HTTPException(404, "report not found")
        return reports[report_id].model_dump(mode="json")

    @app.get("/api/overview")
    def overview(report: str | None = Query(None)) -> dict[str, Any]:
        reports = store.load()
        selected = {k: v for k, v in reports.items() if report in (None, "", k)}
        findings = [f for r in selected.values() for f in r.findings]
        sev = Counter(f.severity.value for f in findings)
        by_rule = Counter(f.rule_id for f in findings)
        rule_names = {f.rule_id: f.rule_name for f in findings}
        active = [f for f in findings if f.exposure_status.value == "active"]
        by_cat = Counter(f.category for f in findings)
        sev_exp = {
            s.value: {
                "active": sum(
                    1 for f in findings
                    if f.severity == s and f.exposure_status.value == "active"
                ),
                "archived": sum(
                    1 for f in findings
                    if f.severity == s and f.exposure_status.value == "archived"
                ),
            }
            for s in reversed(SEVERITY_ORDER)
        }
        return {
            "repos": len(selected),
            "total": len(findings),
            "by_severity": {s.value: sev.get(s.value, 0) for s in reversed(SEVERITY_ORDER)},
            "severity_by_exposure": sev_exp,
            "active": sum(1 for f in findings if f.exposure_status.value == "active"),
            "archived": sum(1 for f in findings if f.exposure_status.value == "archived"),
            #: findings accepted in a baseline (reviewed) and findings that are not
            "baselined": sum(1 for f in findings if f.baselined),
            "new": sum(1 for f in findings if not f.baselined),
            "breached": sum(1 for f in findings if f.breach_status.value == "found"),
            "breached_accounts": sum(
                1 for f in findings if f.account_breach_status.value == "found"
            ),
            "verified_live": sum(1 for f in findings if f.verification.value == "live"),
            "by_category": dict(by_cat.most_common()),
            "top_rules": dict(by_rule.most_common(8)),
            "commits_scanned": sum(r.commits_scanned for r in selected.values()),
            "unique_secrets": len({f.fingerprint for f in findings}),
            "needs_action": sum(1 for f in active if f.severity.rank >= Severity.HIGH.rank),
            "max_days_exposed": max((f.impact_radius.days_exposed for f in active), default=0),
            "top_types": [
                {"rule_id": rid, "name": rule_names[rid], "count": n}
                for rid, n in by_rule.most_common(8)
            ],
            "timeline": _timeline(findings),
            # risk (docs/RISK.md); reports written before the risk score existed count as 0
            **_risk_overview(findings),
        }

    @app.get("/api/findings")
    def findings(
        report: str | None = None,
        severity: list[str] = Query(default=[]),
        exposure: str | None = None,
        category: str | None = None,
        baselined: bool | None = Query(None),
        q: str | None = None,
        limit: int = Query(500, ge=1, le=5000),
    ) -> dict[str, Any]:
        sev_filter = {Severity.parse(s).value for s in severity if s}
        needle = (q or "").lower().strip()
        rows = []
        for rid, r in store.load().items():
            if report and rid != report:
                continue
            for f in r.findings:
                if sev_filter and f.severity.value not in sev_filter:
                    continue
                if exposure and f.exposure_status.value != exposure:
                    continue
                if category and f.category != category:
                    continue
                if baselined is not None and f.baselined is not baselined:
                    continue
                hay = f"{f.file} {f.rule_id} {f.rule_name} {f.author} {f.commit_sha} {r.repo}"
                if needle and needle not in hay.lower():
                    continue
                rows.append(_finding_row(rid, f))
        rows.sort(
            key=lambda x: (
                -x.get("risk_score", 0),
                -Severity(x["severity"]).rank,
                x["exposure_status"],
                x["file"],
            )
        )
        return {"total": len(rows), "findings": rows[:limit]}

    def _scan_guard(request: Request, write: bool) -> ScanJobs:
        if jobs is None:
            raise HTTPException(404, "scanning from the dashboard is disabled")
        if _host_only(request.headers.get("host", "")) not in LOOPBACK:
            raise HTTPException(403, "scans are accepted only on localhost")
        if write:
            if request.headers.get("x-leaklens") != "scan":
                raise HTTPException(403, "missing X-LeakLens header")
            origin = request.headers.get("origin")
            if origin and (urlsplit(origin).hostname or "") not in LOOPBACK:
                raise HTTPException(403, "cross-origin request refused")
        return jobs

    @app.get("/api/scans/config")
    def scan_config(request: Request) -> dict[str, Any]:
        if jobs is None:
            return {"enabled": False}
        return {"enabled": True, **_scan_guard(request, write=False).config()}

    @app.post("/api/scans", status_code=202)
    def start_scan(body: ScanRequest, request: Request) -> dict[str, Any]:
        manager = _scan_guard(request, write=True)
        try:
            return manager.start(body.target, body.defectdojo, body.notify).to_dict()
        except BusyError as exc:
            raise HTTPException(409, "a scan is already running") from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/scans/latest")
    def scan_latest(request: Request) -> dict[str, Any]:
        job = _scan_guard(request, write=False).latest()
        return job.to_dict() if job else {}

    @app.get("/api/scans/{job_id}")
    def scan_status(job_id: str, request: Request) -> dict[str, Any]:
        job = _scan_guard(request, write=False).get(job_id)
        if job is None:
            raise HTTPException(404, "scan not found")
        return job.to_dict()

    @app.get("/api/remediation")
    def remediation_index() -> list[dict[str, Any]]:
        return [g.model_dump() for g in all_guides()]

    @app.get("/api/remediation/{key}")
    def remediation(key: str) -> dict[str, Any]:
        return get_guide(key).model_dump()

    return app


def run(reports_dir: Path, host: str = "127.0.0.1", port: int = 8000,
        allow_scan: bool = False) -> None:
    """Serve the dashboard with uvicorn."""
    import uvicorn

    uvicorn.run(create_app(reports_dir, allow_scan), host=host, port=port, log_level="warning")
