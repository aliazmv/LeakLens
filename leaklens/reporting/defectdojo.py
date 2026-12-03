"""DefectDojo "Generic Findings Import" writer.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Why not SARIF: DefectDojo's SARIF parser takes severity from the *rule*
(``security-severity``) or from ``level`` (``error`` = High, never Critical), so the
exposure-adjusted severity that LeakLens computes per finding would be lost. This format
carries the final severity of every finding.

Deduplication: for this scan type DefectDojo hashes ``title + cwe + line + file_path +
description``, and a re-import does not update the severity or tags of a matched finding.
So the hashed fields hold the leak's stable identity *plus its exposure* (in the title):

* same leak, same exposure -> matched, nothing duplicated;
* the secret is removed from HEAD -> the "(active)" finding is closed as mitigated by
  ``reimport-scan`` (``close_old_findings`` is on by default) and an "(archived)" finding
  opens with the lower, correct severity. DefectDojo thereby records *when* the leak left
  the code, while the remaining work (rotate, purge history) stays open.

A finding accepted in a LeakLens baseline is imported with ``risk_accepted: true`` and
``active: true``: it is still a real credential in the code, triaged as accepted risk.
``false_p`` is deliberately not used - a baselined secret is not a false positive. The
baseline state is also added as the ``baselined`` tag and to ``severity_justification``;
neither is part of the deduplication hash, so accepting a finding later never forks its
identity. Note that a reimport does not update already-matched findings in DefectDojo
(see above), so the flag is authoritative on first import.

Values that change on every scan (spread, last seen, confidence, risk score) go into fields
that are not hashed (``severity_justification``, ``impact``, ``tags``, ``nb_occurences``).
The risk score must never reach ``title``/``description``/``unique_id_from_tool``: it grows
with age, so every re-import would open a duplicate.

Only masked values are exported, like every other LeakLens output.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from leaklens import __version__
from leaklens.models import ExposureStatus, Finding, ScanResult, VerificationStatus
from leaklens.scoring.risk import describe_risk

#: CWE-798: Use of Hard-coded Credentials
CWE_HARDCODED_CREDENTIALS = 798
SCAN_TYPE = "Generic Findings Import"


def _date(f: Finding) -> str | None:
    d = f.first_seen_date or f.commit_date
    return d.date().isoformat() if d else None


def _description(f: Finding) -> str:
    """Stable text: part of DefectDojo's dedup hash, so nothing here may change per scan."""
    first = f.first_seen_commit or f.commit_sha
    lines = [
        f"**Rule:** {f.rule_name} (`{f.rule_id}`, category `{f.category}`)",
        f"**Secret (masked):** `{f.secret_masked}`",
        f"**LeakLens finding id:** `{f.id}`",
        f"**Location:** `{f.file}` line {f.line}",
        f"**First committed:** `{first[:12]}` by {f.author or 'unknown'}",
    ]
    if f.snippet:
        lines += ["", "**Line (masked):**", "```", f.snippet, "```"]
    lines += ["", "LeakLens never exports full secret values."]
    return "\n".join(lines)


def _justification(f: Finding) -> str:
    """Why this severity: exposure and spread. Not hashed, so it may change every scan."""
    r = f.impact_radius
    if f.exposure_status == ExposureStatus.ACTIVE and (r.in_head or not f.active_refs):
        where = ", ".join(f.head_locations[:5]) or f.file
        exposure = f"ACTIVE: still present in HEAD ({where}); severity raised one level."
    elif f.exposure_status == ExposureStatus.ACTIVE:
        where = ", ".join((f.ref_locations or f.active_refs)[:5])
        exposure = (
            f"ACTIVE on branch(es) {', '.join(f.active_refs[:5])}: removed from HEAD but "
            f"still at those tips ({where}); severity raised one level."
        )
    else:
        exposure = "ARCHIVED: removed from HEAD but recoverable from Git history (at least medium)."
    parts = [
        f"Risk: {f.risk_score}/100 ({describe_risk(f.risk_factors) or 'not scored'}).",
        f"Exposure: {exposure}",
        f"Confidence: {f.confidence:.2f}.",
        f"Spread: {r.commits} commit(s), {r.authors} author(s), {r.files} file(s), "
        f"{r.days_exposed} day(s) exposed.",
        f"Last seen: {(f.last_seen_commit or f.commit_sha)[:12]}"
        + (f" on {f.last_seen_date.date().isoformat()}" if f.last_seen_date else "")
        + ".",
    ]
    if f.baselined:
        parts.append(
            "Baseline: reviewed and accepted in the LeakLens baseline (risk_accepted). "
            "The credential still exists and must be rotated."
        )
    if f.breach_status.value not in ("unknown", "not_checked"):
        seen = f", seen {f.breach_count:,} times" if f.breach_count else ""
        parts.append(f"Breach check: {f.breach_status.value}{seen}.")
    if f.account_breach_status.value != "unknown":
        parts.append(f"Account breach check: {f.account_breach_status.value}.")
    parts += [f"Breach intelligence: {r}" for r in f.breach_reasons]
    if f.verification != VerificationStatus.NOT_CHECKED:
        parts.append(f"Liveness verification: {f.verification.value}.")
    return "\n".join(parts)


def _mitigation(f: Finding) -> str:
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(f.remediation, start=1))
    title = f.remediation_title or "Rotate the credential"
    return f"**{title}**\n\n{steps}" if steps else f"**{title}**"


def _tags(f: Finding) -> list[str]:
    tags = ["leaklens", f"exposure-{f.exposure_status.value}", f"rule-{f.rule_id}", f.category]
    if f.baselined:
        tags.append("baselined")
    if f.breach_status.value == "found":
        tags.append("breached")
    if f.account_breach_status.value == "found":
        tags.append("account-breached")
    tags += [t for t in f.tags if t not in tags]
    return tags


def to_defectdojo_finding(f: Finding) -> dict[str, Any]:
    """Map one LeakLens finding to a DefectDojo generic finding."""
    item: dict[str, Any] = {
        "title": f"{f.rule_name} in {f.file} ({f.exposure_status.value})",
        "severity": f.severity.value.capitalize(),
        "description": _description(f),
        "severity_justification": _justification(f),
        "impact": f.impact or f"Hardcoded {f.category} credential.",
        "mitigation": _mitigation(f),
        "references": "https://cwe.mitre.org/data/definitions/798.html",
        "cwe": CWE_HARDCODED_CREDENTIALS,
        "file_path": f.file,
        "line": max(1, f.line),
        "active": True,
        "verified": f.verification == VerificationStatus.LIVE,
        # A baselined finding is a real, accepted finding - not a false positive.
        # DefectDojo's generic parser maps this to the finding's "Risk Accepted" triage
        # state; `false_p` would wrongly claim the credential is not a vulnerability.
        "risk_accepted": f.baselined,
        "static_finding": True,
        "dynamic_finding": False,
        "unique_id_from_tool": f"{f.id}:{f.exposure_status.value}",
        "vuln_id_from_tool": f.rule_id,
        "nb_occurences": max(1, f.occurrences),
        "tags": _tags(f),
    }
    date = _date(f)
    if date:
        item["date"] = date
    return item


def build_defectdojo(result: ScanResult) -> dict[str, Any]:
    """Build the Generic Findings Import document for one scan."""
    return {
        "name": "LeakLens",
        "type": "LeakLens Secret Scan",
        "version": __version__,
        "description": f"LeakLens Git-history secret scan of {result.repo}",
        "static_tool": True,
        "dynamic_tool": False,
        "findings": [to_defectdojo_finding(f) for f in result.findings],
    }


def write_defectdojo(result: ScanResult, path: Path) -> Path:
    """Write the DefectDojo import file to ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_defectdojo(result), indent=2), encoding="utf-8")
    return path


class DefectDojoError(RuntimeError):
    """The DefectDojo API rejected or could not receive the upload."""


def upload_defectdojo(
    report: Path,
    url: str,
    api_key: str,
    product: str,
    product_type: str = "LeakLens",
    engagement: str = "Secrets (CI)",
    timeout: float = 120.0,
    client: Any = None,
) -> dict[str, Any]:
    """Upload a ``*.defectdojo.json`` report with ``reimport-scan``.

    ``auto_create_context`` creates the product type, product, engagement and test on the
    first upload; later uploads update the same test (``close_old_findings``), so findings
    are not duplicated and leaks that disappeared are closed as mitigated. Returns the API
    response. Network access happens only here, only when called, with a timeout.
    """
    import httpx

    data = {
        "scan_type": SCAN_TYPE,
        "product_type_name": product_type,
        "product_name": product,
        "engagement_name": engagement,
        "test_title": "LeakLens secret scan",
        "auto_create_context": "true",
        "close_old_findings": "true",
    }
    files = {"file": (report.name, report.read_bytes(), "application/json")}
    endpoint = f"{url.rstrip('/')}/api/v2/reimport-scan/"
    headers = {"Authorization": f"Token {api_key}"}
    own = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        resp = http.post(endpoint, data=data, files=files, headers=headers)
    except httpx.HTTPError as exc:
        raise DefectDojoError(f"cannot reach DefectDojo at {url}: {exc}") from exc
    finally:
        if own:
            http.close()
    if resp.status_code != 201:
        raise DefectDojoError(f"DefectDojo returned HTTP {resp.status_code}: {resp.text[:500]}")
    return resp.json()


def upload_summary(response: dict[str, Any]) -> dict[str, int]:
    """Created / closed / untouched counts from a (re)import response."""
    stats = response.get("statistics", {})
    delta = stats.get("delta") or {}
    if delta:
        return {k: v.get("total", {}).get("total", 0) for k, v in delta.items()}
    return {"imported": stats.get("after", {}).get("total", {}).get("total", 0)}
