"""SARIF 2.1.0 writer for GitHub code scanning.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from leaklens import __version__
from leaklens.detectors.regex import default_rules
from leaklens.models import ScanResult, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
#: GitHub maps ``security-severity`` (0-10) to its own critical/high/medium/low
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def build_sarif(result: ScanResult) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log object for one scan result."""
    rule_meta = {r.id: r for r in default_rules()}
    used = sorted({f.rule_id for f in result.findings})
    rule_index = {rid: i for i, rid in enumerate(used)}
    rules: list[dict[str, Any]] = []
    for rid in used:
        r = rule_meta.get(rid)
        name = r.name if r else rid
        sev = r.base_severity if r else Severity.MEDIUM
        rules.append(
            {
                "id": rid,
                "name": "".join(w.capitalize() for w in rid.split("-")),
                "shortDescription": {"text": f"Hardcoded secret: {name}"},
                "fullDescription": {"text": (r.impact if r else name) or name},
                "help": {
                    "text": "Rotate the secret, remove it from code and purge it from Git history.",
                    "markdown": "**Rotate first**, then remove the value from code, load it from "
                    "a secrets manager and purge history with `git filter-repo`.",
                },
                "defaultConfiguration": {"level": _LEVEL[sev]},
                "properties": {
                    "tags": ["security", "secret", r.category if r else "generic"],
                    "security-severity": _SECURITY_SEVERITY[sev],
                    "precision": "high" if (r and r.confidence >= 0.85) else "medium",
                },
            }
        )

    results: list[dict[str, Any]] = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": _LEVEL[f.severity],
                # SARIF 2.1.0 result.baselineState: a baselined finding is the state a
                # code-scanning alert had before this run, everything else is "new".
                "baselineState": "unchanged" if f.baselined else "new",
                "message": {
                    "text": (
                        f"{f.rule_name} ({f.secret_masked}) is {f.exposure_status.value.upper()}"
                        f" - severity {f.severity.value}, first committed in "
                        f"{f.commit_sha[:8]} by {f.author or 'unknown'}. {f.remediation_title}."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"leaklensFindingId/v1": f.id},
                "properties": {
                    "severity": f.severity.value,
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "exposure": f.exposure_status.value,
                    "confidence": f.confidence,
                    "commit": f.commit_sha,
                    "breach_status": f.breach_status.value,
                    "breach_count": f.breach_count,
                    "account_breach_status": f.account_breach_status.value,
                    "breached_accounts": f.breached_accounts,
                    "account_breaches": f.account_breaches[:20],
                    "breach_reasons": f.breach_reasons,
                    "baselined": f.baselined,
                    "risk_score": f.risk_score,
                    "risk_factors": f.risk_factors,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LeakLens",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/aliazmv/LeakLens",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"leaklens/{result.repo}/"},
                "results": results,
            }
        ],
    }


def write_sarif(result: ScanResult, path: Path) -> Path:
    """Write the SARIF report to ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_sarif(result), indent=2), encoding="utf-8")
    return path
