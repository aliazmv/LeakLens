"""JUnit XML report writer for GitLab, Jenkins and Azure DevOps.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

One ``<testcase>`` per finding. Findings that violate the policy gate (the
severity threshold or, when set, ``--fail-on-risk``) become a ``<failure>``;
every other finding (below the thresholds, below ``min_confidence``, or accepted
in a baseline) becomes ``<skipped>``. When there are no findings a single
passing testcase is emitted so CI never errors on an "empty report".

The gate logic is *not* duplicated here: it comes from
:func:`leaklens.reporting.policy.evaluate_gate`. The XML is built with
:mod:`xml.etree.ElementTree` (never string concatenation), so file names
containing ``<``, ``&`` or ``"`` cannot break the document.

See https://docs.gitlab.com/ee/ci/testing/unit_test_reports.html for the fields
GitLab parses (``testcase`` ``classname`` / ``name`` / ``file`` and the
``failure`` / ``skipped`` element content). Jenkins and Azure DevOps additionally
read the ``testsuite`` ``tests`` / ``failures`` / ``errors`` / ``skipped``
attributes, which are emitted as well.
"""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

from leaklens.models import Finding, ScanResult
from leaklens.reporting.policy import evaluate_gate


def _date(f: Finding) -> str | None:
    d = f.first_seen_date or f.commit_date
    return d.date().isoformat() if d else None


def failure_message(f: Finding) -> str:
    """One-line, masked failure/skip text for a finding."""
    date = _date(f) or "unknown date"
    sha = (f.first_seen_commit or f.commit_sha)[:8]
    text = (
        f"{f.rule_name}: {f.exposure_status.value.upper()} secret, "
        f"severity {f.severity.value}, risk {f.risk_score}/100, first committed {date} ({sha})"
    )
    if f.baselined:
        text += "; accepted in baseline (does not fail the gate)"
    return text


def build_junit(
    result: ScanResult,
    fail_on: str = "high",
    min_confidence: float = 0.0,
    fail_on_risk: int | None = None,
) -> ET.Element:
    """Build the ``<testsuite name="LeakLens">`` element for one scan result."""
    gate = evaluate_gate(result, fail_on, min_confidence, fail_on_risk)
    failing = {f.id for f in gate.violations} | {f.id for f in gate.risk_violations}

    suite = ET.Element("testsuite", {"name": "LeakLens"})
    if result.findings:
        for f in result.findings:
            case = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": f.rule_id,
                    "name": f"{f.file}:{f.line} ({f.id})",
                    "file": f.file,
                },
            )
            msg = failure_message(f)
            if f.id in failing:
                ET.SubElement(case, "failure", {"message": msg}).text = msg
            else:
                ET.SubElement(case, "skipped", {"message": msg}).text = msg
    else:
        ET.SubElement(
            suite, "testcase", {"classname": "LeakLens", "name": "LeakLens policy gate"}
        )

    tests = len(result.findings) or 1
    failures = sum(1 for f in result.findings if f.id in failing)
    skipped = len(result.findings) - failures
    suite.set("tests", str(tests))
    suite.set("failures", str(failures))
    suite.set("errors", "0")
    suite.set("skipped", str(skipped))
    return suite


def write_junit(
    result: ScanResult,
    path: Path,
    fail_on: str = "high",
    min_confidence: float = 0.0,
    fail_on_risk: int | None = None,
) -> Path:
    """Write the JUnit XML report to ``path`` and return it."""
    root = ET.Element("testsuites")
    root.append(build_junit(result, fail_on, min_confidence, fail_on_risk))
    ET.indent(root)
    body = ET.tostring(root, encoding="unicode")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('<?xml version="1.0" encoding="utf-8"?>\n' + body + "\n", encoding="utf-8")
    return path
