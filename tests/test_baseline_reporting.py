"""Reporter integration for baseline mode: SARIF and DefectDojo.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

Fake credentials come from ``leaklens.fakes`` at runtime; this file holds no literal
secret. The HTML report and the dashboard API are tested in ``test_baseline_html.py``
and ``test_baseline_dashboard.py`` so a failure names the right component.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from leaklens import baseline as bl
from leaklens import fakes
from leaklens.baseline import Baseline
from leaklens.reporting.defectdojo import build_defectdojo
from leaklens.reporting.sarif import build_sarif
from leaklens.scanner import Scanner, ScanOptions
from tests.conftest import commit_file, requires_git

#: fields DefectDojo's "Generic Findings Import" parser accepts
#: (dojo/tools/generic/json_parser.py)
DEFECTDOJO_ALLOWED = {
    "title", "severity", "description", "date", "cwe", "cve", "epss_score", "epss_percentile",
    "cvssv3", "cvssv3_score", "cvssv4", "cvssv4_score", "mitigation", "impact",
    "steps_to_reproduce", "severity_justification", "references", "active", "verified",
    "false_p", "out_of_scope", "risk_accepted", "under_review", "is_mitigated", "thread_id",
    "mitigated", "numerical_severity", "param", "payload", "line", "file_path",
    "component_name", "component_version", "static_finding", "dynamic_finding",
    "scanner_confidence", "unique_id_from_tool", "vuln_id_from_tool", "sast_source_object",
    "sast_sink_object", "sast_source_line", "sast_source_file_path", "nb_occurences",
    "publish_date", "service", "planned_remediation_date", "planned_remediation_version",
    "effort_for_fixing", "tags", "kev_date", "known_exploited", "ransomware_used",
    "fix_available", "fix_version",
}


@pytest.fixture
def two_secrets(make_repo) -> tuple[Path, str, str]:
    """``app.py`` holds secret A, ``other.py`` holds secret B; both are active."""
    repo = make_repo("two")
    first = fakes.make("github-pat", seed=71)
    second = fakes.make("slack-webhook", seed=72)
    commit_file(repo, "app.py", f'TOKEN = "{first}"\n', "a")
    commit_file(repo, "other.py", f'URL = "{second}"\n', "b")
    return repo, first, second


def scan_accepting(repo: Path, files: list[str]):
    """Scan ``repo`` with a baseline that accepts the findings in ``files``."""
    plain = Scanner().scan(str(repo))
    entries = [bl.adopt(f) for f in plain.findings if f.file in files]
    return Scanner(options=ScanOptions(baseline=Baseline(entries=entries))).scan(str(repo))


# ------------------------------------------------------------------------ SARIF


@requires_git
def test_sarif_marks_baselined_findings_as_unchanged(two_secrets) -> None:
    repo, _, _ = two_secrets
    result = scan_accepting(repo, ["app.py"])

    run = build_sarif(result)["runs"][0]
    by_uri = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r
        for r in run["results"]
    }
    assert by_uri["app.py"]["baselineState"] == "unchanged"
    assert by_uri["other.py"]["baselineState"] == "new"
    for item in run["results"]:
        assert item["baselineState"] in {"new", "unchanged", "updated", "absent"}
        assert item["properties"]["baselined"] is (item["baselineState"] == "unchanged")


@requires_git
def test_sarif_keeps_its_existing_structure(two_secrets) -> None:
    repo, _, _ = two_secrets
    result = scan_accepting(repo, ["app.py"])
    sarif = build_sarif(result)
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "LeakLens"
    for item, finding in zip(run["results"], result.findings, strict=True):
        assert run["tool"]["driver"]["rules"][item["ruleIndex"]]["id"] == item["ruleId"]
        assert item["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert item["partialFingerprints"]["leaklensFindingId/v1"] == finding.id


def test_sarif_of_an_empty_scan_has_no_results() -> None:
    from leaklens.models import ScanResult

    assert build_sarif(ScanResult(repo="empty"))["runs"][0]["results"] == []


# ------------------------------------------------------------------- DefectDojo


@requires_git
def test_defectdojo_uses_risk_accepted_and_never_false_p(two_secrets) -> None:
    repo, _, _ = two_secrets
    document = build_defectdojo(scan_accepting(repo, ["app.py"]))
    by_file = {f["file_path"]: f for f in document["findings"]}

    accepted = by_file["app.py"]
    assert accepted["risk_accepted"] is True
    assert accepted["active"] is True            # still a real finding, not dismissed
    assert "false_p" not in accepted             # a baselined secret is not a false positive
    assert "baselined" in accepted["tags"]
    assert "Baseline: reviewed and accepted" in accepted["severity_justification"]

    fresh = by_file["other.py"]
    assert fresh["risk_accepted"] is False
    assert "baselined" not in fresh["tags"]
    assert "Baseline:" not in fresh["severity_justification"]


@requires_git
def test_defectdojo_identity_is_stable_when_a_finding_becomes_baselined(two_secrets) -> None:
    """The dedup hash is title+cwe+line+file_path+description: none of them may change."""
    repo, _, _ = two_secrets
    before = build_defectdojo(Scanner().scan(str(repo)))
    after = build_defectdojo(scan_accepting(repo, ["app.py"]))
    hashed = ("title", "cwe", "line", "file_path", "description")
    assert [tuple(f[k] for k in hashed) for f in before["findings"]] == [
        tuple(f[k] for k in hashed) for f in after["findings"]
    ]
    # the exposure is part of the title, so a baseline acceptance never rewrites it
    assert [f["title"] for f in before["findings"]] == [
        f["title"] for f in after["findings"]
    ]


@requires_git
def test_defectdojo_fields_stay_within_the_generic_parser(two_secrets) -> None:
    repo, _, _ = two_secrets
    for item in build_defectdojo(scan_accepting(repo, ["app.py"]))["findings"]:
        assert {"title", "severity", "description"} <= set(item) <= DEFECTDOJO_ALLOWED
