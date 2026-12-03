"""Tests for the 0-100 risk score (leaklens/scoring/risk.py) and everything built on it.

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.config import LeakLensConfig, load_config
from leaklens.demo import build_demo_repo
from leaklens.intel.breach import sha1_prefix_suffix
from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    Finding,
    ImpactRadius,
    ScanResult,
    Severity,
    VerificationStatus,
    summarize,
)
from leaklens.notify import build_alert
from leaklens.reporting.defectdojo import to_defectdojo_finding
from leaklens.reporting.policy import evaluate_gate
from leaklens.reporting.sarif import build_sarif
from leaklens.scanner import ScanOptions, scan_target
from leaklens.scoring.risk import (
    age_points,
    apply_risk,
    compute_risk,
    describe_risk,
    risk_bucket,
    spread_points,
)
from tests.conftest import commit_file, requires_git

runner = CliRunner()


def finding(**kw) -> Finding:
    """A finding with neutral defaults: medium, active in HEAD, one commit/author/file, today."""
    radius = ImpactRadius(
        commits=1,
        authors=kw.pop("authors", 1),
        files=kw.pop("files", 1),
        days_exposed=kw.pop("days", 0),
        in_head=kw.pop("in_head", True),
        refs=kw.pop("refs", 0),
    )
    base = dict(
        id="f1", rule_id="github-pat", rule_name="GitHub token", category="vcs",
        secret_masked="ghp_****abcd", fingerprint="0" * 64, repo="r", file="app.py", line=1,
        commit_sha="a" * 40, author="dev", confidence=1.0, severity=Severity.MEDIUM,
        exposure_status=ExposureStatus.ACTIVE, impact_radius=radius,
    )
    base.update(kw)
    return Finding(**base)


# ------------------------------------------------------------------ formula
@pytest.mark.parametrize(
    ("severity", "points"),
    [(Severity.CRITICAL, 55), (Severity.HIGH, 40), (Severity.MEDIUM, 25), (Severity.LOW, 10)],
)
def test_severity_base(severity: Severity, points: int) -> None:
    f = finding(severity=severity, exposure_status=ExposureStatus.ARCHIVED, in_head=False)
    risk = compute_risk(f)
    assert risk.factors["severity"] == points
    assert risk.score == points  # confidence 1.0, no other signal


def test_exposure_points() -> None:
    head = compute_risk(finding())
    other = compute_risk(finding(in_head=False, active_refs=["feature/x"], refs=1))
    archived = compute_risk(finding(exposure_status=ExposureStatus.ARCHIVED, in_head=False))
    assert (head.factors["exposure"], other.factors["exposure"]) == (20, 15)
    assert archived.factors["exposure"] == 0


def test_breach_and_live_add_15_once() -> None:
    assert compute_risk(finding(breach_status=BreachStatus.FOUND)).factors["breach_live"] == 15
    assert compute_risk(finding(verification=VerificationStatus.LIVE)).factors["breach_live"] == 15
    both = finding(breach_status=BreachStatus.FOUND, verification=VerificationStatus.LIVE)
    assert compute_risk(both).factors["breach_live"] == 15


def test_age_and_spread_curves() -> None:
    assert [age_points(d) for d in (0, 30, 365, 1500, 10_000)] == [0, 2, 7, 10, 10]
    assert spread_points(1, 1, 0) == 0
    assert spread_points(2, 2, 2) == 3
    assert spread_points(5, 5, 9) == 5
    assert spread_points(0, 0, 0) == 0  # empty radius never goes negative


def test_confidence_scales_the_subtotal() -> None:
    sure = compute_risk(finding(severity=Severity.HIGH, confidence=1.0))
    unsure = compute_risk(finding(severity=Severity.HIGH, confidence=0.0))
    assert sure.score == 60  # 40 + 20
    assert unsure.score == 36  # 60 * 0.6
    assert unsure.factors["confidence"] == -24


def test_verified_invalid_halves_the_score() -> None:
    f = finding(severity=Severity.HIGH, verification=VerificationStatus.INVALID)
    risk = compute_risk(f)
    assert risk.score == 30 and risk.factors["verified_invalid"] == -30


def test_factors_always_sum_to_score_and_stay_in_bounds() -> None:
    rng = random.Random(7)
    for _ in range(500):
        f = finding(
            severity=rng.choice(list(Severity)),
            exposure_status=rng.choice(list(ExposureStatus)),
            breach_status=rng.choice(list(BreachStatus)),
            verification=rng.choice(list(VerificationStatus)),
            confidence=rng.random(),
            days=rng.randint(0, 5000),
            authors=rng.randint(0, 9),
            files=rng.randint(0, 9),
            refs=rng.randint(0, 9),
            in_head=rng.random() < 0.5,
            active_refs=["main"] if rng.random() < 0.5 else [],
        )
        risk = compute_risk(f)
        assert 0 <= risk.score <= 100
        assert sum(risk.factors.values()) == risk.score


def test_maximum_is_clamped_to_100() -> None:
    f = finding(
        severity=Severity.CRITICAL, breach_status=BreachStatus.FOUND, days=5000,
        authors=4, files=4, refs=4,
    )
    risk = compute_risk(f)
    assert risk.score == 100 and risk.factors["clamp"] == -5  # 55+20+15+10+5 = 105


# ------------------------------------------------------------------ properties
def test_monotonic_in_exposure_breach_and_age() -> None:
    for sev in Severity:
        for conf in (0.2, 0.6, 1.0):
            kw = dict(severity=sev, confidence=conf)
            active = compute_risk(finding(**kw)).score
            archived = compute_risk(
                finding(exposure_status=ExposureStatus.ARCHIVED, in_head=False, **kw)
            ).score
            breached = compute_risk(finding(breach_status=BreachStatus.FOUND, **kw)).score
            older = compute_risk(finding(days=400, **kw)).score
            assert active >= archived
            assert breached >= active
            assert older >= active


def test_critical_active_live_is_at_least_90() -> None:
    f = finding(
        severity=Severity.CRITICAL, verification=VerificationStatus.LIVE, confidence=0.99
    )
    assert compute_risk(f).score >= 90


def test_low_archived_low_confidence_is_at_most_30() -> None:
    f = finding(
        severity=Severity.LOW, exposure_status=ExposureStatus.ARCHIVED, in_head=False,
        confidence=0.3, days=5000, authors=9, files=9, refs=9,
    )
    assert compute_risk(f).score <= 30


def test_score_uses_only_model_fields() -> None:
    a = finding(secret_masked="ghp_****aaaa", fingerprint="1" * 64, snippet="x = ...")
    b = finding(secret_masked="xoxb****bbbb", fingerprint="2" * 64, snippet="y = ...")
    assert compute_risk(a) == compute_risk(b)


def test_buckets_and_description() -> None:
    assert [risk_bucket(s) for s in (0, 24, 25, 49, 50, 74, 75, 100)] == [
        "0-24", "0-24", "25-49", "25-49", "50-74", "50-74", "75-100", "75-100"
    ]
    assert describe_risk({"severity": 55, "age": 0, "confidence": -3}) == (
        "severity +55, confidence -3"
    )


def test_summary_aggregates() -> None:
    fs = [finding(severity=Severity.CRITICAL), finding(severity=Severity.LOW)]
    apply_risk(fs)
    s = summarize("r", fs)
    assert s.max_risk == 75
    assert s.avg_risk == 52.5  # (75 + 30) / 2
    assert s.risk_buckets == {"0-24": 0, "25-49": 1, "50-74": 0, "75-100": 1}
    assert summarize("r", []).risk_buckets == {"0-24": 0, "25-49": 0, "50-74": 0, "75-100": 0}


# ------------------------------------------------------------------ gate
def _result(*scores: int) -> ScanResult:
    findings = []
    for i, score in enumerate(scores):
        f = finding(id=f"f{i}", severity=Severity.LOW)
        f.risk_score = score
        findings.append(f)
    return ScanResult(repo="r", findings=findings)


def test_risk_gate_thresholds() -> None:
    result = _result(10, 80, 92)
    assert not evaluate_gate(result, "none", fail_on_risk=101).violated
    assert evaluate_gate(result, "none", fail_on_risk=0).violated
    gate = evaluate_gate(result, "none", fail_on_risk=80)
    assert gate.violated and len(gate.risk_violations) == 2
    assert gate.message == "Policy gate FAILED: 2 finding(s) with risk >= 80."
    assert evaluate_gate(_result(), "none", fail_on_risk=0).message == (
        "Policy gate PASSED: no findings with risk >= 0."
    )


def test_risk_and_severity_rules_combine() -> None:
    result = _result(10, 92)  # both findings are LOW severity
    gate = evaluate_gate(result, "low", fail_on_risk=90)
    assert gate.message == (
        "Policy gate FAILED: 2 finding(s) at or above 'low'; 1 finding(s) with risk >= 90."
    )
    passed = evaluate_gate(result, "high", fail_on_risk=95)
    assert not passed.violated
    assert passed.message == (
        "Policy gate PASSED: no findings at or above 'high' or with risk >= 95."
    )
    assert evaluate_gate(result, "high").risk_threshold is None
    with pytest.raises(ValueError):
        evaluate_gate(result, "high", fail_on_risk=150)


def test_config_fail_on_risk(tmp_path: Path) -> None:
    assert LeakLensConfig().fail_on_risk is None
    cfg = tmp_path / ".leaklens.yml"
    cfg.write_text("fail_on_risk: 70\n", encoding="utf-8")
    assert load_config(cfg).fail_on_risk == 70
    for bad in ("abc", "-1", "102", "true"):
        cfg.write_text(f"fail_on_risk: {bad}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="fail_on_risk"):
            load_config(cfg)


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, ScanResult]:
    repo = tmp_path_factory.mktemp("risk") / "demo-repo"
    build_demo_repo(repo)
    return repo, scan_target(str(repo))


@requires_git
def test_demo_is_sorted_by_risk(demo) -> None:
    _, result = demo
    scores = [f.risk_score for f in result.findings]
    assert scores == sorted(scores, reverse=True)
    top = result.findings[0]
    assert top.severity == Severity.CRITICAL and top.exposure_status == ExposureStatus.ACTIVE
    assert top.impact_radius.in_head
    active = [f.risk_score for f in result.findings if f.exposure_status == ExposureStatus.ACTIVE
              and f.severity == Severity.CRITICAL]
    archived_env = [f for f in result.findings if f.file == ".env"]
    assert archived_env and all(f.exposure_status == ExposureStatus.ARCHIVED for f in archived_env)
    assert all(f.risk_score < min(active) for f in archived_env)
    for f in result.findings:
        assert sum(f.risk_factors.values()) == f.risk_score


@requires_git
def test_cli_fail_on_risk_and_config_override(demo, tmp_path: Path) -> None:
    repo, result = demo
    out = tmp_path / "out"
    top = result.summary.max_risk
    base = ["scan", str(repo), "--out", str(out), "--fail-on", "none", "-q", "--format", "json"]
    assert runner.invoke(app, [*base, "--fail-on-risk", "101"]).exit_code == 0
    res = runner.invoke(app, [*base, "--fail-on-risk", str(top)])
    assert res.exit_code == 1 and f"with risk >= {top}" in res.output
    assert runner.invoke(app, [*base, "--fail-on-risk", "abc"]).exit_code == 2

    cfg = tmp_path / "strict.yml"
    cfg.write_text("fail_on_risk: 0\n", encoding="utf-8")
    assert runner.invoke(app, [*base, "--config", str(cfg)]).exit_code == 1
    # the CLI flag overrides the config value
    assert runner.invoke(app, [*base, "--config", str(cfg), "--fail-on-risk", "101"]).exit_code == 0


# ------------------------------------------------------------------ rescore and outputs
@requires_git
def test_breach_found_raises_the_risk(make_repo) -> None:
    repo = make_repo()
    pw = fakes.password(random.Random(5))
    commit_file(repo, "config.yml", f"password: {pw}\n", "pw")
    _, suffix = sha1_prefix_suffix(pw)
    before = scan_target(str(repo)).findings[0]

    def pwned(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"{suffix}:3")

    client = httpx.Client(transport=httpx.MockTransport(pwned))
    after = scan_target(
        str(repo), options=ScanOptions(check_breach=True), http_client=client
    ).findings[0]
    assert after.breach_status == BreachStatus.FOUND
    assert after.risk_factors["breach_live"] == 15
    assert after.risk_score > before.risk_score


def test_sarif_and_notify_carry_the_risk() -> None:
    fs = [finding(id=f"f{i}", fingerprint=str(i) * 64, severity=sev) for i, sev in
          enumerate([Severity.LOW, Severity.CRITICAL, Severity.MEDIUM, Severity.HIGH])]
    apply_risk(fs)
    result = ScanResult(repo="r", findings=fs)
    props = [r["properties"] for r in build_sarif(result)["runs"][0]["results"]]
    assert [p["risk_score"] for p in props] == [f.risk_score for f in fs]
    alert = build_alert([result], False, "", "high")
    assert [f.severity for f in alert.top] == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM]
    assert alert.more == 1


def test_defectdojo_hashed_fields_ignore_the_risk() -> None:
    young, old = finding(days=1), finding(days=900)
    apply_risk([young, old])
    assert young.risk_score != old.risk_score
    a, b = to_defectdojo_finding(young), to_defectdojo_finding(old)
    for key in ("title", "description", "unique_id_from_tool", "file_path", "line"):
        assert a[key] == b[key], key
    assert f"Risk: {old.risk_score}/100" in b["severity_justification"]
    assert json.dumps(a)  # still serialisable


# ------------------------------------------------------------------ pre-commit and baselines
def test_baselined_findings_never_fail_the_risk_gate() -> None:
    result = _result(95, 40)
    result.findings[0].baselined = True
    gate = evaluate_gate(result, "none", fail_on_risk=90)
    assert not gate.violated and gate.risk_violations == []


@requires_git
def test_staged_scan_is_scored(make_repo) -> None:
    from leaklens.scanner import Scanner
    from tests.conftest import git

    repo = make_repo("staged-risk")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=31)
    (repo / "config.py").write_text(f'TOKEN = "{gh}"\n', encoding="utf-8")
    git(repo, "add", "config.py")
    [f] = Scanner().scan_staged(str(repo)).findings
    # critical (active) 55 + in HEAD 20, a brand-new secret: no age, no spread
    assert f.risk_factors["severity"] == 55 and f.risk_factors["exposure"] == 20
    assert f.risk_score == sum(f.risk_factors.values()) > 0
