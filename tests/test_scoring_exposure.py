"""Tests for severity scoring, exposure classification and the scanner.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from leaklens import fakes
from leaklens.git.exposure import build_head_index, index_texts
from leaklens.masking import fingerprint
from leaklens.models import BreachStatus, ExposureStatus, Severity, VerificationStatus
from leaklens.remediation.guides import get_guide, remediation_steps
from leaklens.scanner import Scanner, ScanOptions, repo_display_name, scan_target
from leaklens.scoring.severity import compute_radius, compute_severity, describe_impact
from tests.conftest import assert_no_leak, commit_file, requires_git

A, R = ExposureStatus.ACTIVE, ExposureStatus.ARCHIVED


def test_severity_policy() -> None:
    assert compute_severity(Severity.HIGH, A) == Severity.CRITICAL
    assert compute_severity(Severity.MEDIUM, A) == Severity.HIGH
    assert compute_severity(Severity.LOW, R) == Severity.MEDIUM  # archived floor
    assert compute_severity(Severity.HIGH, R) == Severity.HIGH
    assert compute_severity(Severity.LOW, R, BreachStatus.FOUND) == Severity.CRITICAL
    assert (
        compute_severity(Severity.LOW, A, verification=VerificationStatus.LIVE)
        == Severity.CRITICAL
    )


def test_radius_and_impact_text() -> None:
    first = datetime.now(UTC) - timedelta(days=10)
    radius = compute_radius(3, 2, 1, first, in_head=False)
    assert radius.days_exposed == 10
    text = describe_impact("Grants access.", R, radius, "abcdef1234", [])
    assert "ARCHIVED" in text and "abcdef12" in text and "3 commit(s)" in text
    text2 = describe_impact("x", A, radius, "abc", ["a.py:3"], BreachStatus.FOUND)
    assert "ACTIVE" in text2 and "a.py:3" in text2 and "BREACHED" in text2


def test_remediation_steps_are_exposure_aware() -> None:
    assert get_guide("aws").title.startswith("Rotate")
    assert get_guide("does-not-exist").key == "generic"
    _, active = remediation_steps("github", A)
    _, archived = remediation_steps("github", R)
    assert any("filter-repo" in s for s in archived)
    assert len(active) > len(archived)  # active adds "remove from HEAD"


def test_index_texts_simple_and_pem() -> None:
    gh = fakes.make("github-pat")
    pem = fakes.pem_private_key(random.Random(1))
    body = "".join(pem.splitlines()[1:-1])
    secrets = {fingerprint(gh): gh, fingerprint(body): body}
    blobs = [("a.py", f"x = 1\nT = '{gh}'\n"), ("k.pem", pem + "\n")]
    idx = index_texts(blobs, secrets, multiline_fps={fingerprint(body)})
    assert idx.locations[fingerprint(gh)] == ["a.py:2"]
    assert idx.is_active(fingerprint(body))
    assert not index_texts([("b.py", "nothing")], secrets).locations


@requires_git
def test_scanner_active_vs_archived(make_repo) -> None:
    repo = make_repo("svc")
    gh = fakes.make("github-pat")
    stripe = fakes.make("stripe-live-secret-key")
    commit_file(repo, "app.py", f'GITHUB_TOKEN = "{gh}"\n', "add token",
                date="2024-01-01T00:00:00+00:00")
    commit_file(repo, ".env", f"STRIPE_KEY={stripe}\n", "add env",
                date="2024-01-02T00:00:00+00:00")
    commit_file(repo, ".env", None, "remove env", date="2024-01-03T00:00:00+00:00")
    commit_file(repo, "app.py", f'GITHUB_TOKEN = "{gh}"\nDEBUG = True\n', "touch",
                date="2024-01-04T00:00:00+00:00")
    result = scan_target(str(repo))
    by_rule = {f.rule_id: f for f in result.findings}
    assert set(by_rule) == {"github-pat", "stripe-live-secret-key"}
    gh_f, st_f = by_rule["github-pat"], by_rule["stripe-live-secret-key"]
    assert gh_f.exposure_status == A and gh_f.severity == Severity.CRITICAL
    assert gh_f.head_locations == ["app.py:1"]
    assert st_f.exposure_status == R and st_f.severity == Severity.CRITICAL  # base critical
    assert st_f.file == ".env" and st_f.line == 1
    assert result.commits_scanned == 4
    assert result.repo == "svc"
    dump = result.model_dump_json()
    assert_no_leak(dump, gh)
    assert_no_leak(dump, stripe)


@requires_git
def test_dedup_first_and_last_seen(make_repo) -> None:
    repo = make_repo()
    gh = fakes.make("github-pat", seed=7)
    c1 = commit_file(repo, "a.py", f'T = "{gh}"\n', "c1", date="2024-02-01T00:00:00+00:00")
    commit_file(repo, "a.py", f'X = 1\nT = "{gh}"\n', "c2", date="2024-02-02T00:00:00+00:00")
    commit_file(repo, "a.py", "X = 1\n", "c3", date="2024-02-03T00:00:00+00:00")
    c4 = commit_file(repo, "a.py", f'X = 1\nT = "{gh}"\n', "c4",
                     date="2024-02-04T00:00:00+00:00")
    [f] = scan_target(str(repo)).findings
    assert f.first_seen_commit == c1 and f.commit_sha == c1 and f.line == 1
    assert f.last_seen_commit == c4
    assert f.occurrences == 2  # c1 and c4 (c2 only inserted a line above it)
    assert f.exposure_status == A


def test_filesystem_mode(tmp_path) -> None:
    gh = fakes.make("github-pat", seed=11)
    (tmp_path / "cfg.py").write_text(f'TOKEN = "{gh}"\n', encoding="utf-8")
    result = Scanner(options=ScanOptions(no_git=True)).scan(str(tmp_path))
    assert result.scan_mode == "filesystem"
    [f] = result.findings
    assert f.exposure_status == A and f.commit_sha == "WORKTREE"


def test_repo_display_name() -> None:
    assert repo_display_name("https://github.com/org/my-repo.git") == "my-repo"
    assert repo_display_name("git@github.com:org/thing.git") == "thing"
    assert repo_display_name("/tmp/x/demo-repo/") == "demo-repo"


@requires_git
def test_head_index_on_repo(make_repo) -> None:
    repo = make_repo()
    gh = fakes.make("github-pat", seed=3)
    commit_file(repo, "x.txt", f"{gh}\n", "c")
    idx = build_head_index(repo, {fingerprint(gh): gh})
    assert idx.locations[fingerprint(gh)] == ["x.txt:1"]


def test_low_confidence_generic_findings_are_low_severity() -> None:
    from leaklens.scoring.severity import is_low_confidence

    # test data / dummy values: the filters already judged them unlikely (confidence < 0.2)
    assert is_low_confidence("generic-password", 0.05)
    assert is_low_confidence("generic-high-entropy", 0.15)
    assert is_low_confidence("xml-password", 0.1)
    # a normal generic finding, and any specific rule, keep their severity
    assert not is_low_confidence("generic-password", 0.6)
    assert not is_low_confidence("generic-password", 0.2)
    assert not is_low_confidence("aws-access-key-id", 0.05)
    assert not is_low_confidence("private-key", 0.0)

    sev = compute_severity(Severity.HIGH, ExposureStatus.ACTIVE, low_confidence=True)
    assert sev == Severity.LOW
    assert compute_severity(Severity.HIGH, ExposureStatus.ACTIVE) == Severity.CRITICAL
    # a breach hit or a live verification still wins
    assert (
        compute_severity(
            Severity.HIGH, ExposureStatus.ACTIVE, BreachStatus.FOUND, low_confidence=True
        )
        == Severity.CRITICAL
    )
