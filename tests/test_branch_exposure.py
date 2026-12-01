"""Tests for exposure across branch and tag tips (``exposure_refs``).

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)
"""

from __future__ import annotations

import pytest
from rich.console import Console

from leaklens import fakes
from leaklens.config import LeakLensConfig
from leaklens.git.exposure import build_exposure_index
from leaklens.git.history import list_ref_tips
from leaklens.masking import fingerprint
from leaklens.models import ExposureStatus, Severity
from leaklens.reporting.terminal import print_summary
from leaklens.scanner import scan_target
from tests.conftest import assert_no_leak, commit_file, git, requires_git

A, R = ExposureStatus.ACTIVE, ExposureStatus.ARCHIVED


def _branch_only_repo(make_repo, secret: str):
    """main: secret added then removed; feature/x: still has it at its tip."""
    repo = make_repo("svc")
    commit_file(repo, "README.md", "svc\n", "init", date="2024-01-01T00:00:00+00:00")
    git(repo, "checkout", "-q", "-b", "feature/x")
    commit_file(repo, "app.py", f'TOKEN = "{secret}"\n', "wip", date="2024-01-02T00:00:00+00:00")
    git(repo, "checkout", "-q", "main")
    return repo


@requires_git
def test_secret_only_on_branch_is_active(make_repo) -> None:
    gh = fakes.make("github-pat", seed=21)
    repo = _branch_only_repo(make_repo, gh)
    result = scan_target(str(repo))
    [f] = result.findings
    assert f.exposure_status == A
    assert f.impact_radius.in_head is False and f.impact_radius.refs == 1
    assert f.active_refs == ["feature/x"]
    assert f.ref_locations == ["feature/x:app.py:1"]
    assert f.head_locations == []
    assert f.severity == Severity.CRITICAL  # high base, raised for active
    assert "ACTIVE on feature/x" in f.impact
    assert f.exposure_label == "active@feature/x"
    assert result.summary.active == 1 and result.summary.active_other_refs == 1
    assert result.settings["exposure_refs"] == "branches"
    assert_no_leak(result.model_dump_json(), gh)


@requires_git
def test_head_mode_keeps_old_behaviour(make_repo) -> None:
    gh = fakes.make("github-pat", seed=22)
    repo = _branch_only_repo(make_repo, gh)
    [f] = scan_target(str(repo), config=LeakLensConfig(exposure_refs="head")).findings
    assert f.exposure_status == R and f.active_refs == []
    assert f.exposure_label == "archived"


@requires_git
def test_secret_in_head_lists_every_branch(make_repo) -> None:
    gh = fakes.make("github-pat", seed=23)
    repo = make_repo()
    commit_file(repo, "a.py", f'T = "{gh}"\n', "c1", date="2024-01-01T00:00:00+00:00")
    git(repo, "branch", "same-as-main")
    git(repo, "checkout", "-q", "-b", "moved")
    commit_file(repo, "b/a.py", f'T = "{gh}"\n', "copy", date="2024-01-02T00:00:00+00:00")
    git(repo, "checkout", "-q", "main")
    findings = scan_target(str(repo)).findings
    assert {f.file for f in findings} == {"a.py", "b/a.py"}
    for f in findings:
        assert f.exposure_status == A and f.impact_radius.in_head
        assert f.active_refs == ["main", "moved", "same-as-main"]
        # only tips that differ from HEAD get their own locations
        assert sorted(f.ref_locations) == ["moved:a.py:1", "moved:b/a.py:1"]
        assert f.exposure_label == "active"
        assert "Also at other branch tips" in f.impact


@requires_git
def test_tags_count_only_in_all_mode(make_repo) -> None:
    gh = fakes.make("github-pat", seed=24)
    repo = make_repo()
    commit_file(repo, "a.py", f'T = "{gh}"\n', "release", date="2024-01-01T00:00:00+00:00")
    git(repo, "tag", "-a", "v1.0", "-m", "first release")  # annotated: must be peeled
    commit_file(repo, "a.py", "T = None\n", "remove", date="2024-01-02T00:00:00+00:00")

    assert {t.name: t.kind for t in list_ref_tips(repo, include_tags=True)} == {
        "main": "branch",
        "v1.0": "tag",
    }
    [branches] = scan_target(str(repo)).findings
    assert branches.exposure_status == R
    [tags] = scan_target(str(repo), config=LeakLensConfig(exposure_refs="all")).findings
    assert tags.exposure_status == A and tags.active_refs == ["v1.0"]
    assert tags.ref_locations == ["v1.0:a.py:1"]


@requires_git
def test_tip_cap_reports_skipped_tips(make_repo) -> None:
    gh = fakes.make("github-pat", seed=25)
    repo = make_repo()
    commit_file(repo, "README.md", "x\n", "init")
    for i in range(3):
        git(repo, "checkout", "-q", "-b", f"b{i}", "main")
        commit_file(repo, f"f{i}.txt", f"{gh}\n", f"c{i}")
    git(repo, "checkout", "-q", "main")
    secrets = {fingerprint(gh): gh}
    index = build_exposure_index(repo, secrets, max_tips=1)
    assert index.tips_skipped == 2 and index.tips_checked == 2  # HEAD + one branch
    assert len(index.refs[fingerprint(gh)]) == 1
    full = build_exposure_index(repo, secrets)
    assert full.refs[fingerprint(gh)] == ["b0", "b1", "b2"]


@requires_git
def test_bare_clone_sees_all_branches(make_repo, tmp_path) -> None:
    gh = fakes.make("github-pat", seed=26)
    repo = _branch_only_repo(make_repo, gh)
    bare = tmp_path / "bare.git"
    git(tmp_path, "clone", "-q", "--bare", str(repo), str(bare))
    [f] = scan_target(str(bare)).findings
    assert f.exposure_status == A and f.active_refs == ["feature/x"]


@requires_git
def test_terminal_shows_branch_label(make_repo) -> None:
    gh = fakes.make("github-pat", seed=27)
    repo = _branch_only_repo(make_repo, gh)
    console = Console(record=True, width=200)
    print_summary(scan_target(str(repo)), console)
    out = console.export_text()
    assert "Active only on other branches: 1" in out and "active@feature/x" in out
    assert_no_leak(out, gh)


def test_exposure_refs_validation() -> None:
    assert LeakLensConfig(exposure_refs="ALL").exposure_refs == "all"
    with pytest.raises(ValueError, match="exposure_refs"):
        LeakLensConfig(exposure_refs="tags")
    with pytest.raises(ValueError, match="exposure mode"):
        build_exposure_index(".", {"x": "y"}, mode="nope")
