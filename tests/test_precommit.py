"""Tests for the staged (pre-commit) scan: ``leaklens scan --staged``.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

Every fake credential comes from ``leaklens.fakes`` at runtime; no literal secret is
stored in this file. The staged scan must look at the Git index only: never at unstaged
work-tree edits, never at history, never at deleted lines.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.scanner import Scanner
from tests.conftest import GIT_ENV, assert_no_leak, commit_file, git, requires_git

runner = CliRunner()


def stage(repo: Path, rel: str, content: str | None) -> None:
    """Write (or delete) a file and stage it, without committing."""
    if content is None:
        git(repo, "rm", "-q", rel)
        return
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    git(repo, "add", rel)


def staged_scan(repo: Path):
    """Run a staged scan directly through the scanner (no CLI)."""
    return Scanner().scan_staged(str(repo))


@requires_git
def test_staged_secret_is_found_and_marked(make_repo) -> None:
    repo = make_repo("staged")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=31)
    stage(repo, "src/config.py", f'TOKEN = "{gh}"\n')

    result = staged_scan(repo)
    [finding] = result.findings
    assert result.scan_mode == "staged"
    assert finding.commit_sha == "STAGED"
    assert finding.exposure_status.value == "active"
    assert (finding.file, finding.line, finding.rule_id) == ("src/config.py", 1, "github-pat")
    assert finding.severity.value == "critical"  # high base, raised because it is active
    assert finding.head_locations == ["src/config.py:1"]


@requires_git
def test_unstaged_edit_is_not_scanned(make_repo) -> None:
    repo = make_repo("unstaged")
    stage(repo, "app.py", "DEBUG = False\n")
    commit_file(repo, "README.md", "base\n", "base")
    gh = fakes.make("github-pat", seed=32)
    (repo / "app.py").write_text(f'TOKEN = "{gh}"\n', encoding="utf-8")  # not staged

    assert staged_scan(repo).findings == []


@requires_git
def test_deleted_line_is_not_a_new_exposure(make_repo) -> None:
    repo = make_repo("deleted")
    gh = fakes.make("github-pat", seed=33)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "add token")
    stage(repo, "app.py", "TOKEN = None\n")

    result = staged_scan(repo)
    assert result.findings == []
    assert result.lines_scanned == 1  # the replacement line only


@requires_git
def test_staged_deletion_of_a_whole_file_is_ignored(make_repo) -> None:
    repo = make_repo("rmfile")
    gh = fakes.make("github-pat", seed=34)
    commit_file(repo, "leak.py", f'TOKEN = "{gh}"\n', "add token")
    stage(repo, "leak.py", None)

    assert staged_scan(repo).findings == []


@requires_git
def test_staged_scan_does_not_read_history(make_repo) -> None:
    repo = make_repo("history")
    gh = fakes.make("github-pat", seed=35)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "committed token")
    commit_file(repo, "README.md", "base\n", "base")
    stage(repo, "README.md", "base\nmore docs\n")

    result = staged_scan(repo)  # the committed token is history, not a staged addition
    assert result.findings == []


@requires_git
def test_staged_line_numbers_are_new_file_lines(make_repo) -> None:
    repo = make_repo("lines")
    base = "".join(f"x{i} = {i}\n" for i in range(1, 41))
    commit_file(repo, "app.py", base, "base")
    first = fakes.make("github-pat", seed=36)
    second = fakes.make("slack-webhook", seed=37)
    lines = base.splitlines(keepends=True)
    lines[1] = f'A = "{first}"\n'    # file line 2
    lines[37] = f'B = "{second}"\n'  # file line 38
    stage(repo, "app.py", "".join(lines))

    result = staged_scan(repo)
    assert {f.line for f in result.findings} == {2, 38}


@requires_git
def test_same_secret_staged_in_two_files_is_two_findings(make_repo) -> None:
    repo = make_repo("copies")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=38)
    stage(repo, "a.py", f'TOKEN = "{gh}"\n')
    stage(repo, "b.py", f'TOKEN = "{gh}"\n')

    result = staged_scan(repo)
    assert {f.file for f in result.findings} == {"a.py", "b.py"}
    assert result.summary.unique_secrets == 1


@requires_git
def test_inline_ignore_suppresses_a_staged_finding(make_repo) -> None:
    repo = make_repo("ignore")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=39)
    stage(repo, "app.py", f'TOKEN = "{gh}"  # leaklens:ignore\n')

    assert staged_scan(repo).findings == []


@requires_git
def test_staged_cli_passes_on_an_empty_index(make_repo, tmp_path: Path) -> None:
    repo = make_repo("clean")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    out = tmp_path / "reports"

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "No staged secrets" in res.output
    assert not out.exists()  # a hook must not write reports into the repository


@requires_git
def test_staged_cli_defaults_to_the_current_folder(make_repo, monkeypatch) -> None:
    repo = make_repo("cwd")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=40)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')
    monkeypatch.chdir(repo)

    res = runner.invoke(app, ["scan", "--staged", "--fail-on", "high"])
    assert res.exit_code == 1, res.output
    assert "leak.py:1" in res.output


@requires_git
def test_staged_cli_blocks_under_policy_and_stays_masked(make_repo) -> None:
    repo = make_repo("block")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=41)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--fail-on", "high"])
    assert res.exit_code == 1, res.output
    assert "Policy gate FAILED" in res.output
    assert "leak.py:1" in res.output
    assert "leaklens:ignore" in res.output  # safe remediation guidance is shown
    assert_no_leak(res.output, gh)


@requires_git
def test_staged_cli_honours_fail_on_none(make_repo) -> None:
    repo = make_repo("nopolicy")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=42)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--fail-on", "none"])
    assert res.exit_code == 0, res.output
    assert "Policy gate disabled" in res.output


@requires_git
def test_staged_cli_rejects_history_only_flags(make_repo) -> None:
    repo = make_repo("flags")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")

    for flag in (["--since", "2024-01-01"], ["--max-commits", "5"], ["--no-git"]):
        res = runner.invoke(app, ["scan", str(repo), "--staged", *flag])
        assert res.exit_code == 2, res.output
        assert "--staged" in res.output


@requires_git
def test_staged_scan_requires_a_git_repository(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    res = runner.invoke(app, ["scan", str(plain), "--staged"])
    assert res.exit_code == 2, res.output
    assert "not a git repository" in res.output


@requires_git
def test_staged_scan_refuses_unresolved_conflicts(make_repo) -> None:
    repo = make_repo("conflict")
    commit_file(repo, "app.py", "value = 1\n", "base")
    git(repo, "checkout", "-q", "-b", "other")
    commit_file(repo, "app.py", "value = 2\n", "other side")
    git(repo, "checkout", "-q", "main")
    commit_file(repo, "app.py", "value = 3\n", "main side")
    merge = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "merge", "other"],
        cwd=repo, capture_output=True, check=False,
        env={**os.environ, **GIT_ENV},
    )
    assert merge.returncode != 0  # the merge really conflicted

    res = runner.invoke(app, ["scan", str(repo), "--staged"])
    assert res.exit_code == 2, res.output
    assert "unresolved merge conflicts" in res.output


@requires_git
def test_staged_scan_is_fast_on_a_small_repository(make_repo) -> None:
    repo = make_repo("fast")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    stage(repo, "app.py", "DEBUG = False\nPORT = 8080\n")

    result = staged_scan(repo)
    assert result.findings == []
    assert result.duration_seconds < 2.0  # a pre-commit hook must not feel slow
