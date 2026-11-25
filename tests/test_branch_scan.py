"""Verify multi-branch scanning: user can select which branches to scan.

Author/Owner: LeakLens Team
"""

from __future__ import annotations

from leaklens.git.history import iter_file_diffs
from leaklens.scanner import Scanner, ScanOptions
from tests.conftest import commit_file, git, requires_git


@requires_git
def test_iter_file_diffs_branches_filter(make_repo) -> None:
    """Only commits reachable from the named branches are streamed."""
    repo = make_repo()
    commit_file(repo, "a.txt", "a = 1\n", "init", date="2024-01-01T10:00:00+00:00")
    git(repo, "checkout", "-q", "-b", "dev")
    commit_file(repo, "b.txt", "SECRET=AKIA7X9K2M5P8R4T1WQ3\n", "on dev")
    git(repo, "checkout", "-q", "main")

    all_files = {d.file for d in iter_file_diffs(repo)}
    assert "b.txt" in all_files  # default --all includes dev branch

    main_files = {d.file for d in iter_file_diffs(repo, branches=["main"])}
    assert main_files == {"a.txt"}

    dev_files = {d.file for d in iter_file_diffs(repo, branches=["dev"])}
    # dev branched from main, so its history includes main's commits too.
    assert dev_files == {"a.txt", "b.txt"}


@requires_git
def test_scanner_branches_option(make_repo) -> None:
    """Scanner honors ScanOptions.branches."""
    repo = make_repo()
    commit_file(repo, "a.txt", "a = 1\n", "init")
    git(repo, "checkout", "-q", "-b", "dev")
    commit_file(repo, "b.txt", "SECRET=AKIA7X9K2M5P8R4T1WQ3\n", "on dev")
    git(repo, "checkout", "-q", "main")

    opts_all = ScanOptions()
    res_all = Scanner(options=opts_all).scan(str(repo))
    assert any(f.file == "b.txt" for f in res_all.findings)

    opts_dev = ScanOptions(branches=["dev"])
    res_dev = Scanner(options=opts_dev).scan(str(repo))
    assert any(f.file == "b.txt" for f in res_dev.findings)

    opts_main = ScanOptions(branches=["main"])
    res_main = Scanner(options=opts_main).scan(str(repo))
    assert not any(f.file == "b.txt" for f in res_main.findings)


@requires_git
def test_unknown_branch_raises(make_repo) -> None:
    """A branch that does not exist produces a clear error."""
    repo = make_repo()
    commit_file(repo, "a.txt", "a = 1\n", "init")
    opts = ScanOptions(branches=["no-such-branch"])
    try:
        Scanner(options=opts).scan(str(repo))
    except Exception as exc:
        assert "branch not found" in str(exc).lower()
    else:
        raise AssertionError("expected GitError for unknown branch")
