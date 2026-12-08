"""Tests for the streaming git history parser.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

from leaklens.git.history import (
    _clean_path,
    has_commits,
    head_sha,
    is_git_repo,
    is_git_url,
    iter_added_lines,
    iter_file_diffs,
    iter_head_blobs,
)
from tests.conftest import commit_file, requires_git


@requires_git
def test_added_lines_with_line_numbers(make_repo) -> None:
    repo = make_repo()
    c1 = commit_file(repo, "app.py", "a = 1\nb = 2\n", "init", date="2024-01-01T10:00:00+00:00")
    c2 = commit_file(repo, "app.py", "a = 1\nx = 9\nb = 2\n", "add x")
    commit_file(repo, "app.py", "a = 1\nb = 2\n", "remove x")

    lines = list(iter_added_lines(repo))
    by_commit = {}
    for al in lines:
        by_commit.setdefault(al.commit.sha, []).append((al.file, al.line_no, al.text))
    assert by_commit[c1] == [("app.py", 1, "a = 1"), ("app.py", 2, "b = 2")]
    assert by_commit[c2] == [("app.py", 2, "x = 9")]
    first = next(al for al in lines if al.commit.sha == c1)
    assert first.commit.author == "Test Dev"
    assert first.commit.date is not None and first.commit.date.year == 2024


@requires_git
def test_header_lookalike_content_is_not_a_header(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "notes.md", "++ plus\n-- minus\n", "init")
    texts = [al.text for al in iter_added_lines(repo)]
    assert "++ plus" in texts and "-- minus" in texts


@requires_git
def test_deleted_file_and_branches(make_repo) -> None:
    from tests.conftest import git

    repo = make_repo()
    commit_file(repo, "keep.txt", "keep\n", "init")
    git(repo, "checkout", "-q", "-b", "feature")
    commit_file(repo, "feat.txt", "on-branch\n", "feature work")
    git(repo, "checkout", "-q", "main")
    commit_file(repo, "keep.txt", None, "delete")
    stats: dict[str, int] = {}
    diffs = list(iter_file_diffs(repo, stats=stats))
    files = {d.file for d in diffs}
    assert "feat.txt" in files  # --all includes other branches
    assert stats["commits"] == 3


@requires_git
def test_max_commits_and_head_blobs(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "a.txt", "one\n", "c1")
    commit_file(repo, "b.txt", "two\n", "c2")
    stats: dict[str, int] = {}
    list(iter_file_diffs(repo, max_commits=1, stats=stats))
    assert stats["commits"] == 1
    blobs = dict(iter_head_blobs(repo))
    assert blobs == {"a.txt": "one\n", "b.txt": "two\n"}
    assert is_git_repo(repo) and has_commits(repo) and head_sha(repo)


@requires_git
def test_empty_repo(make_repo) -> None:
    repo = make_repo()
    assert list(iter_file_diffs(repo)) == []
    assert head_sha(repo) is None
    assert list(iter_head_blobs(repo)) == []


def test_helpers() -> None:
    assert is_git_url("https://github.com/org/repo.git")
    assert is_git_url("git@github.com:org/repo.git")
    assert not is_git_url(".")
    assert _clean_path("b/src/app.py") == "src/app.py"
    assert _clean_path("/dev/null") is None


def test_quoted_paths_keep_non_ascii_names() -> None:
    """git C-quotes paths with ", \\ or a tab; other characters stay raw UTF-8."""
    bs, q = "\\", '"'
    assert _clean_path(f'{q}b/sənəd {bs}{q}x{bs}{q}.txt{q}') == 'sənəd "x".txt'
    assert _clean_path(f"{q}b/a{bs}tb.txt{q}") == "a\tb.txt"
    # core.quotepath=true style octal bytes: \303\274 is UTF-8 for u-umlaut
    assert _clean_path(f"{q}b/{bs}303{bs}274ber.txt{q}") == "über.txt"
