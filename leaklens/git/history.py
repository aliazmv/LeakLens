"""Streaming Git history reader.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Runs ``git log --all -p --no-color --unified=0`` as a subprocess and parses the
output line by line, so memory stays bounded by a single file diff no matter
how large the history is. Only *added* lines are emitted: a secret that was
ever committed is visible in history from the commit that added it.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

_COMMIT_MARK = "\x01LEAKLENS\x01"
_LOG_FORMAT = "%x01LEAKLENS%x01%H%x01%an%x01%aI"
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_URL_RE = re.compile(r"^(?:https?://|ssh://|git://|git@[^:]+:|file://)")
MAX_LINES_PER_CHUNK = 20_000


class GitError(RuntimeError):
    """Raised when a git command fails."""


class GitNotFoundError(GitError):
    """Raised when the ``git`` executable is not available on PATH."""


@dataclass(frozen=True, slots=True)
class CommitInfo:
    """Metadata of one commit."""

    sha: str
    author: str
    date: datetime | None


@dataclass(slots=True)
class AddedLine:
    """One line added by a commit: (commit, author, date, file, line_no, added_line)."""

    commit: CommitInfo
    file: str
    line_no: int
    text: str


@dataclass(slots=True)
class FileDiff:
    """All lines added to one file by one commit (in new-file line order)."""

    commit: CommitInfo
    file: str
    lines: list[tuple[int, str]] = field(default_factory=list)


def git_executable() -> str:
    """Return the path to ``git`` or raise :class:`GitNotFoundError` with a clear message."""
    exe = shutil.which("git")
    if not exe:
        raise GitNotFoundError(
            "git executable not found on PATH. Install Git (https://git-scm.com/downloads) "
            "or scan a plain directory with --no-git."
        )
    return exe


def run_git(repo: Path | str, *args: str, input_text: str | None = None) -> str:
    """Run a git command in ``repo`` and return stdout (raises :class:`GitError`)."""
    cmd = [git_executable(), "-C", str(repo), "-c", "core.quotepath=false", *args]
    proc = subprocess.run(
        cmd,
        input=input_text.encode("utf-8") if input_text is not None else None,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {' '.join(args[:2])} failed: {err}")
    return proc.stdout.decode("utf-8", "replace")


def is_git_url(target: str) -> bool:
    """True if ``target`` looks like a remote git URL rather than a local path."""
    return bool(_URL_RE.match(target)) or (target.endswith(".git") and not Path(target).exists())


def is_git_repo(path: Path | str) -> bool:
    """True if ``path`` is inside a git work tree or is a bare repository."""
    try:
        out = run_git(path, "rev-parse", "--is-inside-work-tree", "--is-bare-repository")
    except GitError:
        return False
    return "true" in out


def has_commits(path: Path | str) -> bool:
    """True if the repository has at least one commit on any ref."""
    try:
        return bool(run_git(path, "rev-list", "--all", "--max-count=1").strip())
    except GitError:
        return False


def head_sha(path: Path | str) -> str | None:
    """Return the HEAD commit SHA, or None for an empty repository."""
    try:
        return run_git(path, "rev-parse", "--verify", "HEAD").strip() or None
    except GitError:
        return None


def clone_repo(url: str, dest: Path) -> Path:
    """Bare-clone ``url`` into ``dest`` (all branches and tags) and return the path.

    ``--`` keeps a URL from ever being read as a git option, and credential prompts are
    disabled so a private repository fails fast instead of waiting for a password.
    """
    git = git_executable()
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    proc = subprocess.run(
        [git, "clone", "--bare", "--quiet", "--", url, str(dest)],
        capture_output=True, check=False, env=env, stdin=subprocess.DEVNULL,
    )
    if proc.returncode != 0:
        raise GitError(f"git clone failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return dest


def _parse_date(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _clean_path(raw: str) -> str | None:
    raw = raw.strip()
    if raw == "/dev/null":
        return None
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        raw = raw.encode("latin-1", "replace").decode("utf-8", "replace")
    if raw.startswith("b/"):
        raw = raw[2:]
    return raw


def _resolve_branch(repo: Path | str, branch: str) -> str:
    """Return a rev-parse-able ref for ``branch``, raising :class:`GitError` if missing.

    A bare clone of a remote URL stores branches as remote-tracking refs
    (``origin/main``), so a name that isn't a local branch is retried as
    ``origin/<name>`` before giving up.
    """
    candidates = [branch, f"origin/{branch}"]
    last_error: str | None = None
    for ref in candidates:
        try:
            return (
                run_git(repo, "rev-parse", "--verify", "--quiet", ref).strip() or ref
            )
        except GitError as exc:
            last_error = str(exc)
    raise GitError(f"branch not found: {branch} ({last_error})")


def iter_file_diffs(
    repo: Path | str,
    since: str | None = None,
    max_commits: int | None = None,
    branches: list[str] | None = None,
    max_line_length: int = 4000,
    stats: dict[str, int] | None = None,
) -> Iterator[FileDiff]:
    """Stream :class:`FileDiff` objects for commits.

    By default every ref is scanned (``git log --all``, all branches and tags).
    When ``branches`` is given, only those branches are scanned instead.

    Args:
        repo: path to a work tree or bare repository.
        since: optional ``git log --since`` expression (e.g. ``2024-01-01``).
        max_commits: optional cap on the number of commits read.
        branches: optional list of branch names to scan (default: all refs).
        max_line_length: added lines longer than this are truncated before scanning.
        stats: optional dict updated in place with ``commits`` and ``lines`` counters.
    """
    cmd = [
        git_executable(),
        "-C",
        str(repo),
        "-c",
        "core.quotepath=false",
        "log",
        "-p",
        "--no-color",
        "--unified=0",
        "--no-ext-diff",
        "--no-textconv",
        f"--format={_LOG_FORMAT}",
    ]
    if branches:
        for branch in branches:
            cmd.append(_resolve_branch(repo, branch))
    else:
        cmd.append("--all")
    if since:
        cmd.append(f"--since={since}")
    if max_commits:
        cmd.append(f"--max-count={int(max_commits)}")

    counters = stats if stats is not None else {}
    counters.setdefault("commits", 0)
    counters.setdefault("lines", 0)

    with tempfile.TemporaryFile() as err_buf:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err_buf)
        assert proc.stdout is not None
        commit: CommitInfo | None = None
        current: FileDiff | None = None
        in_header = False
        next_line = 0
        try:
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace").rstrip("\n")
                if line.endswith("\r"):
                    line = line[:-1]

                if line.startswith(_COMMIT_MARK):
                    if current is not None and current.lines:
                        yield current
                    current = None
                    parts = line[len(_COMMIT_MARK) :].split("\x01")
                    sha = parts[0] if parts else ""
                    author = parts[1] if len(parts) > 1 else ""
                    date = _parse_date(parts[2]) if len(parts) > 2 else None
                    commit = CommitInfo(sha=sha, author=author, date=date)
                    counters["commits"] += 1
                    continue

                if line.startswith("diff --git "):
                    if current is not None and current.lines:
                        yield current
                    current = None
                    in_header = True
                    continue

                if in_header:
                    if line.startswith("+++ "):
                        path = _clean_path(line[4:])
                        current = FileDiff(commit, path) if (path and commit) else None
                        continue
                    if line.startswith("@@"):
                        in_header = False
                    else:
                        continue  # ---, index, mode, rename, "Binary files ... differ"

                if line.startswith("@@"):
                    m = _HUNK_RE.match(line)
                    next_line = int(m.group(1)) if m else 0
                    continue

                if current is None:
                    continue
                if line.startswith("+"):
                    text = line[1:]
                    if len(text) > max_line_length:
                        text = text[:max_line_length]
                    current.lines.append((next_line, text))
                    counters["lines"] += 1
                    next_line += 1
                    if len(current.lines) >= MAX_LINES_PER_CHUNK:
                        yield current
                        current = FileDiff(current.commit, current.file)
            if current is not None and current.lines:
                yield current
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
        err_buf.seek(0)
        err = err_buf.read().decode("utf-8", "replace").strip()
        # (If the consumer stops early, GeneratorExit propagates through the
        # ``finally`` above and this check is never reached.)
        if proc.returncode != 0 and "does not have any commits" not in err:
            raise GitError(f"git log failed (exit {proc.returncode}): {err}")


def iter_added_lines(repo: Path | str, **kwargs: object) -> Iterator[AddedLine]:
    """Flatten :func:`iter_file_diffs` into individual :class:`AddedLine` records."""
    for fd in iter_file_diffs(repo, **kwargs):  # type: ignore[arg-type]
        for line_no, text in fd.lines:
            yield AddedLine(commit=fd.commit, file=fd.file, line_no=line_no, text=text)


@dataclass(frozen=True)
class RefTip:
    """A branch or tag and the commit at its tip."""

    name: str  #: short name, e.g. ``main``, ``origin/release/1.x``, ``v1.0``
    commit: str
    kind: str  #: ``branch``, ``remote`` or ``tag``


def list_ref_tips(repo: Path | str, include_tags: bool = False) -> list[RefTip]:
    """Return every local branch, remote-tracking branch and (optionally) tag tip.

    Symbolic refs such as ``origin/HEAD`` are skipped, and annotated tags are
    peeled to their commit. Refs that do not point at a commit are ignored.
    """
    patterns = ["refs/heads", "refs/remotes"] + (["refs/tags"] if include_tags else [])
    fields = (
        "refname", "refname:short", "objecttype", "objectname",
        "*objecttype", "*objectname", "symref",
    )
    fmt = "%00".join(f"%({name})" for name in fields)  # git expands %00 to a NUL byte
    try:
        out = run_git(repo, "for-each-ref", f"--format={fmt}", *patterns)
    except GitError:
        return []
    tips: list[RefTip] = []
    for line in out.splitlines():
        parts = line.split("\x00")
        if len(parts) != 7:
            continue
        full, short, otype, oid, ptype, poid, symref = parts
        if symref:
            continue
        if otype == "tag":
            otype, oid = ptype, poid
        if otype != "commit" or not oid:
            continue
        kind = "tag" if full.startswith("refs/tags/") else (
            "remote" if full.startswith("refs/remotes/") else "branch"
        )
        tips.append(RefTip(name=short, commit=oid, kind=kind))
    return tips


def list_tree_blobs(
    repo: Path | str,
    rev: str = "HEAD",
    max_bytes: int = 2_000_000,
    path_filter: Callable[[str], bool] | None = None,
) -> list[tuple[str, str]]:
    """Return ``(blob_sha, path)`` for every file in ``rev``'s tree up to ``max_bytes``."""
    listing = run_git(repo, "ls-tree", "-r", "-z", "--long", "--full-tree", rev)
    entries: list[tuple[str, str]] = []
    for rec in listing.split("\x00"):
        if not rec or "\t" not in rec:
            continue
        meta, path = rec.split("\t", 1)
        parts = meta.split()
        if len(parts) < 4 or parts[1] != "blob":
            continue
        size = parts[3]
        if size.isdigit() and int(size) > max_bytes:
            continue
        if path_filter is not None and not path_filter(path):
            continue
        entries.append((parts[2], path))
    return entries


def iter_blob_texts(repo: Path | str, shas: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Yield ``(sha, text)`` for each text blob, using one ``git cat-file --batch`` process.

    Binary blobs (NUL byte in the first 8 KiB) and missing objects are skipped.
    """
    proc = subprocess.Popen(
        [git_executable(), "-C", str(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for sha in shas:
            proc.stdin.write(f"{sha}\n".encode())
            proc.stdin.flush()
            header = proc.stdout.readline().decode("utf-8", "replace").split()
            if len(header) < 3 or header[1] == "missing":
                continue
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing newline
            if b"\x00" in data[:8192]:
                continue
            yield sha, data.decode("utf-8", "replace")
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()


def iter_head_blobs(
    repo: Path | str,
    max_bytes: int = 2_000_000,
    path_filter: Callable[[str], bool] | None = None,
) -> Iterator[tuple[str, str]]:
    """Yield ``(path, text)`` for every text file in the HEAD tree (optionally filtered).

    Uses ``git ls-tree`` + a single ``git cat-file --batch`` process. Binary
    files (NUL byte in the first 8 KiB) and files over ``max_bytes`` are skipped.
    """
    if head_sha(repo) is None:
        return
    entries = list_tree_blobs(repo, "HEAD", max_bytes=max_bytes, path_filter=path_filter)
    if not entries:
        return
    paths_by_sha: dict[str, list[str]] = {}
    for sha, path in entries:
        paths_by_sha.setdefault(sha, []).append(path)
    for sha, text in iter_blob_texts(repo, paths_by_sha):
        for path in paths_by_sha[sha]:
            yield path, text
