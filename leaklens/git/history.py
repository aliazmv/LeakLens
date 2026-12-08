"""Streaming Git history reader.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Runs ``git log --all -p --no-color --unified=0`` as a subprocess and parses the
output line by line, so memory stays bounded by a single file diff no matter
how large the history is. Only *added* lines are emitted: a secret that was
ever committed is visible in history from the commit that added it.
"""

from __future__ import annotations

import codecs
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
_LOG_FORMAT = "%x01LEAKLENS%x01%H%x01%an%x01%aI%x01%ae"
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_URL_RE = re.compile(r"^(?:https?://|ssh://|git://|git@[^:]+:|file://)")
MAX_LINES_PER_CHUNK = 20_000
#: pseudo ``commit_sha`` of a staged-scan finding: the line is not committed yet.
STAGED_SHA = "STAGED"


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
    #: author e-mail; used only by the opt-in ``--include-authors`` account breach check
    email: str = ""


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


#: fixed "a/" / "b/" path prefixes: the user's diff.mnemonicPrefix ("i/app.py" in a staged
#: diff) or diff.noprefix config would otherwise change every reported file path
_DIFF_PREFIXES: tuple[str, ...] = ("--src-prefix=a/", "--dst-prefix=b/")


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
        # git C-quotes a path with \", \, 	 or octal bytes (Ã¼); other characters
        # are raw UTF-8. Unescape at byte level so "sənəd" and "Ã¼ber" both survive.
        raw = codecs.escape_decode(raw[1:-1].encode("utf-8"))[0].decode("utf-8", "replace")
    if raw.startswith("b/"):
        raw = raw[2:]
    return raw


class _DiffParser:
    """Incremental parser for ``git log -p`` and ``git diff --cached`` output.

    The caller feeds decoded output lines and receives a :class:`FileDiff` each time one
    file's diff is complete. Both the history scan and the staged scan use this one state
    machine, so hunk headers, renames, binary files and content lines are read with
    exactly the same rules; only the source of the lines differs.
    """

    def __init__(
        self,
        commit: CommitInfo | None = None,
        max_line_length: int = 4000,
        stats: dict[str, int] | None = None,
    ) -> None:
        self.commit = commit
        self.max_line_length = max_line_length
        self.counters = stats if stats is not None else {}
        self.counters.setdefault("commits", 0)
        self.counters.setdefault("lines", 0)
        self._current: FileDiff | None = None
        self._in_header = False
        self._next_line = 0

    def feed(self, line: str) -> FileDiff | None:
        """Parse one output line; return a completed :class:`FileDiff`, if any."""
        if line.startswith(_COMMIT_MARK):
            done = self._flush()
            parts = line[len(_COMMIT_MARK) :].split("\x01")
            self.commit = CommitInfo(
                sha=parts[0] if parts else "",
                author=parts[1] if len(parts) > 1 else "",
                date=_parse_date(parts[2]) if len(parts) > 2 else None,
                email=parts[3].strip() if len(parts) > 3 else "",
            )
            self.counters["commits"] += 1
            return done

        if line.startswith("diff --git "):
            done = self._flush()
            self._in_header = True
            return done

        if self._in_header:
            if line.startswith("+++ "):
                path = _clean_path(line[4:])
                self._current = FileDiff(self.commit, path) if (path and self.commit) else None
                return None
            if not line.startswith("@@"):
                return None  # ---, index, mode, rename, "Binary files ... differ"
            self._in_header = False

        if line.startswith("@@"):
            m = _HUNK_RE.match(line)
            self._next_line = int(m.group(1)) if m else 0
            return None

        if self._current is None or not line.startswith("+"):
            return None
        text = line[1:]
        if len(text) > self.max_line_length:
            text = text[: self.max_line_length]
        self._current.lines.append((self._next_line, text))
        self.counters["lines"] += 1
        self._next_line += 1
        if len(self._current.lines) >= MAX_LINES_PER_CHUNK:
            done, self._current = self._current, FileDiff(self.commit, self._current.file)
            return done
        return None

    def close(self) -> FileDiff | None:
        """Return the last file diff when the output ends."""
        return self._flush()

    def _flush(self) -> FileDiff | None:
        done = self._current
        self._current = None
        return done if done is not None and done.lines else None


def _stream_diffs(
    cmd: list[str], parser: _DiffParser, *, label: str, tolerate: str = ""
) -> Iterator[FileDiff]:
    """Run ``cmd``, feed its stdout to ``parser`` and yield every completed diff.

    ``tolerate`` is an error-text fragment that is not treated as a failure (``git log``
    on a repository without commits).
    """
    with tempfile.TemporaryFile() as err_buf:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err_buf)
        assert proc.stdout is not None
        try:
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace").rstrip("\n")
                if line.endswith("\r"):
                    line = line[:-1]
                done = parser.feed(line)
                if done is not None:
                    yield done
            done = parser.close()
            if done is not None:
                yield done
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
        err_buf.seek(0)
        err = err_buf.read().decode("utf-8", "replace").strip()
        # (If the consumer stops early, GeneratorExit propagates through the
        # ``finally`` above and this check is never reached.)
        if proc.returncode != 0 and (not tolerate or tolerate not in err):
            raise GitError(f"{label} failed (exit {proc.returncode}): {err}")


def iter_file_diffs(
    repo: Path | str,
    since: str | None = None,
    max_commits: int | None = None,
    max_line_length: int = 4000,
    stats: dict[str, int] | None = None,
) -> Iterator[FileDiff]:
    """Stream :class:`FileDiff` objects for every commit reachable from any ref.

    Args:
        repo: path to a work tree or bare repository.
        since: optional ``git log --since`` expression (e.g. ``2024-01-01``).
        max_commits: optional cap on the number of commits read.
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
        "--all",
        "-p",
        "--no-color",
        "--unified=0",
        "--no-ext-diff",
        "--no-textconv",
        *_DIFF_PREFIXES,
        f"--format={_LOG_FORMAT}",
    ]
    if since:
        cmd.append(f"--since={since}")
    if max_commits:
        cmd.append(f"--max-count={int(max_commits)}")

    parser = _DiffParser(max_line_length=max_line_length, stats=stats)
    yield from _stream_diffs(
        cmd, parser, label="git log", tolerate="does not have any commits"
    )


def iter_staged_diffs(
    repo: Path | str,
    max_line_length: int = 4000,
    stats: dict[str, int] | None = None,
) -> Iterator[FileDiff]:
    """Stream the added lines of the **staged** diff only (index versus HEAD).

    Runs ``git diff --cached --unified=0`` and reuses :class:`_DiffParser`, so a staged
    scan reads hunks exactly like the history scan. Unstaged work-tree edits, untracked
    files and every existing commit are ignored: this is what ``git commit`` would add.

    Every :class:`FileDiff` carries the pseudo commit ``STAGED``, because the line is not
    committed yet. Deleted files and deleted lines produce no added lines, so a removal
    can never look like a new exposure. An index with unresolved merge conflicts is
    rejected instead of being parsed as a combined diff.
    """
    if not is_git_repo(repo):
        raise GitError(f"not a git repository: {repo}")
    unmerged = run_git(repo, "diff", "--cached", "--name-only", "--diff-filter=U")
    if unmerged.strip():
        raise GitError(
            "the index has unresolved merge conflicts; resolve them and re-add the files "
            "before scanning staged changes"
        )
    cmd = [
        git_executable(),
        "-C",
        str(repo),
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--no-color",
        "--unified=0",
        "--no-ext-diff",
        "--no-textconv",
        *_DIFF_PREFIXES,
        "--diff-filter=ACMR",
    ]
    parser = _DiffParser(
        commit=CommitInfo(sha=STAGED_SHA, author="", date=None),
        max_line_length=max_line_length,
        stats=stats,
    )
    yield from _stream_diffs(cmd, parser, label="git diff --cached")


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
