"""Active vs archived exposure: is the secret still present at a branch tip?

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

A secret is **active** when its exact value still occurs in some file of the
HEAD tree, or (by default) in the tree at the tip of any other branch: anyone
who checks out that code can use it. Otherwise it is **archived**: deleted from
every tip but still recoverable from Git history by anyone with a clone. Both
require rotation, but active leaks come first.

Which tips count is set by ``exposure_refs`` in ``.leaklens.yml``:

* ``head``: only the HEAD tree (the behaviour before v0.8.0);
* ``branches`` (default): HEAD plus every local and remote-tracking branch;
* ``all``: branches plus tags (released versions).

Each distinct blob is read and searched once, however many branches share it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from leaklens.git.history import (
    head_sha,
    iter_blob_texts,
    iter_head_blobs,
    list_ref_tips,
    list_tree_blobs,
)
from leaklens.masking import fingerprint

_PEM_NORMALIZE_RE = re.compile(r"\\n|\\r|[\s\"',;]")
MAX_LOCATIONS = 10
#: distinct tip commits (besides HEAD) whose trees are searched; more are skipped with a warning
MAX_EXPOSURE_TIPS = 200
EXPOSURE_MODES = ("head", "branches", "all")


@dataclass
class HeadIndex:
    """Where history secrets still exist: in HEAD and at other branch or tag tips.

    ``locations`` holds ``path:line`` entries in the HEAD tree. ``refs`` holds the
    names of every branch or tag whose tip tree contains the secret, and
    ``ref_locations`` holds ``ref:path:line`` entries for tips that differ from HEAD.
    """

    locations: dict[str, list[str]] = field(default_factory=dict)
    refs: dict[str, list[str]] = field(default_factory=dict)
    ref_locations: dict[str, list[str]] = field(default_factory=dict)
    files_checked: int = 0
    tips_checked: int = 0
    tips_skipped: int = 0

    def is_active(self, fp: str) -> bool:
        """True if the fingerprint occurs in HEAD or at any indexed branch/tag tip."""
        return fp in self.locations or fp in self.refs

    def in_head(self, fp: str) -> bool:
        """True if the fingerprint occurs in the HEAD tree."""
        return fp in self.locations

    def add(self, fp: str, location: str) -> None:
        """Record a HEAD location for a fingerprint (capped)."""
        locs = self.locations.setdefault(fp, [])
        if location not in locs and len(locs) < MAX_LOCATIONS:
            locs.append(location)

    def add_ref(self, fp: str, ref: str, location: str | None = None) -> None:
        """Record that ``ref``'s tip contains the fingerprint (optionally where)."""
        names = self.refs.setdefault(fp, [])
        if ref not in names:
            names.append(ref)
        if location is not None:
            locs = self.ref_locations.setdefault(fp, [])
            entry = f"{ref}:{location}"
            if entry not in locs and len(locs) < MAX_LOCATIONS:
                locs.append(entry)


class _Matcher:
    """Finds known secrets in a text; built once per scan."""

    def __init__(self, secrets: Mapping[str, str], multiline_fps: Iterable[str] = ()) -> None:
        multi = set(multiline_fps)
        simple = {fp: s for fp, s in secrets.items() if fp not in multi and s}
        self.pem = {fp: s for fp, s in secrets.items() if fp in multi and s}
        self.pattern = (
            re.compile(
                "|".join(re.escape(s) for s in sorted(simple.values(), key=len, reverse=True))
            )
            if simple
            else None
        )

    def match(self, text: str) -> list[tuple[str, int | None]]:
        """Return ``(fingerprint, line)`` hits; ``line`` is None for PEM bodies."""
        hits: list[tuple[str, int | None]] = []
        if self.pattern is not None:
            for m in self.pattern.finditer(text):
                hits.append((fingerprint(m.group(0)), _line_of(text, m.start())))
        if self.pem and "PRIVATE KEY" in text:
            normalized = _PEM_NORMALIZE_RE.sub("", text)
            for fp, body in self.pem.items():
                if body in normalized:
                    hits.append((fp, None))
        return hits


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _loc(path: str, line: int | None) -> str:
    return path if line is None else f"{path}:{line}"


def index_texts(
    blobs: Iterable[tuple[str, str]],
    secrets: Mapping[str, str],
    multiline_fps: Iterable[str] = (),
) -> HeadIndex:
    """Search every ``(path, text)`` blob for the given secrets.

    Args:
        blobs: iterable of HEAD file paths and contents.
        secrets: fingerprint -> raw secret (in memory only).
        multiline_fps: fingerprints of PEM-style secrets whose stored value has
            whitespace removed; these are matched against a normalized copy.
    """
    index = HeadIndex()
    if not secrets:
        return index
    matcher = _Matcher(secrets, multiline_fps)
    for path, text in blobs:
        index.files_checked += 1
        for fp, line in matcher.match(text):
            index.add(fp, _loc(path, line))
    return index


def build_head_index(
    repo: Path | str,
    secrets: Mapping[str, str],
    multiline_fps: Iterable[str] = (),
    max_bytes: int = 2_000_000,
) -> HeadIndex:
    """Index which history secrets still exist in the repository's HEAD tree."""
    return index_texts(iter_head_blobs(repo, max_bytes=max_bytes), secrets, multiline_fps)


def build_exposure_index(
    repo: Path | str,
    secrets: Mapping[str, str],
    multiline_fps: Iterable[str] = (),
    max_bytes: int = 2_000_000,
    mode: str = "branches",
    max_tips: int = MAX_EXPOSURE_TIPS,
) -> HeadIndex:
    """Index which history secrets still exist in HEAD and at branch (and tag) tips.

    Args:
        mode: ``head``, ``branches`` or ``all`` (see the module docstring).
        max_tips: cap on distinct non-HEAD tip commits searched; the rest are
            counted in ``tips_skipped`` so the caller can warn.
    """
    if mode not in EXPOSURE_MODES:
        raise ValueError(f"exposure mode must be one of {', '.join(EXPOSURE_MODES)}: {mode!r}")
    if mode == "head":
        return build_head_index(repo, secrets, multiline_fps, max_bytes=max_bytes)
    index = HeadIndex()
    if not secrets:
        return index

    head = head_sha(repo)
    refs_by_commit: dict[str, list[str]] = {}
    for tip in list_ref_tips(repo, include_tags=mode == "all"):
        refs_by_commit.setdefault(tip.commit, []).append(tip.name)
    commits = [c for c in refs_by_commit if c != head]
    if len(commits) > max_tips:
        index.tips_skipped = len(commits) - max_tips
        commits = commits[:max_tips]
    if head is not None:
        commits.insert(0, head)
    index.tips_checked = len(commits)

    # blob -> every (tip commit, path) that holds it, so shared files are read once
    where: dict[str, list[tuple[str, str]]] = {}
    for commit in commits:
        for sha, path in list_tree_blobs(repo, commit, max_bytes=max_bytes):
            where.setdefault(sha, []).append((commit, path))

    matcher = _Matcher(secrets, multiline_fps)
    for sha, text in iter_blob_texts(repo, where):
        index.files_checked += 1
        hits = matcher.match(text)
        if not hits:
            continue
        for commit, path in where[sha]:
            in_head = commit == head
            for fp, line in hits:
                loc = _loc(path, line)
                if in_head:
                    index.add(fp, loc)
                for ref in refs_by_commit.get(commit, []):
                    index.add_ref(fp, ref, None if in_head else loc)
    for names in index.refs.values():
        names.sort()
    return index
