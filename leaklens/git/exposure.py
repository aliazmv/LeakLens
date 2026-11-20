"""Active vs archived exposure: is the secret still present in the HEAD tree?

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

A secret is **active** when its exact value still occurs in some file of the
HEAD tree, meaning anyone reading the current code can use it. Otherwise it is
**archived**: deleted from HEAD but still recoverable from Git history by
anyone with a clone. Both require rotation, but active leaks come first.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from leaklens.git.history import iter_head_blobs
from leaklens.masking import fingerprint

_PEM_NORMALIZE_RE = re.compile(r"\\n|\\r|[\s\"',;]")
MAX_LOCATIONS = 10


@dataclass
class HeadIndex:
    """Fingerprint -> list of ``path:line`` locations in the HEAD tree."""

    locations: dict[str, list[str]] = field(default_factory=dict)
    files_checked: int = 0

    def is_active(self, fp: str) -> bool:
        """True if the fingerprint occurs in HEAD."""
        return fp in self.locations

    def add(self, fp: str, location: str) -> None:
        """Record a HEAD location for a fingerprint (capped)."""
        locs = self.locations.setdefault(fp, [])
        if location not in locs and len(locs) < MAX_LOCATIONS:
            locs.append(location)


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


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
    multi = set(multiline_fps)
    simple = {fp: s for fp, s in secrets.items() if fp not in multi and s}
    pem = {fp: s for fp, s in secrets.items() if fp in multi and s}
    pattern = (
        re.compile("|".join(re.escape(s) for s in sorted(simple.values(), key=len, reverse=True)))
        if simple
        else None
    )
    for path, text in blobs:
        index.files_checked += 1
        if pattern is not None:
            for m in pattern.finditer(text):
                index.add(fingerprint(m.group(0)), f"{path}:{_line_of(text, m.start())}")
        if pem and "PRIVATE KEY" in text:
            normalized = _PEM_NORMALIZE_RE.sub("", text)
            for fp, body in pem.items():
                if body in normalized:
                    index.add(fp, path)
    return index


def build_head_index(
    repo: Path | str,
    secrets: Mapping[str, str],
    multiline_fps: Iterable[str] = (),
    max_bytes: int = 2_000_000,
) -> HeadIndex:
    """Index which history secrets still exist in the repository's HEAD tree."""
    return index_texts(iter_head_blobs(repo, max_bytes=max_bytes), secrets, multiline_fps)
