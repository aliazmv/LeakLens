"""Baseline mode: record reviewed findings so the gate only fails on new ones.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

On a large existing repository the first scan finds hundreds of historic secrets and the
team either switches the CI gate off or ignores it. A baseline records the findings that
have already been triaged, so the gate fails only on **new** exposure.

What a baseline is
------------------
Triage metadata, and nothing else. It answers "was this finding already reviewed?"; it is
**not** proof that a credential is safe. Rotation and history cleanup are still required,
which is why every command that writes a baseline prints that warning.

Security invariants
-------------------
* An entry stores ``fingerprint + file`` plus descriptive metadata. It never stores the
  secret, and never even the masked preview, so the file is safe to commit and review.
  A file that contains a ``secret`` / ``secret_masked`` key is refused on load instead of
  being silently trusted.
* Identity is ``fingerprint + file``. The same secret copied into another file is a new
  finding.
* An entry that was accepted as ``archived`` does not cover the same secret once it is
  ``active`` again: the value came back into code that is checked out, so it is new risk.
* Adding entries always requires an explicit ``--accept-new``; nothing is accepted
  automatically, at any severity.
* Removing a stale entry is safe by default (it can only make the gate stricter) and is
  always reported.

Unknown top-level and per-entry keys are preserved, so a teammate's extra metadata (or a
newer schema field) survives an ``update`` instead of being dropped.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from leaklens import __version__
from leaklens.models import ExposureStatus

if TYPE_CHECKING:
    from leaklens.models import Finding

#: version of the on-disk format; a different value is refused rather than guessed at
SCHEMA = "leaklens-baseline/1"
#: discovered automatically at the repository root when no path is configured
DEFAULT_FILENAME = ".leaklens-baseline.json"
#: fields this module writes for every entry (``reason`` is optional)
ENTRY_FIELDS: tuple[str, ...] = (
    "id", "fingerprint", "rule_id", "file", "exposure_status", "created_at", "reason",
)
#: an entry may never carry a credential, not even masked: refuse the whole file
FORBIDDEN_FIELDS: frozenset[str] = frozenset(
    {"secret", "secret_masked", "masked", "value", "plaintext", "raw", "snippet"}
)
_REQUIRED_ENTRY_FIELDS: tuple[str, ...] = (
    "fingerprint", "rule_id", "file", "exposure_status", "created_at",
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXPOSURES = (ExposureStatus.ACTIVE.value, ExposureStatus.ARCHIVED.value)


class BaselineError(RuntimeError):
    """The baseline file is missing, unreadable, corrupt or refused for safety."""


@dataclass
class BaselineEntry:
    """One accepted finding: who it is, where it is, and when it was reviewed."""

    fingerprint: str
    rule_id: str
    file: str
    exposure_status: str
    created_at: str
    id: str = ""
    reason: str = ""
    #: keys read from the file that this module does not know, preserved on save
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        """Identity of the accepted finding: ``(fingerprint, file)``."""
        return (self.fingerprint, self.file)

    def to_dict(self) -> dict[str, Any]:
        """JSON form: preserved unknown keys first, then the known fields."""
        item: dict[str, Any] = dict(self.extra)
        item.update(
            {
                "id": self.id,
                "fingerprint": self.fingerprint,
                "rule_id": self.rule_id,
                "file": self.file,
                "exposure_status": self.exposure_status,
                "created_at": self.created_at,
                "reason": self.reason,
            }
        )
        return item


@dataclass
class Baseline:
    """A loaded baseline file."""

    entries: list[BaselineEntry] = field(default_factory=list)
    repo: str = ""
    created_at: str = ""
    updated_at: str = ""
    version: str = ""
    path: Path | None = None
    #: unknown top-level keys, preserved on save
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def keys(self) -> set[tuple[str, str]]:
        """Identities recorded in this baseline."""
        return {e.key for e in self.entries}

    def entry_for(self, fingerprint: str, file: str) -> BaselineEntry | None:
        """Return the entry with this identity, if any."""
        return next((e for e in self.entries if e.key == (fingerprint, file)), None)


@dataclass
class UpdateReport:
    """What ``baseline update`` changed (or would change, with ``--dry-run``)."""

    added: list[BaselineEntry] = field(default_factory=list)
    reaccepted: list[BaselineEntry] = field(default_factory=list)
    removed: list[BaselineEntry] = field(default_factory=list)
    #: findings that stay unapproved (``"new"`` or ``"escalated"``) without ``--accept-new``
    pending: list[tuple[str, Finding]] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        """True if the file on disk would differ."""
        return bool(self.added or self.reaccepted or self.removed)


def utcnow_iso() -> str:
    """Current UTC time as an ISO 8601 string (second precision)."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def entry_id(fingerprint: str, file: str) -> str:
    """Stable short id of an accepted finding (same value as ``Finding.id``)."""
    return "LL-" + hashlib.sha256(f"{fingerprint}:{file}".encode()).hexdigest()[:12]


def matches(entry: BaselineEntry, finding: Finding) -> bool:
    """True if ``entry`` accepted this finding and the finding did not get worse.

    Same secret in a different file is a different finding. An entry accepted as
    ``archived`` stops covering the finding as soon as the value is ``active`` again.
    """
    if entry.key != (finding.fingerprint, finding.file):
        return False
    if finding.exposure_status == ExposureStatus.ACTIVE:
        return entry.exposure_status == ExposureStatus.ACTIVE
    return True


def adopt(finding: Finding, *, reason: str = "", now: str | None = None) -> BaselineEntry:
    """Build a baseline entry from a finding (metadata only, never the secret)."""
    return BaselineEntry(
        id=finding.id or entry_id(finding.fingerprint, finding.file),
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        file=finding.file,
        exposure_status=finding.exposure_status.value,
        created_at=now or utcnow_iso(),
        reason=reason,
    )


def from_findings(
    findings: list[Finding], *, repo: str = "", reason: str = "", now: str | None = None
) -> Baseline:
    """Build a baseline that accepts exactly the given findings (one entry each)."""
    stamp = now or utcnow_iso()
    entries: list[BaselineEntry] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        if (finding.fingerprint, finding.file) in seen:
            continue
        seen.add((finding.fingerprint, finding.file))
        entries.append(adopt(finding, reason=reason, now=stamp))
    entries.sort(key=lambda e: (e.file, e.fingerprint))
    return Baseline(entries=entries, repo=repo, created_at=stamp, updated_at=stamp,
                    version=__version__)


def apply_baseline(baseline: Baseline, findings: list[Finding]) -> int:
    """Mark every finding the baseline accepts with ``baselined=True``; return the count."""
    marked = 0
    for finding in findings:
        entry = baseline.entry_for(finding.fingerprint, finding.file)
        if entry is not None and matches(entry, finding):
            finding.baselined = True
            marked += 1
    return marked


def update(
    baseline: Baseline,
    findings: list[Finding],
    *,
    accept_new: bool = False,
    reason: str = "",
    now: str | None = None,
) -> UpdateReport:
    """Reconcile ``baseline`` with a fresh scan.

    Stale entries (no matching finding any more) are always removed. Findings that are
    not accepted yet are only added with ``accept_new=True``; an ``archived`` entry whose
    secret is ``active`` again is *upgraded* rather than added twice, and only with
    ``accept_new=True``.
    """
    stamp = now or utcnow_iso()
    current: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        current.setdefault((finding.fingerprint, finding.file), finding)

    existing: dict[tuple[str, str], BaselineEntry] = {}
    for entry in baseline.entries:
        existing.setdefault(entry.key, entry)

    kept = [entry for key, entry in existing.items() if key in current]
    removed = [entry for key, entry in existing.items() if key not in current]

    pending: list[tuple[str, Finding]] = []
    for key, finding in current.items():
        entry = existing.get(key)
        if entry is None:
            pending.append(("new", finding))
        elif not matches(entry, finding):
            pending.append(("escalated", finding))

    report = UpdateReport(removed=sorted(removed, key=lambda e: (e.file, e.fingerprint)))
    if accept_new:
        for _, finding in pending:
            entry = existing.get((finding.fingerprint, finding.file))
            if entry is None:
                new_entry = adopt(finding, reason=reason, now=stamp)
                kept.append(new_entry)
                report.added.append(new_entry)
            else:
                entry.exposure_status = finding.exposure_status.value
                report.reaccepted.append(entry)
    else:
        report.pending = pending

    baseline.entries = sorted(kept, key=lambda e: (e.file, e.fingerprint))
    if report.changed:
        baseline.updated_at = stamp
    return report


def to_dict(baseline: Baseline) -> dict[str, Any]:
    """JSON document for ``baseline`` (unknown top-level keys preserved)."""
    document: dict[str, Any] = dict(baseline.extra)
    document.update(
        {
            "schema": SCHEMA,
            "tool": "LeakLens",
            "version": baseline.version or __version__,
            "repo": baseline.repo,
            "created_at": baseline.created_at,
            "updated_at": baseline.updated_at,
            "entries": [e.to_dict() for e in baseline.entries],
        }
    )
    return document


def load(path: Path | str) -> Baseline:
    """Read and validate a baseline file; raises :class:`BaselineError` with a reason."""
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise BaselineError(f"baseline file not found: {target}") from exc
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {target}: {exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineError(
            f"{target} is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}"
        ) from exc
    if not isinstance(raw, dict):
        raise BaselineError(f"{target}: the top level must be a JSON object")
    if raw.get("schema") != SCHEMA:
        raise BaselineError(
            f"{target}: unsupported baseline schema {raw.get('schema')!r} "
            f"(this version of LeakLens writes and reads {SCHEMA!r})"
        )

    entries_raw = raw.get("entries", [])
    if not isinstance(entries_raw, list):
        raise BaselineError(f"{target}: 'entries' must be a list")

    baseline = Baseline(
        repo=str(raw.get("repo") or ""),
        created_at=str(raw.get("created_at") or ""),
        updated_at=str(raw.get("updated_at") or ""),
        version=str(raw.get("version") or ""),
        path=target,
        extra={
            k: v
            for k, v in raw.items()
            if k not in ("schema", "tool", "version", "repo", "created_at", "updated_at",
                         "entries")
        },
    )
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(entries_raw, start=1):
        entry = _parse_entry(item, index, target)
        if entry.key in seen:
            continue  # a duplicated identity is harmless; keep the first acceptance
        seen.add(entry.key)
        baseline.entries.append(entry)
    return baseline


def _parse_entry(item: Any, index: int, target: Path) -> BaselineEntry:
    """Validate one entry of a baseline document."""
    if not isinstance(item, dict):
        raise BaselineError(f"{target}: entry #{index} must be a JSON object")
    forbidden = FORBIDDEN_FIELDS.intersection(item)
    if forbidden:
        raise BaselineError(
            f"{target}: entry #{index} contains {', '.join(sorted(forbidden))}; a baseline "
            "must never store a secret or a masked value - remove that field and rotate the "
            "credential instead"
        )
    missing = [name for name in _REQUIRED_ENTRY_FIELDS if not item.get(name)]
    if missing:
        raise BaselineError(f"{target}: entry #{index} is missing {', '.join(missing)}")
    for name in ("fingerprint", "rule_id", "file", "exposure_status", "created_at"):
        if not isinstance(item[name], str):
            raise BaselineError(f"{target}: entry #{index}: '{name}' must be a string")
    fingerprint = item["fingerprint"]
    if not _SHA256_RE.match(fingerprint):
        raise BaselineError(
            f"{target}: entry #{index}: 'fingerprint' must be a SHA-256 hex digest "
            "(exported by a LeakLens report)"
        )
    exposure = item["exposure_status"]
    if exposure not in _EXPOSURES:
        raise BaselineError(
            f"{target}: entry #{index}: 'exposure_status' must be one of "
            f"{', '.join(_EXPOSURES)} (got {exposure!r})"
        )
    return BaselineEntry(
        id=str(item.get("id") or entry_id(fingerprint, item["file"])),
        fingerprint=fingerprint,
        rule_id=item["rule_id"],
        file=item["file"],
        exposure_status=exposure,
        created_at=item["created_at"],
        reason=str(item.get("reason") or ""),
        extra={k: v for k, v in item.items() if k not in ENTRY_FIELDS},
    )


def save(baseline: Baseline, path: Path | str) -> Path:
    """Write ``baseline`` to ``path`` atomically and return the path.

    The document is written to a sibling temporary file and moved into place, so an
    interrupted ``update`` never leaves a half-written baseline behind.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(
        json.dumps(to_dict(baseline), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(temporary, target)
    baseline.path = target
    return target


def resolve(
    explicit: Path | None, configured: str | None, repo_root: Path | None
) -> Path | None:
    """Decide which baseline file to use.

    Precedence: ``--baseline`` flag, then ``baseline:`` in ``.leaklens.yml``, then an
    auto-discovered ``.leaklens-baseline.json`` at the repository root. A configured file
    that does not exist is an error, not a silent downgrade of the gate.
    """
    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise BaselineError(f"baseline file not found: {path}")
        return path
    if repo_root is None:
        return None
    if configured:
        path = Path(repo_root) / configured
        if not path.is_file():
            raise BaselineError(
                f".leaklens.yml sets baseline: {configured!r}, but {path} does not exist "
                "(run 'leaklens baseline create' or fix the path)"
            )
        return path
    auto = Path(repo_root) / DEFAULT_FILENAME
    return auto if auto.is_file() else None


__all__ = [
    "DEFAULT_FILENAME",
    "SCHEMA",
    "Baseline",
    "BaselineEntry",
    "BaselineError",
    "UpdateReport",
    "adopt",
    "apply_baseline",
    "entry_id",
    "from_findings",
    "load",
    "matches",
    "resolve",
    "save",
    "to_dict",
    "update",
    "utcnow_iso",
]
