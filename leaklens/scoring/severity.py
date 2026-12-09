"""Severity, confidence and impact scoring.

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

Severity policy
---------------
1. Start from the rule's ``base_severity`` (what the credential can do).
2. **Active** in HEAD or at another branch tip: raise one level (exploitable by anyone
   who checks out that code).
3. **Archived** (history only): at least ``medium``, because the history is
   still public to anyone with a clone.
4. Found in a public breach corpus, or verified live: ``critical``.
5. Provider checksum does not match (``checksum-invalid``): ``low``. The value has the
   token's shape but the provider would never have issued it, so it is reported for review
   and never fails a ``--fail-on medium/high`` gate. Rule 4 still wins.
   The same applies to a finding of a generic rule (``generic-password``,
   ``generic-high-entropy``, ``xml-password``) whose confidence is below
   ``LOW_CONFIDENCE`` (test data, dummy values, low entropy): it stays in the report but
   does not fail a medium/high gate or rank above real secrets.
6. The account tied to the secret (e-mail in a DB/URL credential, or the committer with
   ``--include-authors``) appears in a public breach: raise one more level. The attacker
   already knows the login is real and may hold its older passwords.
"""

from __future__ import annotations

from datetime import UTC, datetime

from leaklens.models import (
    BreachStatus,
    ExposureStatus,
    ImpactRadius,
    Severity,
    VerificationStatus,
)

#: generic findings below this confidence are reported as ``low`` (see rule 5)
LOW_CONFIDENCE = 0.2
_GENERIC_RULE_IDS = frozenset({"generic-password", "generic-high-entropy", "xml-password"})


def is_low_confidence(rule_id: str, confidence: float) -> bool:
    """True for a generic-rule finding that the filters already judged unlikely."""
    return rule_id in _GENERIC_RULE_IDS and confidence < LOW_CONFIDENCE


def compute_severity(
    base: Severity,
    exposure: ExposureStatus,
    breach: BreachStatus = BreachStatus.UNKNOWN,
    verification: VerificationStatus = VerificationStatus.NOT_CHECKED,
    checksum_invalid: bool = False,
    account_breach: BreachStatus = BreachStatus.UNKNOWN,
    low_confidence: bool = False,
) -> Severity:
    """Apply the LeakLens severity policy (see module docstring)."""
    if breach == BreachStatus.FOUND or verification == VerificationStatus.LIVE:
        return Severity.CRITICAL
    if checksum_invalid or low_confidence:
        return Severity.LOW
    active = exposure == ExposureStatus.ACTIVE
    sev = base.raised(1) if active else base.at_least(Severity.MEDIUM)
    if account_breach == BreachStatus.FOUND:
        sev = sev.raised(1)
    return sev


def compute_radius(
    commits: int,
    authors: int,
    files: int,
    first_seen: datetime | None,
    in_head: bool,
    now: datetime | None = None,
    refs: int = 0,
) -> ImpactRadius:
    """How widely a secret has spread through history."""
    now = now or datetime.now(UTC)
    days = 0
    if first_seen is not None:
        fs = first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=UTC)
        days = max(0, (now - fs).days)
    return ImpactRadius(
        commits=commits,
        authors=authors,
        files=files,
        days_exposed=days,
        in_head=in_head,
        refs=refs,
    )


def describe_impact(
    rule_impact: str,
    exposure: ExposureStatus,
    radius: ImpactRadius,
    first_commit: str,
    head_locations: list[str],
    breach: BreachStatus = BreachStatus.UNKNOWN,
    verification: VerificationStatus = VerificationStatus.NOT_CHECKED,
    active_refs: list[str] | None = None,
    ref_locations: list[str] | None = None,
    breach_count: int | None = None,
    extra: list[str] | None = None,
) -> str:
    """Build the human-readable ``impact`` explanation for a finding."""
    parts = [rule_impact.rstrip(".") + "." if rule_impact else ""]
    refs = active_refs or []
    if exposure == ExposureStatus.ACTIVE and (radius.in_head or not refs):
        where = ", ".join(head_locations[:3]) or "the current tree"
        parts.append(
            f"ACTIVE: still present in HEAD ({where}); anyone who can read the current "
            "code can use it right now."
        )
        if ref_locations:
            parts.append(f"Also at other branch tips: {_list(ref_locations)}.")
    elif exposure == ExposureStatus.ACTIVE:
        where = _list(ref_locations or refs)
        parts.append(
            f"ACTIVE on {_list(refs)}: removed from HEAD but still at the tip of "
            f"{'this branch' if len(refs) == 1 else 'these branches'} ({where}); anyone who "
            "checks it out, merges it or deploys it can use it right now."
        )
    else:
        parts.append(
            f"ARCHIVED: removed from HEAD but still recoverable from Git history "
            f"(introduced in {first_commit[:8]}); anyone with a clone or fork can retrieve it, "
            "so it must still be rotated."
        )
    parts.append(
        f"Radius: {radius.commits} commit(s), {radius.authors} author(s), {radius.files} file(s), "
        f"exposed for {radius.days_exposed} day(s)."
    )
    if breach == BreachStatus.FOUND:
        seen = f" ({breach_count:,} times)" if breach_count else ""
        parts.append(f"BREACHED: this value appears in a public breach corpus{seen}.")
    parts.extend(extra or [])
    if verification == VerificationStatus.LIVE:
        parts.append("VERIFIED LIVE: the provider accepted this credential.")
    return " ".join(p for p in parts if p)


def _list(items: list[str], limit: int = 3) -> str:
    """Comma-join the first ``limit`` items and count the rest."""
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")
