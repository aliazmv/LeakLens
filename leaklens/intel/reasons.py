"""Human-readable reasons for breach signals: what was found, where, and why it matters.

Author/Owner: Ali Azimzada (Core Architect)

Every sentence is built from masked data only (counts, breach names, masked
e-mail addresses). No secret, hash, hash prefix or full e-mail ever appears.
"""

from __future__ import annotations

from leaklens.models import AccountBreach, BreachStatus

SOURCE_LABEL = {
    "api": "Have I Been Pwned Pwned Passwords API (k-anonymity: only 5 hash characters sent)",
    "cache": "local cache of an earlier Pwned Passwords answer (no request sent)",
    "offline-db": "offline Pwned Passwords database (no network)",
}
ACCOUNT_SOURCE_LABEL = {"xposedornot": "XposedOrNot", "hibp": "Have I Been Pwned"}


def sort_breaches(breaches: list[AccountBreach]) -> list[AccountBreach]:
    """Password-leaking breaches first, then newest first, then by name."""
    return sorted(breaches, key=lambda b: (not b.leaked_passwords, _neg_date(b.date), b.name))


def _neg_date(date: str) -> str:
    # invert digits so a plain ascending sort puts the newest date first
    return "".join(str(9 - int(c)) if c.isdigit() else c for c in (date or "0000"))


def _fmt_breach(b: AccountBreach) -> str:
    year = b.date[:4] if b.date else "date unknown"
    # password-related classes first: they are the reason the breach matters here
    classes = sorted(b.data_classes, key=lambda c: "password" not in c.lower())
    leaked = ", ".join(classes[:4]) or "data types not published"
    return f"{b.name} ({year}: {leaked})"


def password_reasons(
    status: BreachStatus, count: int | None, source: str, *, checked: bool
) -> list[str]:
    """Reasons for the password (Pwned Passwords) part of a finding."""
    if not checked:
        return []
    if status == BreachStatus.FOUND:
        times = f"{count:,} time(s)" if count else "at least once"
        return [
            f"PASSWORD BREACHED: this exact password appears {times} in public breach "
            f"dumps (source: {SOURCE_LABEL.get(source, source or 'Pwned Passwords')}).",
            "Why it matters: attackers try breached passwords first (credential stuffing, "
            "password spraying), so this password falls to a dictionary attack in seconds "
            "no matter how complex it looks. Severity is raised to CRITICAL.",
        ]
    if status == BreachStatus.NOT_FOUND:
        return [
            "Password not found in Pwned Passwords "
            f"({SOURCE_LABEL.get(source, source)}). That only means it is not in known dumps; "
            "it is still exposed in Git and must be rotated."
        ]
    return [
        "Password breach check could not complete (breach service unreachable); "
        "status is unknown. Re-run with network access or use --breach-db for offline checks."
    ]


def account_reasons(
    masked: str, status: BreachStatus, breaches: list[AccountBreach], source: str
) -> list[str]:
    """Reasons for one checked account (e-mail) of a finding."""
    provider = ACCOUNT_SOURCE_LABEL.get(source, source or "the breach provider")
    if status == BreachStatus.NOT_FOUND:
        return [f"Account {masked} was not found in public breaches ({provider})."]
    if status != BreachStatus.FOUND:
        return [
            f"Account breach check for {masked} could not complete ({provider} unreachable or "
            "rate-limited); status is unknown."
        ]
    ordered = sort_breaches(breaches)
    with_pw = [b for b in ordered if b.leaked_passwords]
    shown = "; ".join(_fmt_breach(b) for b in ordered[:3])
    more = f" (+{len(ordered) - 3} more)" if len(ordered) > 3 else ""
    out = [
        f"ACCOUNT BREACHED: {masked} appears in {len(ordered)} public breach(es) "
        f"({provider}): {shown}{more}."
    ]
    if with_pw:
        out.append(
            f"{len(with_pw)} of these breaches leaked passwords, so attackers may already hold "
            "an old password for this login and will try variations of it."
        )
    out.append(
        "Why it matters: the attacker already knows this login is real and targeted; combined "
        "with the leaked secret, account takeover is likely. Severity is raised one level."
    )
    return out


def impact_headline(
    password_status: BreachStatus,
    count: int | None,
    account_status: BreachStatus,
    breached_masked: list[str],
    breach_total: int,
) -> list[str]:
    """Short sentences appended to ``Finding.impact``."""
    out: list[str] = []
    if password_status == BreachStatus.FOUND:
        seen = f" ({count:,} times)" if count else ""
        out.append(f"BREACHED: this password appears in public breach corpora{seen}.")
    if account_status == BreachStatus.FOUND and breached_masked:
        who = ", ".join(breached_masked[:2])
        out.append(f"BREACHED ACCOUNT: {who} appears in {breach_total} breach(es).")
    return out
