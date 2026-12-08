"""Secret masking, fingerprinting and line redaction.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Every value that leaves the detection pipeline passes through this module.
Full secrets are never written to reports, logs or the terminal.
"""

from __future__ import annotations

import hashlib
import re

MASK = "****"


def mask_secret(secret: str) -> str:
    """Mask a secret as ``first4 + **** + last2``.

    Short secrets reveal less so that masking never discloses most of the value:
    fewer than 12 characters show only the first 2, fewer than 6 show nothing.
    """
    s = secret.strip()
    if len(s) >= 12:
        return f"{s[:4]}{MASK}{s[-2:]}"
    if len(s) >= 6:
        return f"{s[:2]}{MASK}"
    return MASK


def fingerprint(secret: str) -> str:
    """Stable SHA-256 hex digest of the secret (used for dedup and allowlisting)."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def redact_line(line: str, spans: list[tuple[int, int]], max_len: int = 160) -> str:
    """Return ``line`` with every ``(start, end)`` span replaced by its masked value.

    The result is truncated around the first span to ``max_len`` characters.
    """
    if not spans:
        return mask_emails(line.strip())[:max_len]
    out: list[str] = []
    pos = 0
    for start, end in sorted(spans):
        if start < pos:
            continue
        out.append(mask_emails(line[pos:start]))
        out.append(mask_secret(line[start:end]))
        pos = end
    out.append(mask_emails(line[pos:]))
    redacted = "".join(out).strip()
    if len(redacted) <= max_len:
        return redacted
    first = max(0, min(s for s, _ in spans) - 40)
    return ("..." if first else "") + redacted[first : first + max_len] + "..."


def mask_email(email: str) -> str:
    """Mask an e-mail for reports: ``alice.smith@gmail.com`` -> ``al***@gmail.com``.

    Keeps at most two characters of the local part (one for very short ones) and
    the domain, which is what makes the finding actionable without exposing who.
    """
    local, sep, domain = email.partition("@")
    if not sep:
        return mask_secret(email)
    keep = 2 if len(local) > 3 else 1
    return f"{local[:keep]}***@{domain}"


#: e-mail addresses in free text, also URL-encoded (``user%40host``) as in connection URIs
_EMAIL_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._+\-]{1,64})(@|%40)"
    r"([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9\-])"
)


def mask_emails(text: str) -> str:
    """Mask every e-mail address in ``text`` (snippets keep context, never who)."""
    def repl(m: re.Match[str]) -> str:
        if m.group(1).lower() == "git":  # git@github.com:org/repo is an SSH remote, not a person
            return m.group(0)
        return mask_email(f"{m.group(1)}@{m.group(3)}")

    return _EMAIL_IN_TEXT.sub(repl, text)
