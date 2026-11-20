"""Secret masking, fingerprinting and line redaction.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Every value that leaves the detection pipeline passes through this module.
Full secrets are never written to reports, logs or the terminal.
"""

from __future__ import annotations

import hashlib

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
        return line.strip()[:max_len]
    out: list[str] = []
    pos = 0
    for start, end in sorted(spans):
        if start < pos:
            continue
        out.append(line[pos:start])
        out.append(mask_secret(line[start:end]))
        pos = end
    out.append(line[pos:])
    redacted = "".join(out).strip()
    if len(redacted) <= max_len:
        return redacted
    first = max(0, min(s for s, _ in spans) - 40)
    return ("..." if first else "") + redacted[first : first + max_len] + "..."
