"""Shannon entropy analysis and the generic high-entropy secret detector.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import math
import re
import string
from collections import Counter
from collections.abc import Sequence

from leaklens.config import EntropySettings
from leaklens.detectors.regex import RawMatch, Rule

BASE64_CHARS = frozenset(string.ascii_letters + string.digits + "+/=_-")
HEX_CHARS = frozenset(string.hexdigits)

#: substrings that make a line "secret-like" (lowercase)
SECRET_KEYWORDS: tuple[str, ...] = (
    "key", "secret", "token", "passw", "pwd", "auth", "credential", "private",
    "signing", "salt", "bearer", "access", "api", "cert", "session", "cookie",
)
#: candidate tokens; "=" only as trailing base64 padding, so ``key=value`` is split
_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_WORD_PARTS = re.compile(r"[_\-]")
#: compound key names that no prefix above covers
EXTRA_KEYNAMES: frozenset[str] = frozenset({"appkey", "appsecret", "authsecret", "passphrase"})
_URL_RE = re.compile(r"https?://[^\s\"'>]+")
_FILE_EXT_RE = re.compile(
    r"^[A-Za-z0-9+/=_\-]{16,}\.(?:txt|xml|html|json|png|jpg|jpeg|svg|css|js|md)", re.IGNORECASE
)


def has_secret_keyword(text: str, ignore_spans: Sequence[tuple[int, int]] = ()) -> bool:
    """True if a secret-like key name occurs in ``text`` outside ``ignore_spans``.

    Matching is done on identifier segments (``clientSecret`` -> ``client``, ``secret``),
    not raw substrings, and the candidate tokens themselves are blanked out first. A random
    base64 line that happens to contain ``kEy`` or ``Api`` therefore no longer counts as
    "secret context" (this was the main source of false positives in certificate bundles).
    """
    chars = list(text)
    for start, end in ignore_spans:
        chars[start:end] = " " * (end - start)
    blanked = _CAMEL_BOUNDARY.sub(" ", "".join(chars)).lower()
    for seg in _NON_ALNUM.split(blanked):
        if not seg:
            continue
        if seg in EXTRA_KEYNAMES or seg.startswith(SECRET_KEYWORDS) or seg.endswith(
            SECRET_KEYWORDS
        ):
            return True
    return False


def shannon_entropy(data: str) -> float:
    """Shannon entropy of ``data`` in bits per character (0 for empty input)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def charset_of(value: str) -> str | None:
    """Classify ``value`` as ``"hex"``, ``"base64"`` or None (other characters present)."""
    stripped = value.rstrip("=")
    if stripped and all(c in HEX_CHARS for c in stripped):
        return "hex"
    if stripped and all(c in BASE64_CHARS for c in stripped):
        return "base64"
    return None


def entropy_threshold(value: str, charset: str, settings: EntropySettings) -> float:
    """Length-aware entropy threshold.

    Short random strings cannot reach high per-character entropy (a 20-char
    string has at most log2(20)=4.32 bits/char), so the configured minimum is
    capped by a fraction of the theoretical maximum for this length.
    """
    n = max(len(value), 2)
    if charset == "hex":
        return min(settings.hex_min, 0.75 * math.log2(n))
    return min(settings.base64_min, 0.85 * math.log2(n))


def looks_random(value: str, charset: str) -> bool:
    """Character-class heuristics that reject words, identifiers and paths."""
    digits = sum(c.isdigit() for c in value)
    if charset == "hex":
        letters = sum(c.isalpha() for c in value)
        return digits >= 2 and letters >= 2
    upper = sum(c.isupper() for c in value)
    lower = sum(c.islower() for c in value)
    if value.count("/") >= 2 and not any(c in value for c in "+="):
        return False  # file path / URL fragment
    if "_" in value and upper + lower > 0 and (upper == 0 or lower == 0) and digits == 0:
        return False  # CONSTANT_NAME or snake_case identifier
    parts = [p for p in _WORD_PARTS.split(value) if p]
    if len(parts) >= 2 and all(p.isalpha() or p.isdigit() for p in parts):
        return False  # HTTP_401_UNAUTHORIZED, test-user-2024: words and numbers, not random
    return digits >= 2 and upper >= 1 and lower >= 1


_IDENT_CHARS = re.compile(r"[A-Za-z0-9_]+")
_IDENT_HUMPS = re.compile(r"[A-Z]*[a-z]+|[A-Z]+|\d+")
_WORD_HUMP = re.compile(r"[A-Z]?[a-z]{2,}")
_VOWEL = re.compile(r"[aeiouyAEIOUY]")
_CONSONANT_RUN = re.compile(r"[^aeiouyAEIOUY\d]{4,}")


def is_word_identifier(value: str) -> bool:
    """True for a camelCase / PascalCase name built from words (``jjMoveStringLiteralDfa0_3``).

    Every letter run must be a word (``Move``, ``jj``, optionally one leading capital) and at
    least three must have three or more letters; longer words need a vowel and no run of four
    consonants. Random tokens fail quickly: they contain single letters, runs of capitals
    and unpronounceable runs (``yFj7FrCeddvBz``).
    """
    if not _IDENT_CHARS.fullmatch(value):
        return False
    humps = _IDENT_HUMPS.findall(value.replace("_", ""))
    words = [h for h in humps if not h.isdigit()]
    if not words or not all(_WORD_HUMP.fullmatch(w) for w in words):
        return False
    if any(_CONSONANT_RUN.search(w) or not _VOWEL.search(w) for w in words if len(w) >= 3):
        return False  # "Fiqmx", "Cllza": not pronounceable, so not a word
    digits = sum(len(h) for h in humps if h.isdigit())
    return sum(len(w) >= 3 for w in words) >= 3 and digits <= 4


def _is_assigned_value(text: str, start: int, end: int) -> bool:
    """True if the token is quoted or follows ``=`` / ``:`` / ``=>``."""
    prev = text[:start].rstrip()[-1:]
    nxt = text[end : end + 1]
    return prev in ("=", ":", ">", '"', "'", "`") or nxt in ('"', "'", "`")


def is_high_entropy(value: str, settings: EntropySettings) -> tuple[bool, float]:
    """Return ``(is_secret_like, entropy)`` for a candidate token."""
    charset = charset_of(value)
    ent = shannon_entropy(value)
    if charset is None or not (settings.min_length <= len(value) <= settings.max_length):
        return False, ent
    if not looks_random(value, charset):
        return False, ent
    return ent >= entropy_threshold(value, charset, settings), ent


class EntropyDetector:
    """Flags random-looking tokens on lines that mention a secret-like keyword."""

    def __init__(self, rule: Rule, settings: EntropySettings | None = None) -> None:
        self.rule = rule
        self.settings = settings or EntropySettings()

    def scan_line(
        self, text: str, line_no: int, taken: Sequence[tuple[int, int]] = ()
    ) -> list[RawMatch]:
        """Return entropy matches not overlapping spans already ``taken`` by regex rules."""
        if not self.settings.enabled:
            return []
        lower = text.lower()
        if not any(k in lower for k in SECRET_KEYWORDS):
            return []
        if "public" in lower and any(
            p in lower for p in ("publickey", "public_key", "public-key", "public key")
        ):
            return []

        url_spans = [u.span() for u in _URL_RE.finditer(text)]
        out: list[RawMatch] = []
        for m in _CANDIDATE_RE.finditer(text):
            start, end = m.span()
            if any(start < e and s < end for s, e in taken):
                continue
            # Drop candidate if it is embedded inside a URL
            if any(u_start <= start and end <= u_end for u_start, u_end in url_spans):
                continue
            # Drop candidate that is a segment of a Windows registry / file path (\...\) or
            # a {GUID}: Sysmon, Wazuh and Sigma configs are full of public class IDs
            before = text[start - 1] if start else ""
            after = text[end] if end < len(text) else ""
            if "\\" in (before, after) or (before == "{" and after == "}"):
                continue
            # A name directly followed by "(" is a function being defined or called
            if after == "(":
                continue
            # A word-built name used as code (com.x.Java17RecordReflectionTest$Inner,
            # String serviceAccountKeyBase64;), not as an assigned value. A quoted or
            # assigned passphrase (SECRET_KEY = "PurpleMonkeyDishwasher42") is still checked.
            if is_word_identifier(m.group(0)) and not _is_assigned_value(text, start, end):
                continue
            # Drop candidate if it is a filename with common extension
            after_span = text[start : min(len(text), end + 10)]
            if _FILE_EXT_RE.match(after_span):
                continue

            token = m.group(0).strip("-_")
            if token != m.group(0):
                start = text.index(token, start)
                end = start + len(token)
            ok, _ = is_high_entropy(token, self.settings)
            if ok:
                out.append(RawMatch(self.rule, token, line_no, start, end, text))
        if out and not has_secret_keyword(text, [(m.start, m.end) for m in out]):
            return []  # the only "keyword" was inside the random token itself
        return out
