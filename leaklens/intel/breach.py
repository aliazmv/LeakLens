"""Pwned Passwords check: is a leaked password already in a public breach corpus?

Author/Owner: Ali Azimzada (Core Architect). Hackathon version: Heydar Ibrahimov.

Privacy model (k-anonymity): the SHA-1 of the candidate password is computed
locally and ONLY its first 5 hex characters are sent to
``api.pwnedpasswords.com/range/{prefix}``. The API answers with every hash suffix
that shares the prefix (padded with fake ``:0`` rows), and the comparison happens
locally. Neither the secret nor its full hash ever leaves the machine.
https://haveibeenpwned.com/API/v3#PwnedPasswords

Three sources, tried in this order:

1. ``--breach-db FILE``: an offline, sorted ``SHA1:COUNT`` file (as produced by the
   official PwnedPasswordsDownloader). Searched with a binary search over file
   offsets, so a 40 GB corpus is never loaded into memory. When it is set, **no
   network request is made at all**.
2. A disk cache of range responses (``<cache>/hibp/<PREFIX>``, TTL 7 days). It
   stores the API's public answer for a prefix (the suffix list), never the
   secret and never its full hash: the file alone does not say which of the
   ~1,000 suffixes, if any, was ours.
3. The live range API. A ``429`` honours ``Retry-After`` once; any other failure
   trips a circuit breaker so the rest of the run reports ``unknown`` instead of
   stalling. The scan never aborts because of this check.

Opt-in only (``--check-breach``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

from leaklens import __version__
from leaklens.models import BreachStatus

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
#: categories checked when a rule does not set ``breach_check`` explicitly
BREACH_CATEGORIES = frozenset({"password", "database"})
CACHE_TTL_SECONDS = 7 * 24 * 3600
#: never sleep longer than this for a ``Retry-After`` header
MAX_RETRY_AFTER = 10.0

_PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")
_SUFFIX_RE = re.compile(r"^[0-9A-F]{35}$")


def sha1_prefix_suffix(secret: str) -> tuple[str, str]:
    """Return ``(prefix5, suffix35)`` of the uppercase SHA-1 hex digest."""
    digest = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def default_cache_dir() -> Path:
    """``$LEAKLENS_CACHE_DIR``, else ``%LOCALAPPDATA%\\leaklens\\cache`` / ``~/.cache/leaklens``."""
    env = os.environ.get("LEAKLENS_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "leaklens" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "leaklens"


def password_to_check(rule_id: str, secret: str) -> str | None:
    """The human-chosen password inside a finding's secret, or ``None`` to skip it.

    ``npmrc-auth`` ``_auth`` values are ``base64(user:password)``: only the
    password half is checked. ``_authToken`` values (random registry tokens) do
    not decode to ``user:password`` and are skipped.
    """
    if rule_id != "npmrc-auth":
        return secret
    try:
        raw = base64.b64decode(secret + "=" * (-len(secret) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    user, sep, password = text.partition(":")
    if not sep or not user or not password or not text.isprintable():
        return None
    return password


@dataclass(frozen=True, slots=True)
class PasswordBreach:
    """Outcome of one password lookup. ``count`` is how often the corpus has seen it."""

    status: BreachStatus
    count: int | None = None
    #: ``offline-db`` | ``cache`` | ``api`` | ``""`` (not answered)
    source: str = ""


def parse_range(text: str) -> dict[str, int]:
    """Parse a range response into ``{SUFFIX: count}``, dropping ``:0`` padding rows."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        suffix, _, count = line.strip().partition(":")
        suffix = suffix.upper()
        if not _SUFFIX_RE.match(suffix):
            continue
        try:
            n = int(count.strip())
        except ValueError:
            continue
        if n > 0:
            out[suffix] = n
    return out


class RangeCache:
    """Disk cache of public range responses, one file per 5-char prefix."""

    def __init__(self, root: Path, ttl: float = CACHE_TTL_SECONDS) -> None:
        self.dir = root / "hibp"
        self.ttl = ttl
        self.hits = 0

    def _path(self, prefix: str) -> Path | None:
        return self.dir / prefix if _PREFIX_RE.match(prefix) else None

    def get(self, prefix: str) -> dict[str, int] | None:
        path = self._path(prefix)
        if path is None:
            return None
        try:
            if time.time() - path.stat().st_mtime > self.ttl:
                return None
            data = parse_range(path.read_text(encoding="ascii"))
        except (OSError, UnicodeDecodeError):
            return None
        self.hits += 1
        return data

    def put(self, prefix: str, suffixes: dict[str, int]) -> None:
        path = self._path(prefix)
        if path is None:
            return
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            body = "".join(f"{s}:{n}\n" for s, n in sorted(suffixes.items()))
            tmp.write_text(body, encoding="ascii")
            tmp.replace(path)
        except OSError:
            pass  # a read-only cache must never break a scan


class OfflineBreachDB:
    """Binary search over a sorted ``SHA1:COUNT`` file without loading it into memory.

    Accepts upper or lower case hashes and LF or CRLF line endings. Each lookup
    reads ~log2(lines) lines (about 30 for the full 1-billion-line corpus).
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise FileNotFoundError(f"--breach-db: no such file: {self.path}")
        self.size = self.path.stat().st_size
        self.lookups = 0

    @staticmethod
    def _parse(line: bytes) -> tuple[str, int] | None:
        h, _, count = line.strip().partition(b":")
        if len(h) != 40:
            return None
        try:
            return h.decode("ascii").upper(), int(count or b"0")
        except (UnicodeDecodeError, ValueError):
            return None

    def _line_at(self, fh, offset: int) -> tuple[int, tuple[str, int] | None]:
        """First complete line starting at or after ``offset``: (its start, parsed)."""
        if offset > 0:
            fh.seek(offset - 1)
            fh.readline()  # finish the line we landed in (no-op if offset-1 was "\n")
        else:
            fh.seek(0)
        start = fh.tell()
        line = fh.readline()
        return start, (self._parse(line) if line else None)

    def count(self, sha1_hex: str) -> int:
        """How often the corpus has seen this SHA-1 (0 when absent)."""
        target = sha1_hex.upper()
        self.lookups += 1
        lo, hi = 0, self.size
        with self.path.open("rb") as fh:
            while lo < hi:
                mid = (lo + hi) // 2
                start, rec = self._line_at(fh, mid)
                if rec is None or start >= hi:
                    hi = mid
                    continue
                h, n = rec
                if h == target:
                    return n
                if h < target:
                    lo = fh.tell()
                else:
                    hi = mid
            # the loop narrows to the line beginning at ``lo``; check it once
            start, rec = self._line_at(fh, lo)
            if rec is not None and rec[0] == target:
                return rec[1]
        return 0


class BreachChecker:
    """Checks passwords against Pwned Passwords: offline DB, disk cache, then the API."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        timeout: float = 5.0,
        *,
        cache_dir: Path | None = None,
        use_cache: bool = True,
        offline_db: Path | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._own_client = client is None and offline_db is None
        self.client = client
        if self.client is None and offline_db is None:
            self.client = httpx.Client(
                timeout=timeout,
                headers={"User-Agent": f"leaklens/{__version__}", "Add-Padding": "true"},
            )
        self.db = OfflineBreachDB(offline_db) if offline_db is not None else None
        self.cache = RangeCache(cache_dir or default_cache_dir()) if use_cache else None
        self._memo: dict[str, dict[str, int]] = {}
        self._sleep = sleep
        self.offline = False
        self.errors: list[str] = []
        self.requests = 0

    def _fetch(self, prefix: str) -> httpx.Response:
        assert self.client is not None
        headers = {"Add-Padding": "true", "User-Agent": f"leaklens/{__version__}"}
        url = HIBP_RANGE_URL.format(prefix=prefix)
        self.requests += 1
        resp = self.client.get(url, headers=headers)
        if resp.status_code == 429:
            self._sleep(_retry_after(resp))
            self.requests += 1
            resp = self.client.get(url, headers=headers)
        resp.raise_for_status()
        return resp

    def _range(self, prefix: str) -> tuple[dict[str, int] | None, str]:
        if prefix in self._memo:
            return self._memo[prefix], "cache"
        if self.cache is not None:
            cached = self.cache.get(prefix)
            if cached is not None:
                self._memo[prefix] = cached
                return cached, "cache"
        if self.offline:
            return None, ""
        try:
            resp = self._fetch(prefix)
        except httpx.HTTPError as exc:
            self.offline = True  # circuit breaker: stop querying for this run
            self.errors.append(
                f"HIBP Pwned Passwords lookup unavailable ({_why(exc)}); "
                "breach_status left as 'unknown'"
            )
            return None, ""
        data = parse_range(resp.text)
        self._memo[prefix] = data
        if self.cache is not None:
            self.cache.put(prefix, data)
        return data, "api"

    def lookup(self, password: str) -> PasswordBreach:
        """FOUND (with count) / NOT_FOUND, or UNKNOWN when no source could answer."""
        prefix, suffix = sha1_prefix_suffix(password)
        if self.db is not None:
            n = self.db.count(prefix + suffix)
            return PasswordBreach(
                BreachStatus.FOUND if n else BreachStatus.NOT_FOUND, n or None, "offline-db"
            )
        found, source = self._range(prefix)
        if found is None:
            return PasswordBreach(BreachStatus.UNKNOWN)
        n = found.get(suffix)
        return PasswordBreach(
            BreachStatus.FOUND if n else BreachStatus.NOT_FOUND, n, source
        )

    def check(self, secret: str) -> BreachStatus:
        """Backward-compatible status-only lookup."""
        return self.lookup(secret).status

    def close(self) -> None:
        """Close the underlying HTTP client if we created it."""
        if self._own_client and self.client is not None:
            self.client.close()


def _retry_after(resp: httpx.Response) -> float:
    try:
        return min(MAX_RETRY_AFTER, max(0.0, float(resp.headers.get("Retry-After", "2"))))
    except ValueError:
        return 2.0


def _why(exc: httpx.HTTPError) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__
