"""Have I Been Pwned "Pwned Passwords" check using the k-anonymity range API.

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

Privacy model (k-anonymity): we compute SHA-1 of the candidate password
locally and send ONLY the first 5 hex characters of the hash. The API returns
every hash suffix that shares this prefix (hundreds, plus random padding), and
the comparison happens locally. Neither the secret nor its full hash ever
leaves the machine. https://haveibeenpwned.com/API/v3#PwnedPasswords

Opt-in only (``--check-breach``). Network failures degrade to ``unknown``.
"""

from __future__ import annotations

import hashlib

import httpx

from leaklens import __version__
from leaklens.models import BreachStatus

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
#: finding categories whose secret is a human-chosen password worth checking
BREACH_CATEGORIES = frozenset({"password", "database"})


def sha1_prefix_suffix(secret: str) -> tuple[str, str]:
    """Return ``(prefix5, suffix35)`` of the uppercase SHA-1 hex digest."""
    digest = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


class BreachChecker:
    """Checks secrets against the Pwned Passwords corpus with per-prefix caching."""

    def __init__(self, client: httpx.Client | None = None, timeout: float = 5.0) -> None:
        self._own_client = client is None
        self.client = client or httpx.Client(
            timeout=timeout,
            headers={"User-Agent": f"leaklens/{__version__}", "Add-Padding": "true"},
        )
        self._cache: dict[str, frozenset[str]] = {}
        self.offline = False
        self.errors: list[str] = []
        self.requests = 0

    def _range(self, prefix: str) -> frozenset[str] | None:
        if prefix in self._cache:
            return self._cache[prefix]
        if self.offline:
            return None
        try:
            self.requests += 1
            resp = self.client.get(HIBP_RANGE_URL.format(prefix=prefix))
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            # circuit breaker: one failure -> stop querying for this run
            self.offline = True
            self.errors.append(f"HIBP lookup unavailable ({type(exc).__name__}); "
                               "breach_status left as 'unknown'")
            return None
        suffixes = set()
        for line in resp.text.splitlines():
            suffix, _, count = line.strip().partition(":")
            if suffix and count.strip() not in ("", "0"):  # count 0 = padding entry
                suffixes.add(suffix.upper())
        self._cache[prefix] = frozenset(suffixes)
        return self._cache[prefix]

    def check(self, secret: str) -> BreachStatus:
        """Return FOUND / NOT_FOUND, or UNKNOWN when the API is unreachable."""
        prefix, suffix = sha1_prefix_suffix(secret)
        found = self._range(prefix)
        if found is None:
            return BreachStatus.UNKNOWN
        return BreachStatus.FOUND if suffix in found else BreachStatus.NOT_FOUND

    def close(self) -> None:
        """Close the underlying HTTP client if we created it."""
        if self._own_client:
            self.client.close()
