"""Account breach check: does the account next to a leaked password appear in known breaches?

Author/Owner: Ali Azimzada (Core Architect)

A leaked password is worse when its account is already in breach dumps: the
attacker has the login, and possibly older passwords to try. This module looks up
e-mail addresses (the user part of ``database-uri`` / ``url-credentials`` and,
with ``--include-authors``, the committer's address).

Sources (verified against the live APIs, December 2026):

* **XposedOrNot** (free, no key):
  ``GET https://api.xposedornot.com/v1/breach-analytics?email={email}``. Found:
  ``ExposedBreaches.breaches_details[]`` with ``breach``, ``xposed_date`` (year),
  ``xposed_data`` (``;``-separated), ``xposed_records``. Not found: HTTP 200 with
  null sections (or ``{"Error": "Not found"}`` / 404). Free tier: 2 req/s,
  25/hour, 100/day per IP; ``429`` when exceeded.
* **Have I Been Pwned v3** (when ``HIBP_API_KEY`` is set):
  ``GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false``
  with ``hibp-api-key`` and ``user-agent``. ``404`` = not found, ``429`` =
  rate-limited with ``retry-after`` seconds.

PRIVACY: unlike the k-anonymity password check, the e-mail address itself is sent
to the provider. That is why this check has its own opt-in flag, prints a warning,
asks for each address once, and reports addresses only masked (``al***@gmail.com``).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

import httpx

from leaklens import __version__
from leaklens.models import AccountBreach, BreachStatus

XON_URL = "https://api.xposedornot.com/v1/breach-analytics"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"
#: XposedOrNot allows 2 requests per second; stay under it
MIN_INTERVAL = 0.6
MAX_RETRY_AFTER = 30.0

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}$")


def normalize_email(value: str | None) -> str | None:
    """A lower-cased e-mail address from a URI user part or git author, else ``None``."""
    if not value:
        return None
    text = unquote(value.strip()).strip("<>\"' ").lower()
    if not _EMAIL_RE.match(text):
        return None
    if text.endswith(("@users.noreply.github.com", ".invalid", ".local", ".test")):
        return None  # cannot be in a public breach; do not spend rate limit on it
    return text


@dataclass(slots=True)
class AccountResult:
    """Outcome for one e-mail address."""

    status: BreachStatus
    breaches: list[AccountBreach] = field(default_factory=list)
    source: str = ""


class AccountChecker:
    """Looks up e-mail addresses once each; never raises on network trouble."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        timeout: float = 10.0,
        *,
        hibp_api_key: str | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        min_interval: float = MIN_INTERVAL,
    ) -> None:
        self._own_client = client is None
        self.client = client or httpx.Client(timeout=timeout)
        self.api_key = hibp_api_key or None
        self.source = "hibp" if self.api_key else "xposedornot"
        self._sleep = sleep
        self._clock = clock
        self._min_interval = min_interval
        self._last: float | None = None
        self._memo: dict[str, AccountResult] = {}
        self.offline = False
        self.errors: list[str] = []
        self.requests = 0

    # ------------------------------------------------------------------ http
    def _throttle(self) -> None:
        now = self._clock()
        if self._last is not None and now - self._last < self._min_interval:
            self._sleep(self._min_interval - (now - self._last))
        self._last = self._clock()

    def _get(self, url: str, params: dict[str, str] | None = None) -> httpx.Response:
        headers = {"User-Agent": f"leaklens/{__version__}"}
        if self.api_key:
            headers["hibp-api-key"] = self.api_key
        for attempt in range(2):
            self._throttle()
            self.requests += 1
            resp = self.client.get(url, params=params, headers=headers)
            if resp.status_code != 429 or attempt:
                return resp
            self._sleep(_retry_after(resp))
        return resp  # pragma: no cover - loop always returns

    # ------------------------------------------------------------------ providers
    def _xposedornot(self, email: str) -> AccountResult:
        resp = self._get(XON_URL, params={"email": email})
        if resp.status_code == 404:
            return AccountResult(BreachStatus.NOT_FOUND, source="xposedornot")
        resp.raise_for_status()
        data = resp.json()
        if data is not None and not isinstance(data, dict):
            raise ValueError("unexpected XposedOrNot response")  # -> UNKNOWN, scan goes on
        exposed = (data or {}).get("ExposedBreaches") or {}
        if not isinstance(exposed, dict):
            raise ValueError("unexpected XposedOrNot response")
        details = exposed.get("breaches_details") or []
        if not isinstance(details, list):
            raise ValueError("unexpected XposedOrNot response")
        breaches = [
            AccountBreach(
                name=str(d.get("breach") or "unknown"),
                date=str(d.get("xposed_date") or ""),
                data_classes=[c.strip() for c in str(d.get("xposed_data") or "").split(";")
                              if c.strip()],
                records=_int(d.get("xposed_records")),
            )
            for d in details
            if isinstance(d, dict)
        ]
        breaches = _dedupe(breaches)
        status = BreachStatus.FOUND if breaches else BreachStatus.NOT_FOUND
        return AccountResult(status, breaches, "xposedornot")

    def _hibp(self, email: str) -> AccountResult:
        resp = self._get(
            HIBP_URL.format(account=quote(email, safe="")), params={"truncateResponse": "false"}
        )
        if resp.status_code == 404:
            return AccountResult(BreachStatus.NOT_FOUND, source="hibp")
        resp.raise_for_status()
        breaches = [
            AccountBreach(
                name=str(d.get("Title") or d.get("Name") or "unknown"),
                date=str(d.get("BreachDate") or ""),
                data_classes=[str(c) for c in d.get("DataClasses") or []],
                records=_int(d.get("PwnCount")),
            )
            for d in _json_list(resp)
            if isinstance(d, dict)
        ]
        breaches = _dedupe(breaches)
        status = BreachStatus.FOUND if breaches else BreachStatus.NOT_FOUND
        return AccountResult(status, breaches, "hibp")

    # ------------------------------------------------------------------ public
    def check(self, email: str) -> AccountResult:
        """FOUND (with breaches) / NOT_FOUND, or UNKNOWN if the provider is unavailable."""
        key = email.lower()
        if key in self._memo:
            return self._memo[key]
        if self.offline:
            return AccountResult(BreachStatus.UNKNOWN)
        try:
            result = self._hibp(key) if self.api_key else self._xposedornot(key)
        except (httpx.HTTPError, ValueError) as exc:
            self.offline = True  # circuit breaker, like the password check
            self.errors.append(
                f"account breach lookup via {self.source} unavailable ({_why(exc)}); "
                "account_breach_status left as 'unknown'"
            )
            return AccountResult(BreachStatus.UNKNOWN)
        self._memo[key] = result
        return result

    def close(self) -> None:
        """Close the underlying HTTP client if we created it."""
        if self._own_client:
            self.client.close()


def _dedupe(breaches: list[AccountBreach]) -> list[AccountBreach]:
    """Providers occasionally list a breach twice; keep the first of each name."""
    seen: dict[str, AccountBreach] = {}
    for b in breaches:
        seen.setdefault(b.name.lower(), b)
    return list(seen.values())


def _json_list(resp: httpx.Response) -> list[object]:
    """HIBP answers a JSON array; anything else is an unexpected response."""
    data = resp.json()
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("unexpected HIBP response")
    return data


def _int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _retry_after(resp: httpx.Response) -> float:
    try:
        return min(MAX_RETRY_AFTER, max(0.0, float(resp.headers.get("Retry-After", "2"))))
    except ValueError:
        return 2.0


def _why(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return f"HTTP {code}{' rate limit' if code == 429 else ''}"
    if isinstance(exc, ValueError):
        return "unexpected response"
    return type(exc).__name__
