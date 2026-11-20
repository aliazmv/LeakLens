"""OPT-IN credential liveness verification (``--verify``).

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

WARNING: verification sends the discovered credential to its provider's API.
Use it ONLY on repositories and credentials you own or are explicitly
authorized to test. Every check is a read-only "who am I" style call:

* GitHub tokens  -> ``GET https://api.github.com/user``
* Slack tokens   -> ``POST https://slack.com/api/auth.test``
* Stripe keys    -> ``GET https://api.stripe.com/v1/balance``

Responses are reduced to live / invalid / error; nothing else is stored.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx

from leaklens import __version__
from leaklens.models import VerificationStatus

VerifierFn = Callable[[httpx.Client, str], VerificationStatus]


def _status_from_code(code: int) -> VerificationStatus:
    if 200 <= code < 300:
        return VerificationStatus.LIVE
    if code in (401, 403):
        return VerificationStatus.INVALID
    return VerificationStatus.ERROR


def verify_github(client: httpx.Client, token: str) -> VerificationStatus:
    """GitHub: authenticated GET /user."""
    resp = client.get(
        "https://api.github.com/user",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    return _status_from_code(resp.status_code)


def verify_slack(client: httpx.Client, token: str) -> VerificationStatus:
    """Slack: auth.test returns ``{"ok": true}`` for live tokens."""
    resp = client.post(
        "https://slack.com/api/auth.test", headers={"Authorization": f"Bearer {token}"}
    )
    if resp.status_code != 200:
        return VerificationStatus.ERROR
    return VerificationStatus.LIVE if resp.json().get("ok") else VerificationStatus.INVALID


def verify_stripe(client: httpx.Client, key: str) -> VerificationStatus:
    """Stripe: GET /v1/balance with the key as basic-auth username."""
    resp = client.get("https://api.stripe.com/v1/balance", auth=(key, ""))
    return _status_from_code(resp.status_code)


VERIFIERS: dict[str, VerifierFn] = {
    "github-pat": verify_github,
    "github-fine-grained-pat": verify_github,
    "github-oauth-token": verify_github,
    "github-app-token": verify_github,
    "slack-token": verify_slack,
    "stripe-live-secret-key": verify_stripe,
    "stripe-restricted-key": verify_stripe,
    "stripe-test-secret-key": verify_stripe,
}


class Verifier:
    """Dispatches liveness checks per rule, with timeouts and error isolation."""

    def __init__(self, client: httpx.Client | None = None, timeout: float = 5.0) -> None:
        self._own = client is None
        self.client = client or httpx.Client(
            timeout=timeout, headers={"User-Agent": f"leaklens/{__version__}"}
        )
        self.errors: list[str] = []
        self._cache: dict[str, VerificationStatus] = {}

    @staticmethod
    def supports(rule_id: str) -> bool:
        """True if a verifier exists for this rule."""
        return rule_id in VERIFIERS

    def verify(self, rule_id: str, fingerprint: str, secret: str) -> VerificationStatus:
        """Verify one credential (cached per fingerprint)."""
        fn = VERIFIERS.get(rule_id)
        if fn is None:
            return VerificationStatus.UNSUPPORTED
        if fingerprint in self._cache:
            return self._cache[fingerprint]
        try:
            status = fn(self.client, secret)
        except (httpx.HTTPError, ValueError) as exc:
            self.errors.append(f"verification of {rule_id} failed ({type(exc).__name__})")
            status = VerificationStatus.ERROR
        self._cache[fingerprint] = status
        return status

    def close(self) -> None:
        """Close the HTTP client if owned."""
        if self._own:
            self.client.close()
