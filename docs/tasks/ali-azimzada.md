# Task: Breach Intelligence v2

**Owner:** Ali Azimzada, Core Architect
**Branch:** `feat/breach-intel`
**Status:** Candidate implementation in PR #16; automated checks pass, but a confirmed
same-secret/multiple-file account-association defect requires correction before approval
**Reviewer:** Heydar Ibrahimov; Lala Maharramli for shared scanner/model integration

**CLEANUP ONLY — NO SCOPE CHANGE**

This English brief is the distributable task record. Detailed behavior is documented in
the source, tests, project documentation and the current capstone plan.

## P0 scope

1. Add rule-level `breach_check` metadata and breach counts.
2. Decode `npmrc-auth` and check only the password component.
3. Implement privacy-safe HIBP range caching with a TTL. Never persist a full password hash.
4. Support `--breach-db` with binary search over an offline corpus without loading the complete corpus.
5. Add explicit opt-in account breach checks with masked email output.
6. Handle 404, 429/`Retry-After`, timeout and unavailable-network cases without stopping the scan.
7. Integrate breach state with severity/risk, models, reports, dashboard and notifications.
8. Document configuration, privacy decisions and offline behavior in `docs/BREACH.md`.

API tokens such as AWS and Stripe credentials must not be sent to password-breach services. Account checks
must be opt-in and must never expose a complete email address or secret.

## Relevant files

`leaklens/intel/`, detector rule metadata, `leaklens/models.py`, `leaklens/scanner.py`,
`leaklens/masking.py`, `leaklens/scoring/`, reporters, dashboard code, notifications and breach tests.

## Required tests

- Mock all network calls; the suite must pass offline.
- HIBP k-anonymity request construction and response matching.
- Cache hit, expiry and privacy validation.
- Offline database first/middle/last record and not-found behavior.
- Account provider success, 404, 429 and timeout behavior.
- Email masking and no-secret assertions across every output format.
- End-to-end scan showing breach count/status without leaking credential material.

## Individual demonstration

Demonstrate an online k-anonymity lookup, a second cache-hit scan, an offline database lookup and an opt-in
account check. Show masked output and explain why no complete secret/hash/email is transmitted or stored.

## Acceptance criteria

- Full pytest, Ruff and self-scan pass.
- Network access is opt-in and resilient.
- Reports and dashboard remain backward compatible.
- `docs/BREACH.md`, README and CHANGELOG are in English.
- Heydar reviews risk integration and Lala reviews shared scanner/model changes.

## Definition of Done

All P0 items, privacy tests, documentation, demo evidence and reviews are complete in a focused green PR.
