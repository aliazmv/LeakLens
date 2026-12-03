# Task: Detection Rules v2 and Token Validation

**Owner:** Lala Aliyeva, Detection Rules Engineer
**Branch:** `feat/rules-v2`
**Status:** Merged in PR #11
**Reviewer:** Khayyam Sharbatli

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

Detailed technical specification (field and flag names, API endpoints, manual verification steps and
the starter AI prompt): [`az/lala-aliyeva.md`](az/lala-aliyeva.md), the original Azerbaijani brief. This English brief
defines the scope; where the two differ, this brief wins.

## Responsibility

- Add documented provider rules with efficient keywords and official format references.
- Provide runtime fake generators and remediation guidance for every new provider.
- Add positive and negative regression tests for each rule.
- Validate GitHub/npm token checksums as specified by the original brief.
- Reduce confidence and add `checksum-invalid` when a supported token checksum is invalid rather than
  silently discarding legacy or test-shaped values.
- Keep rules, README, CHANGELOG and demo counts synchronized.

## Implemented and merged

PR #11 added provider coverage, checksum validation, runtime-safe test data, documentation and regression
coverage. The merged rule set contains 47 rules. The false-positive corrections and full-history allowlist
needed by the repository self-scan are also present in `main`.

## Relevant files

`leaklens/detectors/rules.yaml`, `leaklens/detectors/regex.py`,
`leaklens/detectors/checksums.py`, `leaklens/detectors/pipeline.py`, `leaklens/fakes.py`,
`leaklens/remediation/guides.yaml`, `docs/RULES.md`, and rule/checksum tests.

## Required verification

- Every provider has valid and invalid examples created at runtime.
- Keywords prevent unnecessary regex evaluation.
- Valid checksums pass and a changed character produces the documented invalid state.
- No test fixture resembles an active credential in committed source.
- Full pytest, Ruff, self-scan and the benchmark regression suite pass.

## Individual demonstration

Generate one valid runtime fake for each new provider, show that the intended rule matches, then modify the
value and show the negative/checksum behavior. Do not display a complete credential in screenshots.

## Remaining work

Perform a final integrated false-positive review after Breach Intelligence and CI/CD Integrations are merged,
then confirm the final benchmark uses stable rule IDs.

## Definition of Done

The merged implementation remains green, official references are documented in English, no real secret is
present, and the final integrated evaluation shows no unexplained regression.
