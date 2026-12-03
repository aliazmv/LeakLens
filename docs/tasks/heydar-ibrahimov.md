# Task: Risk Scoring and Risk-based Policy

**Owner:** Heydar Ibrahimov, Risk and Threat Intelligence Engineer
**Branch:** `feat/risk-score-v2`
**Status:** Merged in PR #13
**Reviewers:** Fizuli Gasimov for reporting/policy; Lala Maharramli for dashboard integration

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

Detailed technical specification (field and flag names, API endpoints, manual verification steps and
the starter AI prompt): [`az/heydar-ibrahimov.md`](az/heydar-ibrahimov.md), the original Azerbaijani brief. This English brief
defines the scope; where the two differ, this brief wins.

## Responsibility

- Implement an explainable 0–100 risk score based only on finding metadata.
- Preserve monotonic behavior: increasing a risk factor must not lower the score.
- Store score and factor breakdown in the finding model.
- Add repository maximum/average risk and risk buckets.
- Implement `--fail-on-risk N`, configuration support and combined severity/risk policy semantics.
- Add risk values and breakdowns to terminal, HTML, dashboard, SARIF, DefectDojo and notifications.
- Preserve stable DefectDojo identities when scores change.
- Document the formula, examples and limitations in `docs/RISK.md`.

## Implemented and merged

PR #13 merged the formula, model/scanner integration, risk policy gate, report/dashboard integration and
tests. It also composes with staged scanning: staged findings receive a score, while baselined findings do
not block the risk gate.

## Relevant files

`leaklens/scoring/risk.py`, shared models/scanner/config/CLI, policy evaluation, terminal/HTML/SARIF/
DefectDojo reporters, dashboard code, notifications and risk tests.

## Required verification

- Property and boundary tests cover 0, 100 and monotonic factor changes.
- Factor totals and the displayed explanation agree with the final score.
- `--fail-on-risk 101` always passes and threshold behavior is deterministic when findings exist.
- CLI overrides configuration correctly.
- Reports contain no raw credential and keep stable identities.
- Full pytest, Ruff, self-scan and Docker checks pass.

## Individual demonstration

Show three findings with contrasting score breakdowns, demonstrate monotonic behavior, and compare risk
thresholds 90 and 101. Explain why baseline acceptance suppresses the gate without deleting the finding.

## Remaining work

Review compatibility after Breach Intelligence v2 adds breach/account factors and after CI/CD formats consume
`risk_score`. No formula change should be made silently during those integrations.

## Definition of Done

The merged risk implementation stays green, every output is consistent, the English documentation matches
the formula, and downstream breach/CI integrations preserve the tested semantics.
