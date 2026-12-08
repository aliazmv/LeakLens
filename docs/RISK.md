# Risk score (0-100)

**Owner:** Heydar Ibrahimov (Risk & Threat Intelligence) · **Code:** [`leaklens/scoring/risk.py`](../leaklens/scoring/risk.py) · **Tests:** [`tests/test_risk.py`](../tests/test_risk.py)

Severity has four levels and says what a credential can do. On the demo repository five
findings are `critical`, and severity alone does not say which one to rotate first. The
risk score orders findings by urgency. It combines severity with every other signal LeakLens
already has: where the secret is still exposed, how long and how widely it has spread,
whether it is known to be breached or live, and how sure the detector is.

The score is computed only from fields of the finding. It never needs the secret value or
network access, so it is identical in every report, in CI and in the dashboard.

## Formula

| Component | Points | Why |
|---|---|---|
| `severity` | critical 55, high 40, medium 25, low 10 | What the credential can do stays the largest part. The steps are wide enough that one level of severity outweighs a year of age. |
| `exposure` | active in `HEAD` +20, active only at another branch/tag tip +15, archived 0 | Active means anyone with the current code can use it. Another branch is slightly less exposed (someone has to check it out or merge it). Archived still has to be rotated, but finding it needs a history search. |
| `breach_live` | +15 if `breach_status == found`, `account_breach_status == found` or `verification == live` | Proof that the value is usable or already public, or that its account is already targeted ([BREACH.md](BREACH.md)). Added once, even when several are true. |
| `age` | `min(10, round(log2(1 + days_exposed / 30) * 2))` | The longer a secret has been exposed, the more clones, forks and CI logs hold it. Logarithmic: the first months matter most (1 month 2, 1 year 7, 4+ years 10). |
| `spread` | `min(5, (authors - 1) + (files - 1) + refs // 2)` | More people, files and branches that hold the value make it harder to contain. Capped, so it can only break ties. |
| `confidence` | subtotal × `(0.6 + 0.4 × confidence)` | A likely false positive should not outrank a certain one. Even at confidence 0 the finding keeps 60%, because low-confidence matches are still worth reviewing. |
| `verified_invalid` | × 0.5 when `verification == invalid` | The provider rejected the credential, so it is probably already rotated. History cleanup is still worth doing, so it is halved, not zeroed. |

The result is clamped to `0..100` and rounded to an integer. The theoretical maximum before
clamping is 55 + 20 + 15 + 10 + 5 = 105.

`risk_factors` stores the points each component added. The multipliers are stored as
negative points (`confidence -3`), and `clamp` appears only when the total exceeded 100.
So `sum(risk_factors.values()) == risk_score` always holds and "why 82?" can be read
directly from the report.

## Worked examples (demo repository)

Values from `python -m leaklens.demo demo-repo` followed by `leaklens scan demo-repo`. The
demo commits are about 690 days old, so `age` is 9 for all of them.

**1. Anthropic API key in `app/ai.py`: 83, the top finding.**
critical 55 + active in HEAD 20 + age 9 + spread 1 (two branch tips) = 85.
Confidence 0.95: 85 × 0.98 = 83.3, so 83 (`confidence -2`).

**2. Stripe live key in `.env`, removed from history: 64.**
critical 55 + archived 0 + age 9 + spread 0 = 64. Confidence 1.0 keeps it at 64.
It is as dangerous as example 1 by severity, but it ranks below every active critical
finding because it is no longer in the code anyone checks out.

**3. Generic high-entropy string in `app/signing.py`: 43.**
medium 25 + active 20 + age 9 + spread 1 = 55. Confidence 0.45: 55 × 0.78 = 42.9, so 43
(`confidence -12`). Active, but the detector is unsure, so it ranks below the archived
GitHub token (49) whose format is certain.

Demo totals: max 83, average 62.2, buckets `0-24: 0`, `25-49: 5`, `50-74: 4`, `75-100: 5`.

## Where the score is used

| Place | What it shows |
|---|---|
| Sorting | Every report lists findings by `risk_score` descending, then severity, exposure, confidence. |
| Terminal | `Risk` column (coloured by range) and `Max risk / Avg risk / buckets` in the summary. |
| HTML report | `Risk` column, `Max risk` card, and a **Risk breakdown** with one bar per factor in the detail row. |
| JSON | `risk_score`, `risk_factors` on every finding. `summary.max_risk`, `avg_risk`, `risk_buckets`. |
| SARIF | `properties.risk_score` and `properties.risk_factors` on every result. |
| DefectDojo | First line of `severity_justification`: `Risk: 83/100 (severity +55, exposure +20, ...)`. |
| Alerts | The three findings with the highest risk, each with `risk N`. The webhook payload carries `risk_score`. |
| Dashboard API | `/api/overview` returns `max_risk`, `avg_risk`, `risk_buckets`. `/api/findings` is sorted by risk. |

DefectDojo deduplicates on `title`, `description` and `unique_id_from_tool`. The risk score
grows with age, so it is kept out of those fields. Otherwise every re-import would open a
duplicate. A test checks that the hashed fields stay identical when only the risk changes.

## Risk gate

```bash
leaklens scan . --fail-on high --fail-on-risk 80
```

```yaml
# .leaklens.yml
fail_on: high
fail_on_risk: 80      # 0-101, an integer; omit to turn the risk rule off
```

The two rules are independent: the gate fails when **either** is broken, and the message
lists both (`Policy gate FAILED: 2 finding(s) at or above 'high'; 3 finding(s) with risk >= 80.`).
`--fail-on-risk` on the command line overrides `fail_on_risk` from the config.
`101` never fails, `0` fails on any finding. `--min-confidence` does not apply to the risk rule
because the score already includes confidence. Findings accepted in a baseline
(`--baseline`, `.leaklens-baseline.json`) are still scored and reported but never fail
either rule. The GitHub Action has a matching `fail-on-risk` input. `scan --staged`
(the pre-commit hook) scores staged findings too.

On the demo repository `--fail-on none --fail-on-risk 80` fails (4 findings at 80 or above)
and `--fail-on-risk 84` passes.

## Limitations

- The weights are a judgement, not a statistical model: there is no labelled data on which
  leaks were actually abused. They are tuned so that the ordering matches how a security
  reviewer would triage the demo, and the property tests lock in the ordering rules
  (active ≥ archived, breached ≥ not breached, older ≥ newer).
- Without `--check-breach` or `--verify`, `breach_live` is always 0, so the highest
  reachable score is 90 (critical, active, 4+ years old, widely spread, confidence 1.0).
  The demo tops out at 83.
- `age` uses the first commit date. A rewritten history (rebased commits) looks younger.
- Reports written before the risk score existed load with `risk_score = 0` (in
  `leaklens report` and the dashboard). Re-scan the repository to score them.
- The score ranks findings inside LeakLens. It is not a CVSS score and should not be
  compared with one.
