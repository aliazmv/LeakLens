# Lala Maharramli — Milestone Evidence

These images document the merged staged-scanning, pre-commit, baseline, reporting and
dashboard work. They were generated on 2026-12-04 from a disposable Git repository using
only runtime-generated synthetic credentials from `leaklens.fakes`.

## Captured evidence

- [`lala-dashboard-overview.png`](lala-dashboard-overview.png) — the dashboard reports two
  active synthetic findings and separates them into **New: 1** and **Baselined: 1**.
- [`lala-html-report.png`](lala-html-report.png) — the standalone HTML report shows the same
  counters, a `BASELINED` badge and masked values only.

## Reproduced acceptance results

| Check | Expected result | Observed result |
|---|---:|---:|
| Commit containing the first staged synthetic credential | blocked | exit 1; `HEAD` unchanged |
| Scan after reviewing and creating the baseline | allowed | `New: 0`; `Baselined: 1`; exit 0 |
| Scan after committing a second synthetic credential | blocked | `New: 1`; `Baselined: 1`; exit 1 |
| Repository self-scan with `--fail-on high` | allowed | 0 high/critical; exit 0 |

Local verification on the integrated `main` candidate after Breach Intelligence v2: **452 passed, 1 skipped** in
the full suite, **90 passed** in the staged/baseline/report/dashboard subset, and Ruff
passed. The single skip is the optional benchmark resource-measurement test because
`psutil` is not installed in this local environment; it is unrelated to Lala's features.

The disposable repository is not part of LeakLens. No raw credential is stored in these
images or in the baseline; values are masked and the baseline contains identity/review
metadata only.

## Presentation captions

1. **Dashboard:** “The baseline keeps reviewed risk visible while the policy gate focuses
   on the one new finding.”
2. **HTML report:** “New and baselined findings remain auditable, and every credential is
   masked in the report.”

For a live reproduction, follow [`../DEMO.md`](../DEMO.md), section 6A.
