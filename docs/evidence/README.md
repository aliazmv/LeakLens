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

Local verification on PR #18 revision `b17d94c`, synchronized with `main` through benchmark
PR #17 and detection follow-up PR #21: **457 passed, 0 skipped** in the full suite after
installing the documented optional `benchmark` dependency (`psutil`), **90 passed** in the
staged/baseline/report/dashboard subset, and Ruff/self-scan passed. GitHub CI results must
be read from the latest PR #18 run after this synchronization.

The full disposable demonstration was repeated on revision `b17d94c` on 2026-12-08. SARIF contained one
`unchanged` and one `new` result; DefectDojo JSON contained one accepted-risk and one new
finding; dashboard API filters returned one finding each. Microsoft Edge rendered the
dashboard with **New: 1** and **Baselined: 1**. The complete synthetic values were absent
from JSON, HTML, SARIF and DefectDojo output.

The disposable repository is not part of LeakLens. No raw credential is stored in these
images or in the baseline; values are masked and the baseline contains identity/review
metadata only.

## Presentation captions

1. **Dashboard:** “The baseline keeps reviewed risk visible while the policy gate focuses
   on the one new finding.”
2. **HTML report:** “New and baselined findings remain auditable, and every credential is
   masked in the report.”

For a live reproduction, follow [`../DEMO.md`](../DEMO.md), section 6A.
