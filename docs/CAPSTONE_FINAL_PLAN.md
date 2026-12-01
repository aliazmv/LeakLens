# LeakLens — Six-Member Capstone Final Plan and Progress Dashboard

**Status:** PROPOSED plan. Individual task briefs in `docs/tasks/` remain authoritative; this document
adds priorities, dependencies and verified status. Scope reductions marked **PROPOSED** below are **not**
applied to the briefs and need team-lead approval (see `docs/TASK_RECONCILIATION.md`).
**Date:** 2026-12-01 · **Owner:** Lala Maharramli (Team Lead)
**Sources:** repository code (verified), `docs/ROADMAP.md` (historical), `docs/tasks/*` (assignments),
GitHub API via `gh` (PR #1, CI runs, branches, releases, collaborators).

Evidence labels: **VERIFIED** (code/git/CI) · **DOCUMENTED** (a document states it) · **NOT VERIFIED**
(may exist on a teammate's machine) · **PROPOSED** (needs approval) · **HUMAN DECISION** (team/admin).

---

## 1. Historical vs current responsibility

| Member | Hackathon role (pre-swap, per `final-report.md` App. A + module headers) | Current capstone assignment (`docs/tasks/`) | Branch |
|---|---|---|---|
| Lala Maharramli | Team Lead / Core Architect — `cli.py`, `config.py`, `models.py`, `scanner.py`, `git/history.py` | Staged scan, pre-commit hook, baseline engine, baseline reporting/dashboard | `feat/precommit-baseline` |
| Ali Azimzada | UX, Dashboard & Documentation — `dashboard/`, `remediation/`, HTML UX | Breach Intelligence v2 + architecture review + integration | `feat/breach-intel` |
| Heydar Ibrahimov | Risk & Threat Intelligence — `scoring/`, `git/exposure.py`, `intel/` | Risk score 0–100, explainable factors, risk gate | `feat/risk-score` |
| Lala Aliyeva | Detection Rules — `detectors/rules.yaml`, `regex.py` | Detection Rules v2 (10+ providers, checksums) | `feat/rules-v2` |
| Khayyam Sharbatli | Entropy & Quality — `entropy.py`, `filters.py`, tests, demo | Benchmark, corpus, P/R/F1, tool comparison | `feat/benchmark` |
| Fizuli Gasimov | Reporting & CI/CD — `reporting/`, `notify.py`, `action.yml`, Docker, workflows | **CI/CD Integrations v2** (PROPOSED) | `feat/ci-integrations` |

> The role swap of 2026-11-21 (`2c5d10e`) changed `README.md` only. Module headers and the final report
> still show the pre-swap split. **HUMAN DECISION:** which table is canonical before any header is edited.

---

## 2. Verified project status (2026-12-01)

| Item | Value | Source |
|---|---|---|
| Local branch | `feat/precommit-baseline` @ `3962ebd`, clean, **ahead 6** | VERIFIED |
| Tests | **243 passing**, 18 test files, ruff clean | VERIFIED |
| Detection rules | 37 | VERIFIED |
| Package size | 6,112 Python LOC | VERIFIED |
| Remote branches | `main` `2c5d10e`; six `feat/*` at `cb4ec19` | VERIFIED |
| PRs | **#1 open**, MERGEABLE, **5/5 checks green**, no reviews | VERIFIED (`gh`) |
| `main` protection | **not protected** | VERIFIED |
| Releases | 7 (`v0.2.0`…`v0.7.1`) | VERIFIED |
| Issues | 0 | VERIFIED |
| My permissions | `pull`, `push`, `triage` (write); **no admin** | VERIFIED |
| Teammate commits on their branches | none (`cb4ec19`) — local work **NOT VERIFIED** | VERIFIED |

---

## 3. P0 / P1 / P2 / P3 per member

Task counts are the denominator of the progress dashboard (§5).

### Lala Maharramli — 12 P0
| ID | P0 task | Status |
|---|---|---|
| L1 | `scan --staged` (shared diff parser) | ✅ done |
| L2 | `install-hook` / `uninstall-hook` / `.pre-commit-hooks.yaml` / `examples/hooks` | ✅ done |
| L3 | `baseline create/update/show` | ✅ done |
| L4 | Baseline matching, archived→active rule, validation | ✅ done |
| L5 | Policy-gate integration (`evaluate_gate`) | ✅ done |
| L6 | SARIF `baselineState` | ✅ done |
| L7 | DefectDojo `risk_accepted` | ✅ done |
| L8 | HTML New/Baselined | ✅ done |
| L9 | Dashboard filter / counters / detail | ✅ done |
| L10 | README + `docs/DEMO.md` + CHANGELOG | ⬜ |
| L11 | Push branch, open PR, CI green on 3 versions | ⬜ |
| L12 | Browser/demo screenshots for the PR | ⬜ |
| P1 | `docs/CI.md` cross-links, Docker hook example validation | |
| P2 | Rename-safe baseline identity discussion | |
| P3 | Baseline export/import for multi-repo | |

### Ali Azimzada — 4 P0
| ID | P0 task | Status |
|---|---|---|
| A1 | Merge PR #1 (`feat/branch-exposure` → `main`) | 🟡 ready, not merged |
| A2 | Review `feat/precommit-baseline` (shared `cli.py`, `history.py`) | ⬜ |
| A3 | Breach-lite: `breach_count`, per-rule `breach_check`, npmrc base64 | ⬜ |
| A4 | HIBP on-disk cache with TTL | ⬜ |
| P1 | Account breach (XposedOrNot/HIBP) opt-in | |
| P2 | Offline `--breach-db` | |
| P3 | `docs/BREACH.md` full version | |

**PROPOSED scope cut:** P0 = A1–A4; account breach and offline DB deferred (they are ~60 % of the brief).

### Heydar Ibrahimov — 5 P0
| ID | P0 task | Status |
|---|---|---|
| H1 | `scoring/risk.py` + formula + property tests | ⬜ |
| H2 | `Finding.risk_score` / `risk_factors`, scanner, sorting, summary | ⬜ |
| H3 | `--fail-on-risk` + `fail_on_risk` config + gate message | ⬜ |
| H4 | Terminal `Risk` column | ⬜ |
| H5 | `docs/RISK.md` | ⬜ |
| P1 | HTML/SARIF/DefectDojo/notify risk, dashboard breakdown | |
| P2 | `action.yml` risk input (wiring owned by Fizuli) | |

**PROPOSED scope cut:** P0 = H1–H5; reporter/dashboard risk UI deferred to P1.

### Lala Aliyeva — 4 P0
| ID | P0 task | Status |
|---|---|---|
| LA1 | 10 new provider rules in `rules.yaml` | ⬜ |
| LA2 | Fake generators in `fakes.py` | ⬜ |
| LA3 | Remediation guides | ⬜ |
| LA4 | 1 positive + 2 negative tests per rule | ⬜ |
| P1 | CRC32/base62 checksum validation (`checksums.py`) | |
| P2 | Demo repo growth + doc updates | |

**PROPOSED scope cut:** checksums move to P1 (they break existing fakes and demo counts).

### Khayyam Sharbatli — 4 P0
| ID | P0 task | Status |
|---|---|---|
| K1 | Synthetic corpus + ground truth JSON | ⬜ |
| K2 | Runner (LeakLens only) | ⬜ |
| K3 | Metrics P/R/F1 | ⬜ |
| K4 | `docs/EVALUATION.md` | ⬜ |
| P1 | gitleaks + TruffleHog comparison (Docker) | |
| P2 | Venn/triage for public repos | |

**PROPOSED scope cut:** three-tool comparison deferred to P1; own-corpus P/R/F1 stays P0 (it is what the
defence needs and it needs no Docker).

### Fizuli Gasimov — 6 P0 (PROPOSED assignment)
| ID | P0 task | Status |
|---|---|---|
| F1 | `--format codequality` (GitLab Code Quality) | ⬜ |
| F2 | `--format junit` (gate semantics) | ⬜ |
| F3 | Reusable `ci/gitlab/leaklens.yml` with `spec:inputs` | ⬜ |
| F4 | `action.yml` `baseline` input (wires Lala's CLI) | ⬜ |
| F5 | CI `action-test` job: hook blocks + baseline green | ⬜ |
| F6 | `docs/CI.md` | ⬜ |
| P1 | Sticky PR comment, release dry-run, `fail-on-risk` input | |
| P2 | Real GitLab MR verification, TestPyPI pending publisher, Jenkins/Azure parity | | **blocked:** the `leaklens` name is taken on both PyPI and TestPyPI (verified 2026-12-01) |
| P3 | GitLab Secret Detection format, SBOM/provenance | |

---

## 4. Integration and merge order

```text
1. PR #1  feat/branch-exposure → main            (Ali)      prerequisite, CI green
2.        feat/precommit-baseline → main          (Lala M.) shared: cli, history, reporting, models
3.        feat/rules-v2        → main             (Lala A.) detectors only
4.        feat/risk-score      → main             (Heydar)  models, cli, scanner, policy, terminal
5.        feat/breach-intel    → main             (Ali)     models, intel, reporter hints
6.        feat/ci-integrations → main             (Fizuli)  action, workflows, reporting, cli
7.        feat/benchmark       → main             (Khayyam) measures the merged product
```

Reviewer matrix: Lala M.↔Ali (cli/history), Heydar↔Fizuli (policy/reporting) + Lala M. (dashboard),
Ali↔Heydar (intel), Lala A.↔Khayyam (rules/fakes), Fizuli's PR reviewed by Ali + Lala M.

After each merge: `pytest`, `ruff check .`, `leaklens scan . --fail-on high` (self-scan), demo scan
expects 14 findings (or the updated count if rules were added).

---

## 5. Progress dashboard (method first)

**Denominator** = the P0 task list in §3 for all six members = **35 tasks / 128 estimated engineering hours**
(estimate includes implementation + tests + docs; it excludes P1–P3).
**Numerator (verified)** counts only work that exists in git **and** passes tests. Work that may exist only
on a teammate's machine is **NOT VERIFIED** and is not counted.

| Member | Total (h) | Verified done (h) | Remaining (h) | Completion | Blocker |
|---|---:|---:|---:|---:|---|
| Lala Maharramli | 34 | 26 | 8 | **76 %** | docs + PR (needs PR #1 first) |
| Ali Azimzada | 20 | 8 | 12 | **40 %** | PR #1 not merged (his own action) |
| Heydar Ibrahimov | 18 | 0 | 18 | **0 %** | waits for merged `models.py`/`cli.py` |
| Lala Aliyeva | 14 | 0 | 14 | **0 %** | none — can start immediately |
| Khayyam Sharbatli | 16 | 0 | 16 | **0 %** | none — can start immediately |
| Fizuli Gasimov | 26 | 0 | 26 | **0 %** | waits for Lala's CLI/baseline on `main` |
| **Total** | **128** | **34** | **94** | **27 %** | — |

Task-count view: **9 completed / 1 partial / 25 untouched** of 35 → 26 % complete (29 % incl. partial).

### Six required metrics

| # | Metric | Result | How it is calculated |
|---|---|---|---|
| 1 | Hackathon MVP functionality | **100 %** | `v0.7.1` tagged, 7 releases, CI green at the tag, 145 tests then |
| 2 | Final capstone implementation | **27 %** | 34 verified hours ÷ 128 planned P0 hours |
| 3 | Completed & tested P0 tasks | **26 %** | 9 ÷ 35 (staged scan … dashboard verified by 243 tests) |
| 4 | Integrated/merged functionality | **0 %** of capstone | 0 of 6 capstone branches merged; PR #1 (pre-capstone) is merge-ready |
| 5 | Documentation & demo readiness | **40 %** | task docs 6/6; README/DEMO/CHANGELOG for new features 0/3; demo runbook 0/1 |
| 6 | Release readiness | **35 %** | tagging + CHANGELOG + Docker build exist; no `v1.0.0`, no automation, no publish |

### Realistic scope by remaining time

| Time | Must ship | Deliberately dropped |
|---|---|---|
| **1–2 days** | PR #1 merge; Lala push + PR + docs; Fizuli `action-test` + `baseline` input | rules, risk score, benchmark, codequality/junit |
| **3–5 days** | + Heydar risk core + gate; Lala Aliyeva 10 rules; Fizuli codequality + junit | PR comments, release workflow, GitLab template |
| **~1 week** | + Khayyam P/R/F1; GitLab template; release dry-run; sticky PR comment | offline breach DB, account breach, checksums, GitLab MR verification |

**Critical path:** `PR #1 → Lala's PR → Fizuli's Action input → docs/PR`. Everything else can run in parallel
but cannot be *integrated* until the first two links are done.

---

## 6. Second technical audit (after integration)

Checklist to run when the six branches are merged:

1. **Correctness:** demo repo 14 findings (9 active / 5 archived), gate exit 1; staged scan blocks; baseline `New: 0`.
2. **Integration:** one run combining `--baseline`, `--fail-on-risk`, `--check-breach`, `--format json,html,sarif,codequality,junit`.
3. **Tests:** total count, no skips, no network (`pytest -q`), ruff clean.
4. **Credential safety:** `assert_no_leak` everywhere; no secret/mask/hash in Code Quality, JUnit, SARIF, baseline, PR comment.
5. **Security:** CSP + loopback guard + `--no-ext-diff`; Action inputs via `env:`; no `pull_request_target`; fork PR degradation.
6. **Detection quality:** P/R/F1 from `docs/EVALUATION.md`; FP/FN list.
7. **Performance:** demo scan, staged scan, large-history run; peak memory.
8. **CI:** 3 Python versions, self-scan, Docker, action-test, release dry-run.
9. **Dashboard:** filters, empty states, keyboard, one screenshot per state.
10. **Reporting:** all formats open; SARIF `baselineState`; DefectDojo `risk_accepted`; codequality/junit schema.
11. **Docs:** README/DEMO/CHANGELOG numbers match measurements.
12. **Release:** `v1.0.0` tag, notes, wheel install in a clean venv.
13. **Maintainability:** ruff, docstrings, no dead code.
14. **Adoption:** clone → first scan < 5 minutes.

---

## 7. Innovation backlog (after P0)

| Priority | Idea | Value | Effort |
|---|---|---|---|
| P1 | Dashboard trend across scans (new / fixed / still open) | Strong visual story | 1–2 d |
| P1 | `leaklens remediate` → `git filter-repo --replace-text` file | Unique, actionable | 1 d |
| P2 | Risk breakdown in dashboard detail | Explainability | 1 d |
| P2 | Sticky PR comment (Fizuli P1) | Team workflow | 1 d |
| P3 | Offline breach DB, fork reachability, compound risk | Differentiation | 3+ d |

Do not claim superiority over gitleaks/TruffleHog until Khayyam's numbers exist.

---

## 8. Open human decisions

| # | Decision | Owner |
|---|---|---|
| 1 | Approve Fizuli's new brief and branch `feat/ci-integrations` | Team |
| 2 | Approve the P0 scope cuts in §3 (marked PROPOSED) | Lala M. (team lead) |
| 3 | Confirm the Fizuli→Lala reassignment of baseline/pre-commit was agreed | Team |
| 4 | Choose the canonical role table (hackathon vs post-swap) | Team |
| 5 | Enable branch protection + required checks | **Ali only (admin)** |
| 6 | Push / open PRs (currently blocked by instruction) | Lala M. |
| 7 | **Package distribution name**: `leaklens` is taken on PyPI **and** TestPyPI (verified 2026-12-01). Publish as a renamed distribution (e.g. `leaklens-scanner`, CLI stays `leaklens`) or drop PyPI publishing to P3 and release via GitHub Release + Docker only | Team (Fizuli proposes, Ali configures publisher) |
