# LeakLens — Current Six-Member Capstone Plan

**Status:** CURRENT PLAN — single source of truth for the capstone phase
**Approved ownership:** Lala Maharramli, Team Lead, 2026-12-01
**Historical plan:** [`ROADMAP.md`](ROADMAP.md), preserved unchanged below its historical notice
**Change record:** [`TASK_RECONCILIATION.md`](TASK_RECONCILIATION.md)

This plan separates hackathon ownership from current capstone delivery. Hackathon commits used a shared
account, so commit identity alone is not evidence of personal authorship. Current status counts only code
visible on GitHub plus reproducible tests or CI. Local, unpushed teammate work is **NOT VERIFIED**, not absent.

## 1. Final responsibility matrix

| Member | Historical hackathon responsibility | Current capstone responsibility | Active branch | Reviewer(s) |
|---|---|---|---|---|
| Lala Maharramli | Core architecture originally; README later recorded Team Lead / UX / Dashboard / Documentation | Staged scanning, pre-commit hook, baseline engine, baseline-aware reporting/dashboard | `feat/precommit-baseline` | Ali (CLI/history), Fizuli (reporting) |
| Ali Azimzada | UX/dashboard/docs originally; README later recorded Core Architect | Breach Intelligence v2, architecture and integration | `feat/breach-intel` | Heydar; Lala M. for shared model/scanner changes |
| Lala Aliyeva | Detection Rules | Detection Rules v2 and token validation | `feat/rules-v2` | Khayyam |
| Khayyam Sharbatli | Entropy, quality, tests and demo | Benchmarking and detection evaluation | `feat/benchmark` | Lala Aliyeva |
| Heydar Ibrahimov | Risk and threat intelligence | Risk scoring and risk-based policy | `feat/risk-score` (PR #12); older duplicate PR #3 remains open | Fizuli, Lala M., Ali for shared files |
| Fizuli Gasimov | Reporting and CI/CD | CI/CD Integrations v2, Code Quality/JUnit, GitLab, GitHub Action, PR reporting and release engineering | `feat/ci-integrations` | Ali and Lala M. |

The README role swap in `2c5d10e` changed the public role table but did not rewrite earlier module headers,
the final report or historical contributions. Both versions remain historical evidence. Current capstone
ownership is the table above; it does not claim authorship of hackathon commits.

## 2. Verified repository state

Verified on 2026-12-02 after `git fetch origin` and branch CI reruns:

| Area | Evidence-backed status |
|---|---|
| `main` | `f6e5cc1`; benchmark PR #10 and Rules v2 PR #11 are merged; main CI and Docker checks pass |
| Lala M. | Five engineering milestones and Milestone 5 documentation pushed; draft PR #4 is mergeable; Python 3.11–3.13, self-scan and Docker checks pass after merging current `main` |
| Ali | `feat/breach-intel` has no implementation commit beyond its base; local work may exist but is NOT VERIFIED |
| Lala A. | Rules v2, checksum validation, 47 rules and regression coverage merged through PR #11 with green CI |
| Heydar | PR #12 (`feat/risk-score`) and older PR #3 are both open; both are red and require consolidation/repair before integration |
| Khayyam | Benchmark corpus, metrics, runner and evaluation merged through PR #10 with green CI; final all-feature rerun remains |
| Fizuli | `feat/ci-integrations` contains the merged task-brief commit only; no verified v2 implementation |
| Releases | Hackathon releases `v0.2.0` through `v0.7.1` exist; no capstone release is authorized |

## 3. Member delivery plans

The individual briefs preserve the original detailed requirements, tests and manual commands. The lists below
are routing summaries, not replacements for those briefs.

### 3.1 Lala Maharramli — pre-commit and baseline

**P0 scope**

1. Staged additions only: shared diff parser, `scan --staged`, safe exit codes and masked terminal output.
2. Hook lifecycle: install/uninstall, foreign-hook protection/backups, pre-commit framework and Docker example.
3. Baseline create/update/show, strict schema, discovery/config, fingerprint+file identity and archived→active rule.
4. Gate and terminal behavior: accepted findings remain visible in reports but do not block the gate.
5. SARIF, DefectDojo, HTML and dashboard baseline state.
6. README, demo, changelog, DefectDojo note, acceptance runbook, screenshots, CI and PR review.

**Implemented:** engineering items 1–5 and item 6 documentation/acceptance runbook. **Remaining:** browser screenshots, reviews and explicit merge approval; CI is green.
**Files:** `leaklens/{baseline,hooks,scanner,models,config,cli}.py`, `leaklens/git/history.py`,
`leaklens/reporting/`, `leaklens/dashboard/`, hook examples and baseline/pre-commit tests.
**Demo:** blocked fake-secret commit → baseline `New: 0` → second fake secret `New: 1` → dashboard filters.
**Definition of Done:** the task checklist, tests, Ruff, self-scan and GitHub CI pass; screenshots/manual evidence
exist; Ali and Fizuli review; PR is ready for an explicit merge decision.

### 3.2 Ali Azimzada — Breach Intelligence v2

**P0 scope (original brief preserved)**

1. Rule-level `breach_check`, npmrc decoding and `breach_count`.
2. Privacy-safe HIBP range cache with TTL.
3. Offline `--breach-db` binary search without loading the corpus into memory.
4. Explicit opt-in account breach checks, masked email output, rate-limit/timeout handling.
5. Severity/model/reporter/dashboard/notification integration and `docs/BREACH.md`.
6. Mock-network, cache, offline, privacy, reporter and end-to-end tests.

**Implemented:** no verified v2 code.
**Files:** `leaklens/intel/`, detector rule metadata, models/scanner/masking/severity, reporters and tests.
**Dependencies:** consume the merged baseline-aware model; coordinate risk fields with Heydar.
**Demo:** HIBP k-anonymity, cache hit, offline lookup and opt-in account check without exposing email/secret.
**Definition of Done:** full original checklist, docs, self-scan, green CI and Heydar review.

### 3.3 Lala Aliyeva — Detection Rules v2

**P0 scope (original brief preserved)**

1. At least ten documented provider rules with efficient keywords.
2. Runtime fake generators and remediation guides for every new provider.
3. Positive and negative regression tests per rule.
4. GitHub/npm checksum or token validation described in the original brief.
5. RULES/README/CHANGELOG updates and false-positive review.

**Implemented and merged:** provider rules, runtime fake coverage, checksum validation, documentation and regression tests through PR #11. A final integrated false-positive review remains part of release acceptance.
**Files:** `rules.yaml`, `regex.py`, optional `checksums.py`, `fakes.py`, guides and rule tests.
**Dependencies:** none to start; coordinate final rule ids with Khayyam before benchmark acceptance.
**Demo:** valid runtime fakes match; invalid/checksum-broken values do not.
**Definition of Done:** official format sources, all rule tests, Ruff/self-scan, benchmark compatibility and PR review.

### 3.4 Khayyam Sharbatli — benchmark and evaluation

**P0 scope (original brief preserved)**

1. Deterministic synthetic repositories and ground truth.
2. Unified runner/normalizers for LeakLens, gitleaks and TruffleHog with pinned versions.
3. Precision, recall, F1, TP/FP/FN, exposure recall and performance metrics.
4. Regression tests that do not require Docker/network.
5. Final merged-product run and `docs/EVALUATION.md`, including limitations and reproducibility.

**Implemented and merged:** deterministic corpus, metrics, runner, tests and evaluation documentation through PR #10. The final merged-product benchmark rerun remains pending until all capstone features are integrated.
**Files:** top-level `benchmark/`, benchmark tests and `docs/EVALUATION.md`.
**Dependencies:** run last after rules/risk/breach/CI integration; never persist raw competitor output.
**Demo:** one corpus, three tools, normalized results and P/R/F1 without displaying secrets.
**Definition of Done:** reproducible pinned run, reviewed ground truth, tests/CI green, evaluation doc and final rerun.

### 3.5 Heydar Ibrahimov — risk scoring

**P0 scope (original brief preserved)**

1. Explainable 0–100 formula and monotonic/property tests.
2. Model/scanner/rescore/sorting and repository risk summary.
3. `--fail-on-risk` plus config and combined policy semantics.
4. Terminal, HTML, dashboard, SARIF, DefectDojo and notification integration.
5. Stable DefectDojo identity, README/CHANGELOG and `docs/RISK.md` with examples.

**Implemented candidate:** substantial work exists in PRs #3/#12. **Not accepted:** CI is red, the PRs overlap
and their scope/history require consolidation and review.
**Files:** `leaklens/scoring/risk.py`, shared models/scanner/config/CLI/policy/reporters/dashboard and tests.
**Dependencies:** update onto the baseline-aware model and resolve shared-file conflicts without dropping fields.
**Demo:** score breakdown for contrasting findings and risk thresholds 90/101.
**Definition of Done:** focused PR, full green CI, stable identities, docs/self-scan and all three reviewers.

### 3.6 Fizuli Gasimov — CI/CD Integrations v2

**P0 scope (original brief preserved)**

1. GitLab Code Quality and JUnit reporters with strict no-secret/no-secret-hash output.
2. Reusable GitLab template with `spec:inputs` and report artifacts.
3. Sticky GitHub PR comment with safe fork behavior and no `pull_request_target` execution.
4. Action integration test that exercises the finding/exit-1 path.
5. Tag-gated release workflow plus `workflow_dispatch` dry-run, wheel smoke test and release documentation.
6. `docs/CI.md`, `docs/RELEASE.md`, README/CHANGELOG and real/manual evidence where accounts are required.

**P1 explicitly optional in the original brief:** GitLab Secret Detection format.
**Implemented:** original hackathon reporting/Action infrastructure exists; no verified v2 implementation.
**Files:** new reporters/tests, `action.yml`, workflows, GitLab/Jenkins examples and CI/release docs.
**Dependencies:** integrate after baseline and risk; the `leaklens` distribution name is unavailable on PyPI/TestPyPI.
**Demo:** Code Quality/JUnit artifacts, action failure-path test, sticky comment and release dry-run.
**Definition of Done:** original checklist, security tests, CI/self-scan, docs, Ali/Lala review; no publication required.

## 4. Decisions still requiring approval

These are not applied as scope changes:

| Decision | Exact proposed change | Reason |
|---|---|---|
| Deadline cuts | Move Ali offline/account checks, Lala A. checksum, Khayyam three-tool comparison, Heydar extra reporters and Fizuli PR/release work out of P0 | Reduce deadline risk; would materially reduce original briefs |
| Action baseline input | Fizuli adds `baseline` to `action.yml`; no `staged` input | Makes Lala’s baseline usable in CI; staged indexes do not exist in normal CI checkout |
| Action risk input | Heydar owns `--fail-on-risk`; Fizuli only wires the Action input | Avoids two owners editing `action.yml` behavior independently |
| Public role table | Keep the post-swap README roles or restore the pre-swap module-oriented roles | Historical sources disagree; current capstone ownership is already settled separately |
| Distribution name | Rename package distribution or skip PyPI/TestPyPI | `leaklens` is occupied on both registries; CLI name can remain `leaklens` |

## 5. Dependencies, conflicts and safe merge order

Shared-file conflict map:

| Shared area | Owners touching it | Integration rule |
|---|---|---|
| `models.py`, `scanner.py`, `config.py`, `cli.py` | Lala M., Heydar, Ali | Preserve baseline, risk and breach fields; combine config validators and flags |
| `reporting/`, policy, HTML | Lala M., Heydar, Ali, Fizuli | Fizuli reviews; identities must not change when state/score changes |
| `dashboard/` | Lala M., Heydar, Ali | Lala reviews UI/API composition and backward compatibility |
| `rules.yaml`, `fakes.py`, guides | Lala A., Ali, Khayyam | Lala A. owns rule format; benchmark consumes stable ids |
| `action.yml`, workflows | Fizuli, with feature inputs from Lala/Heydar | Fizuli owns wiring; feature owners own CLI semantics |
| README/CHANGELOG | Everyone | Append scoped sections; never replace another member’s entry |

Recommended non-destructive order:

1. PR #4 `feat/precommit-baseline` — complete docs/CI/review, then explicit merge approval.
2. `feat/rules-v2` — detector-focused and needed by final evaluation.
3. PR #3 / clean risk branch — synchronize after baseline and make CI green.
4. `feat/breach-intel` — integrate model/risk/reporting after risk interfaces settle.
5. `feat/ci-integrations` — consume baseline/risk/breach fields and test the final CLI surface.
6. `feat/benchmark` — rerun and document the fully integrated product last.

Each merge requires: full pytest, Ruff, self-scan, demo scan, relevant manual evidence and reviewer approval.
No PR is merged by automation or by this plan; the team lead gives explicit approval.

## 6. Progress model

Progress uses **39 functional acceptance groups**, not commits or lines of code:

- Lala M. 12 groups; Ali 6; Lala A. 5; Khayyam 5; Heydar 5; Fizuli 6.
- “Verified complete” requires visible code plus passing relevant tests.
- “Implemented candidate” means code exists remotely but CI/review is incomplete.
- “Integrated” requires merge into `main`.

Current snapshot after local PR #4 verification:

| Metric | Result | Calculation / evidence |
|---|---:|---|
| Hackathon MVP | **100%** | v0.7.1 released with its documented MVP suite |
| Capstone P0 verified | **49%** | 19/39 groups: Lala 10, Rules v2 5, benchmark 4; the benchmark final integrated rerun is still pending |
| Capstone candidate implementation | **62%** | 24/39: verified groups plus five risk-scoring candidate groups; red/duplicate risk PRs are not acceptance credit |
| Capstone integrated | **23%** | 9/39 groups merged: Rules v2 5 and benchmark 4; Lala's verified branch remains unmerged |
| Team-plan documentation | **ready** | central plan, reconciliation and six team briefs aligned; scope proposals remain explicit |
| CI readiness | **partial** | `main`, PR #4 and PR #5 branch reruns pass Python 3.11–3.13 and self-scan; PR #4 Docker passes. Risk PRs #3/#12 remain red; SARIF upload emits a non-blocking integration-permission annotation |
| Demo readiness | **local pass** | synthetic hook/baseline runbook passed; browser screenshots remain manual |
| Release readiness | **not ready** | features unmerged, release workflow absent, distribution-name decision open |

Update these figures only when acceptance groups meet their evidence rule.

## 7. Team handover dashboard

| Member | Completed | Remaining | Current blocker | Immediate next task |
|---|---|---|---|---|
| Lala Maharramli | Five engineering milestones, Milestone 5 docs, local acceptance, full green branch CI and Docker | Screenshots, reviews and explicit merge approval | No code/CI blocker; PR #4 remains draft pending evidence/review | Capture screenshots and obtain Ali/Fizuli reviews |
| Ali Azimzada | Hackathon/core integration history; current brief prepared | Full Breach Intelligence v2 | No verified feature commit; shared model dependency | Synchronize branch and implement rule flag/count + tests first |
| Lala Aliyeva | Rules v2, checksum validation, provider coverage, tests and docs merged in PR #11 | Final integrated false-positive review | No current implementation blocker | Review final integrated benchmark/rule results before release |
| Khayyam Sharbatli | Benchmark corpus, metrics, runner, tests and evaluation merged in PR #10 | Final rerun against the fully integrated product | Remaining feature branches are not merged | Preserve the merged benchmark and schedule the final measurement last |
| Heydar Ibrahimov | Risk implementation candidate in PRs #3/#12 | Consolidate duplicate PRs, repair CI/scope, sync shared files, review/docs | Both risk PRs are red and overlap | Choose the canonical PR with the team lead, update from main, fix tests/Ruff and rerun all checks |
| Fizuli Gasimov | Hackathon reporting/CI foundation; v2 brief | Full v2 implementation and SARIF warning cleanup | Final feature interfaces are still settling; SARIF upload emits a permission annotation; package name later | Add required safe permissions/Action upgrade in a focused CI change, then implement Code Quality/JUnit reporters |

## 8. Final quality gates and future backlog

Before final submission audit:

- no raw secret, masked secret or forbidden secret hash in new public CI formats;
- no duplicated model/config fields or gate logic;
- JSON report remains backward compatible;
- DefectDojo dedup identities remain stable;
- branch tips, baseline and risk semantics compose correctly;
- Python 3.11–3.13, Ruff, self-scan, Docker smoke and demo pass;
- self-scan and Docker validate the intended PR/main ref without silently importing unrelated open-branch history;
- SARIF upload permissions are correct for trusted events and fail safely on forks;
- installation commands point to this repository, not the unrelated PyPI package;
- release workflow cannot publish from `workflow_dispatch` or untrusted pull requests;
- final report, presentation and evaluation use measured claims only.

After P0 integration, run the second audit recorded in the handover. Only then consider trend dashboards,
automated history remediation, offline breach datasets, fork reachability, compound risk, SBOM/provenance or
other innovation work.
