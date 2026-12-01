# Task Document Reconciliation — 2026-12-01

**Author:** Lala Maharramli (Team Lead) · **Scope:** documentation and ownership reconciliation.
The original 2026-12-01 audit below is preserved as a decision record. A later team-lead instruction on the
same date confirmed the six-member ownership table; it did **not** approve the proposed scope cuts or new
Action inputs. Current status and delivery rules are in `docs/CAPSTONE_FINAL_PLAN.md`.

**Why this file exists:** the six task briefs were written at different times and some have drifted from the
code. This file records, per member, exactly what was **kept**, what was **cleaned up**, and what is
**proposed but not applied**.

Legend: **UNCHANGED** · **CLEANED UP** (non-substantive) · **PROPOSED** (needs approval, not applied) ·
**APPROVED** (explicitly authorised in the 2026-12-01 instruction) · **REMAINING WORK**.

---

## 1. Global changes (all briefs)

| Change | Type | Detail |
|---|---|---|
| Added a “VƏZİYYƏT (2026-12-01)” block to the five existing briefs | **CLEANED UP** | States the verified remote-branch status, the reviewer, the dependency, and links to the final plan. No requirement was edited. |
| `docs/tasks/README.md` index | **CLEANED UP** | “5 tapşırığa” → “6 tapşırığa (altıncısı təklifdir)”, added Fizuli's row and a status column. The five existing rows are unchanged. |
| `docs/tasks/fizuli-gasimov.md` | **PROPOSED** (new file) | New sixth brief, built from the supplied DOCX/Markdown. Marked PROPOSED pending team confirmation. |
| `docs/CAPSTONE_FINAL_PLAN.md` | **PROPOSED** (new file) | Central plan, priorities, dependencies, progress dashboard. |
| `docs/ROADMAP.md` header banner | **CLEANED UP** | Adds a “historical plan” notice + links. **No roadmap item, owner or reviewer text was altered.** |
| `docs/TASK_RECONCILIATION.md` | new | This file. |

---

## 2. Lala Maharramli — `docs/tasks/lala-maharramli.md`

**UNCHANGED** — the complete original assignment (staged scan, hook install/uninstall, `.pre-commit-hooks.yaml`,
Docker example, baseline create/update, `--baseline` in `scan`, `.leaklens.yml` key, matching rules,
archived→active edge case, HTML/dashboard/SARIF/DefectDojo integration, docs and tests) is preserved verbatim.

**CLEANED UP** — status block only: 6 local commits (`316964f`, `c639a92`, `f511f5a`, `b7a575e`, `4c839f6`,
`3962ebd`), 243 tests green, branch not pushed, remaining work = Milestone 5 docs + PR + screenshots.
Reviewers: Ali Azimzada (`cli.py`, `git/history.py`) and Fizuli Gasimov (`reporting/`).

**APPROVED** — the 2026-12-01 instruction confirms this implementation stays attributed to Lala Maharramli.

**REMAINING WORK** — README/`docs/DEMO.md`/CHANGELOG, push + PR, screenshots, second-audit fixes.

**No scope or ownership changes were made. Only documentation cleanup and verified status updates were applied.**

---

## 3. Ali Azimzada — `docs/tasks/ali-azimzada.md`

**UNCHANGED** — all six original sections (per-rule `breach_check`, npmrc base64, `breach_count`, disk cache,
offline `--breach-db`, account breach, severity/reporters, `docs/BREACH.md`) remain as written.

**CLEANED UP** — status block: remote branch has no commits (`cb4ec19`); reviewer Heydar (owner of `intel/`);
dependency on the merged `models.py`.

**PROPOSED (not applied)**

| Member | Original requirement | Proposed change | Reason | Impact | Recommendation |
|---|---|---|---|---|---|
| Ali | Full breach v2 incl. offline 30–40 GB `--breach-db` and account-breach lookups | P0 = `breach_count` + per-rule flag + HIBP cache; offline DB and account breach → P1/P2 | Deadline: offline DB needs a downloaded corpus and binary search; account breach needs network + privacy review | Same deliverable set, later milestones | Approve the P0 cut only; keep the rest documented |

**REMAINING WORK** — P0: A1 merge PR #1, A2 review `feat/precommit-baseline`, A3 breach-lite, A4 cache.

---

## 4. Heydar Ibrahimov — `docs/tasks/heydar-ibrahimov.md`

**UNCHANGED** — formula, properties, model fields, gate, reporters, `docs/RISK.md` all preserved.

**CLEANED UP** — status block: no commits on the branch; reviewers Fizuli (`reporting/`) + Lala M. (dashboard);
dependency on the merged `models.py`/`cli.py`.

**PROPOSED (not applied)**

| Member | Original requirement | Proposed change | Reason | Impact | Recommendation |
|---|---|---|---|---|---|
| Heydar | Risk in terminal, HTML, dashboard, SARIF, DefectDojo, notify, `action.yml` | P0 = engine + model + gate + terminal + `docs/RISK.md`; other reporters → P1 | Each extra reporter is a merge conflict with Fizuli's and Lala's open work | Fewer conflicts, same demo value | Approve; keep the rest as P1 |
| Heydar ↔ Fizuli | Heydar's brief assigns `action.yml` | Heydar writes `--fail-on-risk`; **Fizuli** wires the Action input | Avoid two people editing `action.yml` | Clear split | **APPROVED** by the 2026-12-01 instruction |

**REMAINING WORK** — H1–H5 as listed in the plan.

---

## 5. Lala Aliyeva — `docs/tasks/lala-aliyeva.md`

**UNCHANGED** — the 10-rule minimum, provider table, fakes rules, guides, test rules, demo note are preserved.

**CLEANED UP** — status block: no commits on the branch; reviewer Khayyam; no dependency (can start now).

**PROPOSED (not applied)**

| Member | Original requirement | Proposed change | Reason | Impact | Recommendation |
|---|---|---|---|---|---|
| Lala Aliyeva | Rules **and** CRC32/base62 checksum validation in P0 | Rules in P0; checksums → P1 | Checksums require changing the existing GitHub/npm fakes and would shift demo counts (14 → ?) used by three test modules | Rules alone are a complete, testable deliverable | Approve; checksums stay in the brief |

**REMAINING WORK** — LA1–LA4.

---

## 6. Khayyam Sharbatli — `docs/tasks/khayyam-sharbatli.md`

**UNCHANGED** — corpus list, runner, metrics, `docs/EVALUATION.md`, regression tests preserved.

**CLEANED UP** — status block: no commits; reviewer Lala Aliyeva; branch merges last; no dependency.

**PROPOSED (not applied)**

| Member | Original requirement | Proposed change | Reason | Impact | Recommendation |
|---|---|---|---|---|---|
| Khayyam | Three-tool comparison (LeakLens + gitleaks + TruffleHog) in P0 | Own-corpus P/R/F1 in P0; three-tool comparison → P1 | Docker pulls + version pinning are the slowest part and the least certain before a deadline | Numbers for the defence still exist (own ground truth) | Approve; comparison stays in the brief as P1 |

**REMAINING WORK** — K1–K4.

---

## 7. Fizuli Gasimov — `docs/tasks/fizuli-gasimov.md` (new)

**PROPOSED** — the whole brief is new. It is built from the supplied
`Fizuli Gasimov - CI-CD inteqrasiyasi v2.docx` and `fizuli-gasimov.md`, which are **substantively identical**
(0 Markdown-only segments; the only DOCX-only text is the title and the two fenced code blocks, which the
comparison strips).

**PRESERVED FROM THE SUPPLIED DOCUMENT** — Code Quality format, JUnit semantics, GitLab template with
`spec:inputs`, sticky PR comment with hidden marker, fork-PR degradation, release workflow with TestPyPI
trusted publishing, docs/CI.md + docs/RELEASE.md, reviewer role for `reporting/`, all tests and the checklist.

**ADDED (authorised by the 2026-12-01 instruction)**

| Addition | Why |
|---|---|
| `action.yml` **`baseline`** input wired to `leaklens scan --baseline`, with `New/Baselined` in the output | The new capability must reach CI; the instruction makes it essential scope |
| Explicit decision **not** to add a `staged` input | A CI checkout has no staged index; `--staged` belongs to local hooks. A CI test of the hook is added instead |
| `action-test` job also proves the hook blocks a commit and a baseline turns the gate green | The Action was never tested on the "found → exit 1" path |
| JUnit must reuse `evaluate_gate` with `result.settings["fail_on"]` / `["min_confidence"]` | Avoids duplicating gate logic and avoids changing `write_reports`' signature |
| `baselined` excluded from Code Quality, `<skipped>` in JUnit | Accepted risk must not reappear as a new MR widget finding |
| Security notes on `pull_request_target`, tag-only publishing, fork 403 | The supplied text already warns; made explicit |
| P0/P1/P2/P3 split | ~2 weeks of work cannot ship before the deadline |

**NOT CHANGED** — no requirement was removed; every original bullet is still present in the brief.

**CLEANED UP** — the supplied text is preserved; four verified corrections were added (facts only, no scope change):

| Correction | Evidence |
|---|---|
| `notify.py` does **not** read `GITHUB_EVENT_PATH`; PR-number parsing must be written from scratch | `notify.py:118-120` uses only `GITHUB_RUN_ID`, `GITHUB_REPOSITORY`, `GITHUB_SERVER_URL` |
| The `leaklens` name is **taken on both PyPI and TestPyPI**, so a Trusted-Publisher pending publisher cannot be created under that name | `pypi.org/pypi/leaklens` (v1.3.0, unrelated ML tool) and `test.pypi.org/pypi/leaklens` (v0.1.0, unrelated tool), probed 2026-12-01 |
| `build` and `twine` are not in `[dev]` extras; the release workflow must install them | `pyproject.toml` `[project.optional-dependencies]` |
| Day 13 (release) is **jointly** Lala Maharramli + Fizuli in the roadmap, not Fizuli alone | `docs/ROADMAP.md:77` |

A claim-by-claim verification table (“Sənədin iddiaları kodla yoxlanıldı”) was added to the brief; eight of the
nine other claims were confirmed correct, including the central one — `action.yml` has never been exercised on
the “finding → exit 1” path (`self-scan` runs `uses: ./` against this repository's own clean history).

**REMAINING WORK** — F1–F6.

---

## 8. Summary of substantive proposals awaiting approval

| # | Item | Effect if approved | Effect if rejected |
|---|---|---|---|
| P1 | Fizuli's new sixth assignment + `feat/ci-integrations` | **APPROVED 2026-12-01**: team has a six-member plan | — |
| P2 | P0 scope cuts for Ali, Heydar, Lala Aliyeva, Khayyam | Everyone has a shippable slice | Briefs stay as written; completion risk rises |
| P3 | `baseline` input in the Action | CI can use the baseline | Fizuli's Action work has no new capability |
| P4 | No `staged` Action input | One less API surface | — |
| P5 | `fail-on-risk` split (Heydar logic / Fizuli wiring) | No `action.yml` conflict | Two members edit one file |

**Ownership and history are untouched:** no `Author/Owner:` header, no contributor attribution, no roadmap
owner line and no historical section was rewritten.

---

## 9. Final alignment update — 2026-12-01

**APPROVED:** current ownership is Lala M. (pre-commit/baseline), Ali (breach v2 + integration),
Lala A. (rules v2), Khayyam (benchmark/evaluation), Heydar (risk scoring/policy), Fizuli (CI/CD v2).

**CLEANUP ONLY — NO SCOPE CHANGE:** branch/status blocks, reviewers, dependencies, Definition of Done,
individual demos and the active Heydar branch name were refreshed from GitHub. The original detailed
requirements remain in every brief.

**STILL PROPOSED, NOT APPLIED:** deadline scope cuts, Fizuli's additional `baseline` Action input,
the Heydar/Fizuli `fail-on-risk` Action split, and any distribution/package rename.

**HISTORICAL DIFFERENCE RETAINED:** `v0.7.1` README/module history records Lala M. as Core Architect and
Ali as UX/dashboard/docs; commit `2c5d10e` swaps those public README roles. Current capstone ownership is
separate and does not rewrite historical authorship.

**PR #4 CONFLICT RESOLUTION:** `docs/tasks/README.md` and `docs/tasks/fizuli-gasimov.md` were resolved by
keeping `main`'s six-person assignment and the feature branch's verified clarifications. Unapproved additions
are labeled as proposals. No other member's implementation was changed.
