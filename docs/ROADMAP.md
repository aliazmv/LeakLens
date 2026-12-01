# LeakLens Roadmap: 2-Week Final Capstone Plan

> **HISTORICAL PLAN — preserved unchanged (agreed 2026-11-21).**
> Current six-member plan and progress: [`CAPSTONE_FINAL_PLAN.md`](CAPSTONE_FINAL_PLAN.md).
> Documentation change log: [`TASK_RECONCILIATION.md`](TASK_RECONCILIATION.md).
> Two items were later assigned elsewhere in the current capstone plan (Day 6 **Baseline mode** and
> **Pre-commit hook**: Fizuli Gasimov → Lala Maharramli). The team lead confirmed the current six-member
> ownership on 2026-12-01. The owner names below remain unchanged because this file is historical evidence.
> Day 1 “branch protection” cannot be performed by a write-level collaborator; only the repository admin
> (`aliazmv`) can enable it.

*Owner: Lala Maharramli (Team Lead). Plan agreed after the 24-hour hackathon. Each task has exactly one owner; reviewers are listed in brackets.*

**Starting point (end of hackathon):** the MVP is complete. First working versions of
every final-phase module also exist: multi-repo engine, HIBP/OSV/verify, GitHub Action,
dashboard. The 2 weeks therefore go to **hardening, evaluation on real data, and
extension**, not to building from scratch.

Legend: [x] done during hackathon · [ ] planned

## Week 1: Hardening and evaluation

### Day 1 (Mon): Baseline and test corpus
- [ ] Freeze the release tag (v0.5.0 published); set up branch protection plus the LeakLens self-scan as a required check. **Lala Maharramli** [Fizuli]
- [ ] Build an evaluation corpus: 10 public repositories (various languages/sizes) + the demo repo + 3 synthetic repos with known ground truth. **Khayyam Sharbatli** [Heydar]
- [ ] Define metrics: precision, recall, findings/1k commits, scan time, peak RSS. **Khayyam Sharbatli**

### Day 2 (Tue): Detection quality I
- [ ] Run LeakLens, gitleaks and trufflehog (no verification) on the corpus; diff the results. **Lala Aliyeva** [Khayyam]
- [ ] Triage every disagreement as TP/FP/FN and record it in `docs/eval/triage.csv`. **Lala Aliyeva**
- [ ] Add rules for the top missed providers (candidates: Mailgun, Heroku, Datadog, Shopify, Doppler, HashiCorp Vault tokens). **Lala Aliyeva**

### Day 3 (Wed): Detection quality II
- [ ] Tune entropy thresholds per charset from the triage data; add word-list based rejection for English-like tokens. **Khayyam Sharbatli** [Lala A.]
- [ ] Add checksum validation for GitHub tokens (CRC32) and npm tokens to raise confidence. **Lala Aliyeva**
- [ ] Regression tests for every FP found on Day 2. **Khayyam Sharbatli**

### Day 4 (Thu): Performance
- [ ] Benchmark on large histories (e.g. 50k+ commits); profile with `py-spy`. **Lala Maharramli**
- [ ] Optimize: combined keyword automaton (single pass over the line), multiprocessing of file diffs, skip vendored and generated files by heuristics. **Lala Maharramli** [Khayyam]
- [x] Streaming parser with bounded memory (hackathon).

### Day 5 (Fri): Exposure and risk model v2
- [x] Exposure across **all branch tips**, not only HEAD ("active on release/1.x"). **Heydar Ibrahimov** [Lala M.]
- [ ] Impact radius: add "reachable from public tags/releases" and "present in forks" (via GitHub API, opt-in). **Heydar Ibrahimov**
- [ ] Risk score 0-100 combining severity, exposure, age, confidence and breach/live signals; document the formula. **Heydar Ibrahimov**
- [ ] **Mid-point review and demo to the instructor.** All (presenter: Lala Maharramli)

## Week 2: Integration, UX and delivery

### Day 6 (Mon): CI/CD
- [x] Reusable composite GitHub Action, SARIF upload, job summary (hackathon).
- [ ] Baseline mode: `--baseline reports/main.json` fails only on **new** findings (PR-friendly). **Fizuli Gasimov** [Lala M.]
- [ ] Pre-commit hook (`.pre-commit-hooks.yaml`) scanning staged changes only. **Fizuli Gasimov**
- [ ] GitLab CI template. **Fizuli Gasimov**

### Day 7 (Tue): Threat intelligence
- [x] HIBP k-anonymity, OSV batch, GitHub/Slack/Stripe verifiers (hackathon).
- [ ] Persistent on-disk cache for HIBP ranges and OSV results with TTL. **Heydar Ibrahimov**
- [ ] Verifiers for AWS (STS `GetCallerIdentity`), OpenAI, SendGrid, GitLab; rate limiting. **Heydar Ibrahimov** [Lala A.]
- [ ] Link OSV advisories to secrets in the same service directory ("compound risk"). **Heydar Ibrahimov**

### Day 8 (Wed): Dashboard v2
- [x] Overview cards, severity-by-exposure, category chart, repo table, findings filters, remediation panel (hackathon).
- [ ] Trend view across multiple scans of the same repo (new / fixed / still open). **Ali Azimzada** [Fizuli]
- [ ] Finding triage states (open / accepted risk / false positive) persisted to a local JSON store and exported as allowlist entries. **Ali Azimzada**
- [ ] Accessibility pass (keyboard navigation, contrast in both themes, table view of charts). **Ali Azimzada**

### Day 9 (Thu): Remediation automation
- [ ] `leaklens remediate <finding-id>` prints a ready-to-run `git filter-repo --replace-text` file (masked preview, values never echoed). **Ali Azimzada** [Heydar]
- [ ] Expand `guides.yaml` for every new rule; add provider console deep links. **Ali Azimzada**
- [ ] Security review of the whole codebase (threat model, secret handling, dashboard). **Lala Maharramli** + **Heydar Ibrahimov**

### Day 10 (Fri): Evaluation write-up
- [ ] Final evaluation run; produce precision/recall/performance tables and charts. **Khayyam Sharbatli**
- [ ] Write final report sections 5 (Testing & evaluation) and 7 (Limitations). **Khayyam Sharbatli** + **Ali Azimzada**

### Day 11 (Sat): Documentation
- [ ] Complete `docs/final-report.md`; export the PDF. **Ali Azimzada** [all]
- [ ] Update README, RULES, ARCHITECTURE; record a 3-minute demo video. **Ali Azimzada** + **Lala Aliyeva**

### Day 12 (Sun): Buffer
- [ ] Bug fixes from the review; ruff/pytest green on 3.11-3.13. **All**

### Day 13 (Mon): Release
- [ ] Tag v1.0.0, publish the GitHub Action release notes, publish to TestPyPI. **Lala Maharramli** + **Fizuli Gasimov**

### Day 14 (Tue): Final presentation
- [ ] Final slides (update `docs/phase1-presentation.md` into a final deck), rehearsal x2. **Ali Azimzada** (deck), **Lala Maharramli** (presenter)
- [ ] Submit PDFs: final report + presentation. **Ali Azimzada**

## Risks and mitigations

| Risk | Mitigation | Owner |
|---|---|---|
| False-positive rate on real repos too high | Triage-driven tuning (Days 2-3), confidence-based gate (`--min-confidence`) | Lala Aliyeva |
| Large repos too slow | Day 4 profiling; `--since` and `--max-commits` already available | Lala Maharramli |
| API rate limits (HIBP/OSV/GitHub) | Caching, circuit breaker, opt-in only | Heydar Ibrahimov |
| Accidentally committing a real secret in tests | Runtime fakes + self-scan CI gate + push protection | Khayyam Sharbatli |
| Scope creep | Team lead triages new ideas into "after v1.0" | Lala Maharramli |
