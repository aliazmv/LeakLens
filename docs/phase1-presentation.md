---
marp: true
theme: default
paginate: true
size: 16:9
title: "LeakLens: Git-History Secret Detection and Exposure Prioritization for DevSecOps"
author: LeakLens Team
style: |
  section { font-size: 24px; }
  h1 { color: #3b5bdb; }
  h2 { color: #3b5bdb; }
  table { font-size: 19px; }
  pre { font-size: 15px; }
  .small { font-size: 18px; color: #555; }
---

<!-- _paginate: false -->

# LeakLens
## Git-History Secret Detection and Exposure Prioritization for DevSecOps

Theme: **Detecting Secrets and Leaked Credentials in Code and Repositories**

Phase 1: 24-hour hackathon prototype

Lala Maharramli · Lala Aliyeva · Khayyam Sharbatli · Heydar Ibrahimov · Fizuli Gasimov · Ali Azimzada

---

<!-- Rubric 1 -->
# 1. The problem: secrets leak into Git, and Git never forgets

- Developers hardcode API keys, tokens, passwords and private keys "just for a test".
- **Deleting the file does not delete the secret.** Every commit stays in history, in
  every clone and in every fork.
- Large-scale study of GitHub (Meli et al., NDSS 2019): secret leakage affects **over
  100,000 repositories**, and **thousands of new unique secrets leak every day**.
- GitGuardian *State of Secrets Sprawl 2024*: **12.8 million** new secrets detected in
  public GitHub commits during 2023.

**Why it matters for cybersecurity:** a leaked credential skips every perimeter control.
The attacker simply *logs in*.

---

# 1. Real incidents

| Incident | What leaked | Consequence |
|---|---|---|
| **Uber (2016)** | AWS credentials found in a private GitHub repository | Data of 57 M riders and drivers stolen; FTC settlement |
| **Toyota (2022)** | Access key to a customer-data server in a public GitHub repo for ~5 years | ~296,000 customer email addresses exposed |
| **Codecov (2021)** | A credential extracted from a Docker image build process | Bash Uploader tampered with; CI secrets of customers exfiltrated |

**Lesson:** the danger window starts at the *first push* and does not close until the
credential is rotated. Cleaning up the code alone does not help.

---

# 1. Why *history* is the blind spot

```text
commit a1  + STRIPE_KEY=sk_live_****      <- leaked here
commit b2  - STRIPE_KEY=sk_live_****      <- "fixed"; HEAD looks clean
commit c3    ...                          <- scanners of HEAD: 0 findings
```

- Working-tree scanners and code review only see **HEAD**.
- Attackers run `git log -p` on every public repo; automated bots find keys within minutes.
- Teams need two answers: **what was ever leaked?** and **what is exploitable right now?**

---

<!-- Rubric 2 -->
# 2. Proposed solution: LeakLens

A DevSecOps scanner that:

1. **Scans the entire Git history** (all branches, tags, unmerged work) with
   **34 regex rules + Shannon entropy**.
2. **Classifies** every finding: severity, confidence, impact, remediation.
3. **Prioritizes by exposure**: **ACTIVE** (still in HEAD) vs **ARCHIVED** (history
   only), plus impact radius (commits, authors, days exposed).
4. **Cross-checks** passwords against public breach data (HIBP, k-anonymity) and
   dependencies against OSV.dev.
5. **Gates CI/CD**: fails the pipeline on severity ≥ threshold and uploads SARIF to
   GitHub code scanning.

**Purpose:** turn "you have 400 secrets" into "rotate these 6 first, here is how".

---

<!-- Rubric 3 -->
# 3. Conceptual design: architecture

```text
 path / URL / repos.txt
        |
  git log --all -p --unified=0   (streamed, constant memory)
        |  added lines per (commit, file)
  +-----v---------------------------------------------+
  | Detection pipeline                                 |
  |  regex rules (keyword prefilter, PEM reassembly)   |
  |  entropy detector (base64 / hex, length-aware)     |
  |  filters: placeholders, code refs, test paths,     |
  |           allowlist, # leaklens:ignore             |
  +-----+----------------------------------------------+
        |  dedup by fingerprint+file, first/last seen
  HEAD tree index (git cat-file --batch) -> ACTIVE / ARCHIVED
        |
  severity + impact radius + remediation  ->  opt-in: HIBP, OSV, verify
        |
  JSON | HTML | SARIF | terminal | dashboard   ->  policy gate (exit 0/1/2)
```

---

# 3. System approach: key design choices

| Concern | Approach |
|---|---|
| Completeness | `--all` refs, added lines only (every secret enters through an added line) |
| Scale | Streaming parser, keyword prefilter, one `cat-file --batch` for HEAD |
| Precision | Provider prefixes + lengths, overlap resolution by priority, 8 filter layers |
| Prioritization | base severity, +1 if active, archived ≥ medium, breached/live = critical |
| Safety | Never store/print full secrets: `ghp_****P4` + SHA-256 fingerprint |
| Privacy | Network opt-in; HIBP sends only 5 hex chars of SHA-1 (k-anonymity) |
| Integration | Exit codes, SARIF 2.1.0, reusable GitHub Action |

---

<!-- Rubric 4 -->
# 4. Prototype / proof of concept: demo steps

```bash
bash scripts/make_demo_repo.sh ./demo-repo       # 16 commits, 14 planted FAKE secrets
leaklens scan ./demo-repo --format json,html,sarif --out reports/
leaklens dashboard --reports reports/
```

Demo repo story: AWS keys hardcoded (stay), `.env` committed then deleted,
deploy key added then removed, Google key moved to env, a Stripe key only on an
**unmerged branch**, a JWT in a test fixture, a random signing key, plus
**placeholders and a `leaklens:ignore` line that must not be flagged**.

---

# 4. Expected output

```text
| demo-repo  (git-history, 16 commits, 55 added lines, 0.1s)
| Findings: 14   critical: 6   high: 6   medium: 2   low: 0
| Active (in HEAD): 8   Archived (history only): 6
 CRITICAL  aws-secret-access-key   app/settings.py:2    active    OAYG****9D
 CRITICAL  stripe-live-secret-key  .env:2               archived  sk_l****gC
 CRITICAL  stripe-live-secret-key  app/payments.py:1    archived  sk_l****af  <- branch only
 HIGH      github-pat              .env:1               archived  ghp_****P4
 HIGH      private-key             deploy/id_ed25519:1  archived  a5kz****6J
 MEDIUM    generic-high-entropy    app/signing.py:1     active    uT5D****is  <- entropy
Policy gate FAILED: 12 finding(s) at or above 'high'.        (exit code 1)
```

Filtered and reported for transparency: 6 placeholders, 3 code references, 1 inline ignore.
Reports: self-contained HTML (filters, impact, remediation), JSON, SARIF.

---

<!-- Rubric 5 -->
# 5. Initial assessment: feasibility

| Evidence | Result |
|---|---|
| Demo repo detection | **14 / 14** planted secrets found, **0** false positives |
| Exposure labels | **8 active / 6 archived**, all correct (end-to-end test) |
| Secret hygiene | Automated test: no full secret in any report or CLI output |
| Test suite | ~100 pytest tests (unit, integration with real git, E2E, offline API mocks) |
| Speed | 16 commits in ~0.1 s; streaming design keeps memory flat |
| Tooling | Pure Python + git; installs with `pip install -e .`; runs on Linux/macOS/Windows |

**Feasible:** the 24 h MVP is complete and demoable. Final-phase modules already have
working first versions.

---

# 5. Potential impact

- **Developers:** catch leaks before merge (CI gate) and get exact rotation steps.
- **Security teams:** a ranked queue. Active, breached and live credentials come first,
  while archived ones are still tracked.
- **Organizations:** the multi-repo scan answers "where are our keys across 200 repos?".
- **Education:** transparent rules (YAML), explainable severity and impact narratives.

Risk reduction comes from shrinking the window between *leak* and *rotation*. That window
is exactly what attackers exploit.

---

<!-- Rubric 6 -->
# 6. Key features (MVP vs final)

| MVP (24 h): done | Final (2 weeks) |
|---|---|
| Full-history streaming scan | Multi-repo engine: first version done |
| 34 regex rules + entropy | HIBP k-anonymity + OSV.dev: first version done |
| 8-layer false-positive filters | Opt-in liveness verify (GitHub/Slack/Stripe): first version done |
| Severity, confidence, impact, remediation | Reusable GitHub Action gate + SARIF: done |
| Active vs archived + impact radius | FastAPI dashboard + remediation panel: first version done |
| JSON + HTML + SARIF reports | Baseline mode, pre-commit hook, trend view: planned |

---

# 6. Limitations (honest)

- Regex/entropy detection has an inherent precision/recall trade-off; unusual
  formats can be missed, and generic rules need triage.
- "Active" means present in **HEAD**. A secret alive on another long-lived branch is
  labeled archived (v2: all branch tips).
- Liveness verification covers 3 providers so far and is opt-in by design.
- HIBP only covers *passwords*, not API tokens.
- Not yet benchmarked on very large histories (50k+ commits).
- Fingerprints of weak passwords are brute-forceable, so reports must be treated as
  confidential.

---

# 6. Next development steps (2-week plan)

1. **Evaluation corpus**: 10 public repos, triage against gitleaks/trufflehog, precision/recall.
2. **Detection tuning**: new providers, token checksums, entropy thresholds from data.
3. **Performance**: profiling and multiprocessing on 50k+ commit histories.
4. **Risk model v2**: exposure across all branch tips, 0-100 risk score.
5. **CI**: baseline mode (fail only on *new* leaks), pre-commit hook, GitLab template.
6. **Dashboard v2**: trends across scans, triage states, accessibility pass.
7. **Final report + v1.0.0 release**.

Day-by-day plan with owners: `docs/ROADMAP.md`.

---

# Team & Contributions

<div class="small">

| Member | Role | Owned modules |
|---|---|---|
| **Lala Maharramli** | Team Lead / Core Architect | Architecture, CLI (`cli.py`, `config.py`), Git history engine (`git/history.py`), integration, code reviews, release |
| **Lala Aliyeva** | Detection Rules Engineer | Regex rule library (`detectors/rules.yaml`, `detectors/regex.py`), provider patterns, `docs/RULES.md` |
| **Khayyam Sharbatli** | Entropy & Quality Engineer | Entropy (`detectors/entropy.py`), FP filters (`detectors/filters.py`), test suite, demo repo |
| **Heydar Ibrahimov** | Risk & Threat Intelligence | Scoring (`scoring/`), exposure (`git/exposure.py`), breach/OSV/verify (`intel/`) |
| **Fizuli Gasimov** | Reporting & CI/CD Engineer | JSON/HTML/SARIF (`reporting/`), GitHub Actions workflow + reusable action, policy gates |
| **Ali Azimzada** | UX, Dashboard & Documentation | Dashboard (`dashboard/`), HTML report UX, remediation guides, presentation and report |

</div>

---

<!-- _paginate: false -->

# Thank you

**LeakLens finds every secret ever committed, tells you which ones are exploitable
right now, and blocks the merge.**

```bash
pip install -e .  &&  leaklens scan . --fail-on high
```

Questions?
