---
title: "LeakLens: Git-History Secret Detection and Exposure Prioritization for DevSecOps"
subtitle: "Final Capstone Report"
author:
  - Lala Maharramli
  - Lala Aliyeva
  - Khayyam Sharbatli
  - Heydar Ibrahimov
  - Fizuli Gasimov
  - Ali Azimzada
date: "2026"
---

# LeakLens: Git-History Secret Detection and Exposure Prioritization for DevSecOps

**Final Capstone Report.** Theme: *Detecting Secrets and Leaked Credentials in Code and Repositories*

Team: Lala Maharramli (lead), Lala Aliyeva, Khayyam Sharbatli, Heydar Ibrahimov, Fizuli Gasimov, Ali Azimzada

> Export to PDF: `pandoc docs/final-report.md -o final-report.pdf --toc` (or print the
> Markdown preview from VS Code / Typora). All figures are text or tables, so the export is
> lossless.

---

## 1. Project Introduction

### 1.1 The cybersecurity problem

Source-code repositories have become one of the most common places where credentials
leak. API keys, OAuth tokens, database passwords and private keys are hardcoded during
development, committed, and pushed. Unlike a file on a server, a Git repository is
**append-only by design**. When a developer notices the mistake and deletes the secret in
a later commit, the value stays in the history of every clone, fork, mirror and CI cache.
Anyone who can read the repository can recover it with `git log -p`.

The scale is large. Meli et al. (NDSS 2019) found secret leakage in over 100,000 public
GitHub repositories, with thousands of new unique secrets leaked every day. Industry
telemetry (GitGuardian, *State of Secrets Sprawl 2024*) reports 12.8 million new secrets
in public GitHub commits during 2023. Real incidents show the consequences. In the 2016
Uber breach, attackers used AWS credentials found in a private GitHub repository to steal
data on 57 million people. In 2022 Toyota disclosed that a data-server access key had sat
in a public repository for about five years, exposing around 296,000 customer email
addresses.

### 1.2 Rationale for the topic

Leaked credentials bypass perimeter defenses entirely: the attacker authenticates instead
of exploiting a vulnerability. The problem also has a clear DevSecOps fit. It can be
detected automatically, prevented in CI/CD, and remediated with well-defined steps
(rotate, revoke, purge). Existing tools tend to report *everything that was ever leaked*
as a flat list. That overwhelms teams and hides the question they actually need answered:
**which of these credentials can an attacker use right now, and how far has each one
spread?** LeakLens is built around that prioritization question.

### 1.3 Objectives

1. Detect hardcoded secrets across the **entire Git history** of a repository: all refs,
   including unmerged branches.
2. Achieve useful precision with **regex rules + entropy analysis + layered
   false-positive filters**.
3. Classify each finding with **severity, confidence, impact and remediation**.
4. **Prioritize by exposure**: *active* (still in HEAD) vs *archived* (history only),
   plus impact radius.
5. Cross-check against **public breach data** and **vulnerability databases** without
   compromising privacy.
6. Integrate into **CI/CD** as an enforceable policy gate, and provide a **dashboard**
   with actionable remediation.
7. **Never become a leak source**: no full secret is ever stored, logged or printed.

### 1.4 Scope

| In scope | Out of scope |
|---|---|
| Git repositories (local, bare, remote URL), plain directories | Binary artifacts, container images, Slack/Jira content |
| Text-based secrets (keys, tokens, passwords, PEM keys, DB URIs) | Encrypted secret stores (Vault, SOPS) |
| Opt-in breach (HIBP), OSV and liveness checks | Automatic rotation or revocation at providers |
| GitHub Actions integration, SARIF | Other CI vendors (templates planned) |

Two horizons were planned: a **24-hour hackathon MVP** (single-repo history scan, regex +
entropy, classification, JSON + HTML reports), and a **2-week final capstone**
(multi-repo engine, breach/OSV cross-checks, exposure prioritization, CI/CD gate,
dashboard).

---

## 2. Background & Related Work

### 2.1 Detection techniques

- **Pattern matching.** Many providers issue credentials with a fixed prefix and length
  (`AKIA` + 16 chars for AWS key ids, `ghp_` + 36 for GitHub PATs, `sk_live_` for Stripe).
  Prefixed formats are designed to make scanning reliable.
- **Entropy analysis.** Random keys have high Shannon entropy
  (H = -Σ pᵢ log₂ pᵢ bits/char) compared to natural-language identifiers. Entropy finds
  secrets of unknown providers but is noisy on its own.
- **Context and verification.** Variable names (`password`, `secret`) and liveness
  checks against provider APIs separate real secrets from look-alikes.

### 2.2 Existing tools and how LeakLens differs

| Capability | gitleaks | TruffleHog | GitHub secret scanning | **LeakLens** |
|---|---|---|---|---|
| Full Git history | Yes | Yes | Yes (GitHub-hosted only) | **Yes** (`--all` refs, streamed) |
| Regex rules | ~150+ | 800+ detectors | Partner patterns | 30 (YAML, documented) |
| Entropy | Yes | Limited | No | **Yes**, length-aware, per charset |
| Liveness verification | No | **Yes (default on)** | Validity checks for some partners | Opt-in only, 3 providers |
| Active vs archived classification | No | No | Partially (alert state) | **Yes**, HEAD-tree index |
| Impact radius (commits, authors, days) | No | No | No | **Yes** |
| Breach-corpus check (k-anonymity) | No | No | No | **Yes** (HIBP, passwords) |
| Supply-chain context | No | No | Dependabot (separate) | **Yes** (OSV.dev, opt-in) |
| Exposure-aware remediation guidance | No | No | Generic docs | **Yes**, per secret type |
| SARIF / CI gate | Yes | Yes | Native | Yes + reusable action |
| Dashboard | No | Enterprise | Native UI | Yes (local FastAPI) |
| Platform | Any | Any | GitHub only | Any |

**Positioning.** gitleaks and TruffleHog are mature, broad detectors. LeakLens does not
try to beat their rule counts. Its contribution is the **prioritization layer** on top of
detection: exposure classification, impact radius, breach and liveness signals folded
into one severity policy, and remediation steps that change with exposure (for example,
"remove from HEAD" only appears for active secrets, while "purge history" appears for
all). It also takes a strict, privacy-preserving stance: no full secrets in any output,
all network access opt-in, and k-anonymity for breach lookups. GitHub's native scanning
is excellent but tied to GitHub hosting. LeakLens runs on any Git repository, offline.

---

## 3. System Design & Architecture

### 3.1 Overview

```text
 Target (path | git URL | repos.txt)
          |
 [git/history.py]  git log --all -p --unified=0  --> stream of (commit, file, added lines)
          |
 [detectors/pipeline.py]
     regex.py   : 37 rules, keyword prefilter, PEM multi-line reassembly, overlap resolution
     entropy.py : Shannon entropy (base64/hex), char-class heuristics
     filters.py : placeholders, interpolation, code refs, test paths, allowlist, inline ignore
          |
 [scanner.py]  dedup by (fingerprint, file); first/last seen; commits; authors
          |
 [git/exposure.py]  HEAD tree via git cat-file --batch -> ACTIVE | ARCHIVED (+ locations)
          |
 [scoring/severity.py] severity policy, impact radius, impact narrative
 [remediation/]        exposure-aware steps
 [intel/] (opt-in)     HIBP k-anonymity | OSV.dev | liveness verification
          |
 ScanResult (Pydantic, masked) --> JSON | HTML | SARIF | terminal | Markdown summary
          |                                   |
   [dashboard/] FastAPI + SPA        [reporting/policy.py] exit 0 / 1 / 2 -> CI gate
```

### 3.2 Data model

`Finding` (Pydantic v2) has the fields: `id, rule_id, rule_name, category,
secret_masked, fingerprint, repo, file, line, commit_sha, author, commit_date, entropy,
confidence, severity, exposure_status, impact, breach_status, verification, remediation,
first_seen_commit/date, last_seen_commit/date, occurrences, commits, authors,
head_locations, impact_radius, tags, snippet`. `ScanResult` aggregates findings, OSV
advisories, warnings, settings (including filter statistics) and a computed `summary`.
None of these models has a field that can hold a raw secret.

### 3.3 Severity and prioritization policy

| Step | Rule | Rationale |
|---|---|---|
| Base | From the rule (impact of the credential type) | An AWS secret key is worse than a Google Maps key |
| Active | +1 level | Exploitable by anyone reading current code |
| Archived | at least medium | History remains public to every clone/fork |
| Breached / live | critical | External evidence of compromise or validity |
| Confidence | -0.3 test paths, -0.2 low-entropy generic | Reduces noise without hiding findings |

The CI gate fails when `severity ≥ --fail-on` and `confidence ≥ --min-confidence`.

### 3.4 Deployment views

1. **CLI** for developers and security engineers.
2. **GitHub Action** (`action.yml`, composite) in pull requests and pushes: SARIF goes to
   code scanning and the job summary shows the top findings.
3. **Dashboard** (`leaklens dashboard`) for security teams reviewing multi-repo results.

Further detail: `docs/ARCHITECTURE.md`.

---

## 4. Implementation

| Area | Implementation highlights | Owner |
|---|---|---|
| CLI & config | Typer commands `scan`, `scan-multi`, `report`, `dashboard`, `rules list`; `.leaklens.yml` validated by Pydantic (unknown keys rejected) | Lala Maharramli |
| History engine | Streaming `subprocess.Popen` parser with a header-aware state machine, `\x01`-delimited commit marker, CRLF handling, 20k-line chunking, stderr spooled to a temp file to avoid pipe deadlocks | Lala Maharramli |
| Rules | 37 YAML rules; named `secret` group; keyword prefilter; priority-based overlap resolution; PEM bodies reassembled from consecutive added lines or `\n`-escaped single lines | Lala Aliyeva |
| Entropy & filters | Length-aware thresholds `min(cfg, k·log₂ n)`; character-class rules reject identifiers and paths; 8 filter layers; rejection counters | Khayyam Sharbatli |
| Exposure & scoring | One `git cat-file --batch` process over the HEAD tree; a combined escaped-regex alternation finds which history secrets remain; impact radius and narrative | Heydar Ibrahimov |
| Intelligence | HIBP range API with padding, per-prefix cache and circuit breaker; OSV batch API for `requirements*.txt` / `package.json`; verifiers for GitHub, Slack, Stripe | Heydar Ibrahimov |
| Reporting & CI | JSON, Jinja2 self-contained HTML, SARIF 2.1.0 with `security-severity`, Markdown job summary, composite action with env-only inputs | Fizuli Gasimov |
| Dashboard & UX | FastAPI API (`/api/overview`, `/api/findings`, `/api/remediation`), vanilla JS SPA (no build tooling), strict CSP, `textContent`-only rendering; remediation guides for 17 secret types | Ali Azimzada |
| Multi-repo | Thread pool over targets, unique report names, aggregated summary, combined gate | Lala Maharramli |

**Tech stack:** Python 3.11+, Typer, Rich, Pydantic v2, Jinja2, PyYAML, httpx, FastAPI +
uvicorn (optional), pytest, ruff. The only external runtime dependency is `git`.

**Engineering practices:** Conventional Commits, one commit per milestone, ruff-clean,
type hints and docstrings on public functions, an `Author/Owner` line in every module,
and CI on Python 3.11-3.13.

---

## 5. Testing & Evaluation

### 5.1 Test strategy

| Layer | Examples | Count (approx.) |
|---|---|---|
| Unit | entropy, masking, placeholders, glob matching, severity policy, SARIF structure | ~45 |
| Rule tests | one generated fake per provider rule (parametrized), negatives, PEM variants | ~30 |
| Integration (real git) | parser line numbers, header look-alikes, branches, deletes, empty repos, dedup first/last seen, exposure | ~15 |
| End-to-end | demo repo through the CLI: detection, exposure, no-leak, reports | 6 |
| Offline intel | `httpx.MockTransport`: k-anonymity prefix only, padding, circuit breaker, OSV, verifiers | 6 |
| Dashboard / multi | FastAPI `TestClient`, path-traversal attempt, multi-repo aggregation, action.yml injection guard | ~10 |

Secrets in tests are **generated at runtime** (`leaklens/fakes.py`), and leak assertions
use `assert_no_leak()`, which fails *without* echoing the value.

### 5.2 Detection results on the demo repository

The demo repository (`scripts/make_demo_repo.sh`) has 16 commits by 5 authors, with 14
planted fake secrets, template placeholders, and a suppressed line.

| Planted secret | Location | Expected exposure | Detected | Severity |
|---|---|---|---|---|
| AWS access key id | app/settings.py | active | Yes | critical |
| AWS secret access key | app/settings.py | active | Yes | critical |
| Anthropic API key | app/ai.py | active | Yes | critical |
| Postgres URI password | docker-compose.yml | active | Yes | critical |
| Stripe live key | .env (deleted) | archived | Yes | critical |
| Stripe live key | app/payments.py (unmerged branch) | archived | Yes | critical |
| Slack webhook | app/notify.py | active | Yes | high |
| YAML password | config/database.yml | active | Yes | high |
| JWT (test fixture) | tests/fixtures/auth.json | active | Yes (confidence 0.5) | high |
| GitHub PAT | .env (deleted) | archived | Yes | high |
| SendGrid key | app/mailer.py (rotated) | archived | Yes | high |
| OpenSSH private key | deploy/id_ed25519 (removed) | archived | Yes | high |
| Random signing key (no prefix) | app/signing.py | active | Yes (entropy) | medium |
| Google API key | frontend/config.js (moved to env) | archived | Yes | medium |

**Result: 14/14 detected (recall 100 %), 0 false positives (precision 100 %), 14/14
exposure labels correct.** Scan time was about 0.1 s for 16 commits on a laptop.

### 5.3 False-positive handling

Rejected candidates on the demo repository, as reported in `settings.filtered`:

| Filter | Count | Examples |
|---|---|---|
| placeholder | 6 | AWS documentation `...EXAMPLE` key, `changeme`, `your-api-key-here`, `sk_live_xxxx...`, `user:password@localhost` in `.env.example`, `replace-me` |
| code-reference | 3 | `os.environ["DB_PASSWORD"]`, `settings.API_SECRET`, `os.environ[...]` in the rotated mailer |
| inline-ignore | 1 | OpenAI key line marked `# leaklens:ignore` |

**Self-scan:** LeakLens scans its own repository on every CI run with `--fail-on high`.
During development the self-scan found four false positives in three classes, each
fixed generically and covered by a regression test:

| False positive | Root cause | Fix |
|---|---|---|
| `f'... = "{secret}"'` in a test | String interpolation read as a literal | Interpolation filter (`{name}`, `$VAR`, `%VAR%`) |
| `AWS secret = critical` in a Markdown table (x2 docs) | `.md` treated as a config file, so bare words were kept | Markdown/reST are prose; bare identifiers are dropped there |
| `"api_secret = settings.API_SECRET\n"` in generated source | Trailing literal `\n` escape defeated the code-reference check | Strip trailing `\n`/`\r`/`\t` escapes before the check |

After these fixes the full-history self-scan reports **0 findings** (10+ commits, ~8,000
added lines), while the demo results are unchanged (14/14, 0 false positives). This is
the triage-driven tuning loop the roadmap scales up to a public-repository corpus.

### 5.4 Threats to validity

The demo repository was designed by the team, so its 100 % figures show *correctness of
the pipeline*, not real-world precision and recall. The evaluation plan in
`docs/ROADMAP.md` (public-repository corpus, comparison with gitleaks and TruffleHog,
manual triage) addresses this and its results belong in this section of the final
submission.

---

## 6. Security & Ethical Considerations

1. **Masking everywhere.** Outputs contain only `first4****last2` (less for short values)
   and SHA-256 fingerprints. Snippets mask every match on the line, and PEM snippets show
   only the header. An automated test checks every output format for leaks.
2. **Fingerprint caveat.** SHA-256 of a weak password can be dictionary-attacked, so
   reports are confidential artifacts. SARIF, which is uploaded to GitHub, carries only a
   finding id derived from fingerprint and path.
3. **In-memory only.** Raw values exist in a scanner-private dictionary that is cleared in
   a `finally` block after every scan.
4. **Opt-in networking.** Nothing leaves the machine unless `--check-breach`,
   `--check-osv` or `--verify` is passed. All calls have timeouts, and failures degrade to
   `unknown` with a warning.
5. **k-anonymity.** For HIBP, only the first 5 hex characters of SHA-1(password) are sent,
   with response padding enabled. The match is done locally.
6. **Responsible verification.** `--verify` sends a credential to its own provider using
   read-only identity endpoints. Using a found credential is ethically and legally
   sensitive, so the feature is off by default, prints an authorization warning, and the
   documentation restricts it to repositories and credentials the user owns or is
   authorized to test.
7. **Authorized use.** LeakLens is a defensive tool. Scanning third-party repositories at
   scale to harvest credentials would be misuse, and the project does not ship features
   for that (no bulk GitHub search, no credential export).
8. **Secure-by-design artifacts.** The dashboard binds to localhost, sends a strict CSP,
   and never uses `innerHTML` for repository-controlled strings. The GitHub Action passes
   inputs via environment variables to prevent script injection. Test secrets are
   generated at runtime, so the repository passes GitHub push protection.

---

## 7. Limitations & Future Work

| Limitation | Planned work |
|---|---|
| Regex/entropy trade-off; generic rules need triage | Data-driven threshold tuning, token checksum validation (GitHub CRC32), more providers |
| "Active" only considers HEAD | Exposure across all branch tips and release tags |
| Verification for 3 providers | AWS STS, OpenAI, SendGrid, GitLab verifiers with rate limiting |
| HIBP covers passwords only | Correlate with provider leak feeds where available |
| No baseline: every run reports historical leaks | `--baseline` mode that fails CI only on *new* findings |
| Not benchmarked on 50k+ commit histories | Profiling, single-pass keyword automaton, multiprocessing |
| No persistence of triage decisions | Dashboard triage states exported as allowlist entries |
| Binary files / images / archives not inspected | Optional decoders (zip, docx) |

---

## 8. Conclusion

LeakLens shows that secret detection becomes far more actionable once findings are
**prioritized by exposure**. Streaming the full Git history finds secrets that were
"deleted" years ago or never merged. The HEAD-tree index separates credentials that are
exploitable now from those that only live in history, and the severity policy, impact
radius, breach and liveness signals turn a raw list into a ranked remediation queue. The
24-hour MVP met every objective: 14/14 planted secrets found with zero false positives
and correct exposure labels, plus JSON, HTML and SARIF reports and a CI gate. First
versions of all final-phase capabilities are in place: multi-repo scanning, k-anonymous
breach checks, OSV context, opt-in verification, a reusable GitHub Action and a dashboard.
The remaining work is empirical: measuring and tuning precision and recall on real
repositories.

---

## 9. References

1. M. Meli, M. R. McNiece, B. Reaves. *How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories.* NDSS Symposium, 2019.
2. GitGuardian. *The State of Secrets Sprawl 2024.* https://www.gitguardian.com/state-of-secrets-sprawl-report-2024
3. U.S. Federal Trade Commission. *Uber Technologies, Inc.: revised proposed order* (2018), regarding the 2016 breach.
4. Toyota Motor Corporation. *Notice of possible leakage of e-mail addresses* (T-Connect), October 2022.
5. Codecov. *Bash Uploader Security Update*, April 2021. https://about.codecov.io/security-update/
6. C. E. Shannon. *A Mathematical Theory of Communication.* Bell System Technical Journal, 1948.
7. gitleaks. https://github.com/gitleaks/gitleaks
8. TruffleHog. https://github.com/trufflesecurity/trufflehog
9. GitHub Docs. *About secret scanning* and *Push protection.* https://docs.github.com/code-security/secret-scanning
10. Have I Been Pwned. *Pwned Passwords API (range search, k-anonymity, padding).* https://haveibeenpwned.com/API/v3#PwnedPasswords
11. OSV. *OSV.dev API: querybatch.* https://google.github.io/osv.dev/api/
12. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0.* 2020.
13. git-filter-repo. https://github.com/newren/git-filter-repo
14. BFG Repo-Cleaner. https://rtyley.github.io/bfg-repo-cleaner/
15. OWASP. *Secrets Management Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html

---

## Appendix A: Team Contributions

| Member | Role | Responsibilities (owned modules) | Report sections |
|---|---|---|---|
| Lala Maharramli | Team Lead / Core Architect | Overall architecture, CLI (`cli.py`, `config.py`), Git history engine (`git/history.py`), scanner and multi-repo integration, code reviews, release | 3, 4 |
| Lala Aliyeva | Detection Rules Engineer | Regex rule library (`detectors/rules.yaml`, `detectors/regex.py`), provider-specific patterns, `docs/RULES.md` | 2, 4 |
| Khayyam Sharbatli | Entropy & Quality Engineer | Entropy analysis (`detectors/entropy.py`), false-positive filters (`detectors/filters.py`), test suite, demo repo script | 5 |
| Heydar Ibrahimov | Risk & Threat Intelligence | Severity/impact scoring (`scoring/`), active vs archived exposure (`git/exposure.py`), breach/OSV/verification (`intel/`) | 3.3, 6 |
| Fizuli Gasimov | Reporting & CI/CD Engineer | JSON/HTML/SARIF reports (`reporting/`), GitHub Actions workflow and reusable action, policy gates | 3.4, 4 |
| Ali Azimzada | UX, Dashboard & Documentation | Dashboard (`dashboard/`), HTML report UX, remediation guides (`remediation/`), presentation and final report | 1, 7, 8, editing |

## Appendix B: Reproducing the results

```bash
pip install -e ".[dev]"
pytest                                   # full suite
bash scripts/make_demo_repo.sh ./demo-repo
leaklens scan ./demo-repo --format json,html,sarif --out reports/   # exit code 1 expected
leaklens dashboard --reports reports/
```
