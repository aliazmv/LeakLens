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
| GitHub Action, GitLab CI and Jenkins templates, SARIF, Docker image | Native plugins for other CI systems |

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
| Regex rules | ~150+ | 800+ detectors | Partner patterns | 37 (YAML, documented, context-gated) |
| Entropy | Yes | Limited | No | **Yes**, length-aware, per charset |
| Liveness verification | No | **Yes (default on)** | Validity checks for some partners | Opt-in only, 3 providers |
| Active vs archived classification | No | No | Partially (alert state) | **Yes**, HEAD-tree index |
| Impact radius (commits, authors, days) | No | No | No | **Yes** |
| Breach-corpus check (k-anonymity) | No | No | No | **Yes** (HIBP, passwords) |
| Supply-chain context | No | No | Dependabot (separate) | **Yes** (OSV.dev, opt-in) |
| Exposure-aware remediation guidance | No | No | Generic docs | **Yes**, per secret type |
| SARIF / CI gate | Yes | Yes | Native | Yes + reusable action |
| Dashboard / vuln management | No | Enterprise | Native UI | Yes (local FastAPI) + DefectDojo export with auto-created context |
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
     filters.py : 29 filter classes: placeholders, interpolation, code refs, dummy values,
                  hashes, documented samples, certificate bodies, test paths, allowlist, ...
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
| Confidence | -0.3 test paths, -0.3 dummy value in a config file, -0.2 low-entropy generic, +0.1 high-risk file type (`.env`, `.key`, `.bak`, ...) | Ranks noise down without hiding findings |

The CI gate fails when `severity ≥ --fail-on` and `confidence ≥ --min-confidence`.

### 3.4 Deployment views

1. **CLI** for developers and security engineers.
2. **GitHub Action** (`action.yml`, composite) in pull requests and pushes: SARIF goes to
   code scanning and the job summary shows the top findings.
3. **Dashboard** (`leaklens dashboard`) for security teams reviewing multi-repo results.
   For teams that already run a vulnerability management platform, `--format defectdojo`
   and `leaklens defectdojo-upload` send findings to DefectDojo, which creates the
   product, engagement and test automatically and tracks each leak over time: when a
   secret is deleted from the code, its "active" finding is closed as mitigated (with a
   date) and an "archived" finding with the lower severity stays open
   (`docs/DEFECTDOJO.md`, verified against DefectDojo 3.5).
4. **Docker image** `aliazmv/leaklens` (public, amd64 + arm64, non-root): one-off
   `docker run`, `bin/leaklens` wrappers that behave like an installed command, a
   `docker compose` stack (demo repo, scan, dashboard), and ready pipeline files for
   GitHub Actions, GitLab CI and Jenkins in `examples/ci/`. Pipelines pin a release
   (`:0.5.0`) so detection changes never alter a build unexpectedly.

Further detail: `docs/ARCHITECTURE.md`.

---

## 4. Implementation

| Area | Implementation highlights | Owner |
|---|---|---|
| CLI & config | Typer commands `scan`, `scan-multi`, `report`, `dashboard`, `rules list`; `.leaklens.yml` validated by Pydantic (unknown keys rejected) | Lala Maharramli |
| History engine | Streaming `subprocess.Popen` parser with a header-aware state machine, `\x01`-delimited commit marker, CRLF handling, 20k-line chunking, stderr spooled to a temp file to avoid pipe deadlocks | Lala Maharramli |
| Rules | 37 YAML rules; named `secret` group; keyword prefilter; optional `context` platform words (`sk-` + 48 chars only next to `openai`/`gpt`); priority-based overlap resolution; PEM bodies reassembled from consecutive added lines or `\n`-escaped single lines | Lala Aliyeva |
| Entropy & filters | Length-aware thresholds `min(cfg, k·log₂ n)`; key-name context matched as identifier segments outside the candidate token; character-class rules reject identifiers, paths, registry segments and `{GUID}`s; 29 filter classes with rejection counters | Khayyam Sharbatli |
| Exposure & scoring | One `git cat-file --batch` process over the HEAD tree; a combined escaped-regex alternation finds which history secrets remain; impact radius and narrative | Heydar Ibrahimov |
| Intelligence | HIBP range API with padding, per-prefix cache and circuit breaker; OSV batch API for `requirements*.txt` / `package.json`; verifiers for GitHub, Slack, Stripe | Heydar Ibrahimov |
| Reporting & CI | JSON, Jinja2 self-contained HTML, SARIF 2.1.0 with `security-severity`, DefectDojo Generic Findings Import (dedup-stable identity, exposure in the title) with an `httpx` uploader, Markdown job summary, composite action with env-only inputs | Fizuli Gasimov |
| Dashboard & UX | FastAPI API (`/api/overview` with timeline and KPIs, `/api/findings`, `/api/remediation`), vanilla JS SPA (no build tooling): hero KPIs, severity-by-exposure bars, commit timeline (SVG), secret-type and repository-risk views, and a per-finding lifecycle (committed -> spread -> today -> next step); light and dark themes with a CVD-validated exposure palette; strict CSP, `textContent`-only rendering; remediation guides for 17 secret types | Ali Azimzada |
| Multi-repo | Thread pool over targets, unique report names, aggregated summary, combined gate | Lala Maharramli |
| Distribution | Multi-arch Dockerfile (non-root user), compose stack, `bin/` wrappers, CI templates, image smoke test in CI, releases v0.2.0 and v0.3.0 with `CHANGELOG.md` | Fizuli Gasimov |

**Tech stack:** Python 3.11+, Typer, Rich, Pydantic v2, Jinja2, PyYAML, httpx, FastAPI +
uvicorn (optional), pytest, ruff. The only external runtime dependency is `git`.

**Engineering practices:** Conventional Commits, one commit per milestone, ruff-clean,
type hints and docstrings on public functions, an `Author/Owner` line in every module,
and CI on Python 3.11-3.13.

---

## 5. Testing & Evaluation

### 5.1 Test strategy

| Module | Focus | Tests |
|---|---|---|
| `test_entropy_filters.py` | entropy, masking, placeholders, every false-positive filter, one regression test per benchmark finding (section 5.4) | 38 |
| `test_regex_rules.py` | one generated fake per provider rule (parametrized), negatives, PEM variants, `context` gating | 31 |
| `test_scoring_exposure.py` | severity policy, active vs archived on real Git repositories | 9 |
| `test_reports_cli.py` | JSON / HTML / SARIF structure, CLI exit codes, no-leak checks on every format | 7 |
| `test_history.py` | streaming parser on real Git: line numbers, header look-alikes, branches, deletes, empty repos | 6 |
| `test_e2e_demo.py` | demo repository through the CLI: detection, exposure, reports | 6 |
| `test_intel.py` | `httpx.MockTransport`: k-anonymity prefix only, padding, circuit breaker, OSV, verifiers | 6 |
| `test_dashboard.py` | FastAPI `TestClient`, path-traversal attempt | 5 |
| `test_models.py` / `test_multi.py` | models; multi-repo aggregation, action.yml injection guard | 4 + 4 |
| **Total** | runs on Python 3.11, 3.12 and 3.13 in CI | **116** |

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

After these fixes the full-history self-scan (23 commits, about 9,600 added lines) has
**no finding at or above `high`**, so the CI gate passes, and the demo results are
unchanged (14/14, 0 false positives). This is non-trivial: the repository's own tests, rule
files and documentation are full of secret-like strings, and the filters reject about 90
candidates in it (30 placeholders, 23 bare identifiers, 21 code references, 5 dummy
passwords and others). The only finding is **one archived `medium` with confidence 0.15**:
an earlier version of a regression test contained a public Windows registry GUID. The
current test builds the value from short pieces, but the old line stays in Git history
forever, which is exactly why LeakLens reports archived findings at all. Section 5.4 applies
the same triage-driven tuning loop to public repositories.

### 5.4 Evaluation on public repositories

The demo repository was designed by the team, so its 100 % figures only show that the
pipeline is correct. To measure behaviour on code the team did not write, LeakLens was run
on two kinds of public corpora (full history, all refs, cloned on 2026-11-20):

- **Noise corpus**: four mature, widely used projects that should contain no live
  production secrets. Every finding there is either noise or documentation/test material,
  so the finding count measures false-positive pressure.
- **Ground-truth corpora**: repositories built to benchmark secret scanners, where the
  planted secrets are known.

Each finding was traced back to its source line, grouped by root cause, and fixed
generically (never by allowlisting a value). Every fix has a regression test, and after
each change all corpora and the demo were re-measured to make sure no planted secret was
lost.

#### 5.4.1 False-positive reduction (noise corpus)

| Repository | Commits | Added lines | Findings before | `high`+ before | Findings after | `high`+ after |
|---|---:|---:|---:|---:|---:|---:|
| pallets/flask | 5,607 | 119,612 | 45 | 7 | 6 | 5 |
| psf/requests | 6,738 | 166,677 | 93 | 6 | 12 | 4 |
| expressjs/express | 6,452 | 135,960 | 8 | 3 | 6 | 1 |
| tiangolo/fastapi | 8,255 | 876,174 | 381 | 96 | 46 | 33 |
| **Total** | **27,052** | **1,298,423** | **527** | **112** | **70 (-87 %)** | **43 (-62 %)** |

The largest root causes and their generic fixes:

| Root cause | Example | Findings | Fix |
|---|---|---:|---|
| Integrity hashes in lock files | `uv.lock` sha256 lines | 212 | `**/*.lock` excluded by default |
| Design file parsed as text | `requests-logo.ai` | 44 | design and binary assets excluded |
| Keyword matched as a substring *inside* the random token | `kEy` inside a CA-bundle base64 line | 28 | key names matched as identifier segments outside the candidate; certificate bodies skipped |
| Password hashes treated as passwords | `$2b$12$...`, `$argon2id$...`, `hashed_password` | many | hash formats and `*hash*` keys are not credentials |
| Dummy values | `"test-password"`, `supersecret`, `secret2`, `user:pass@proxy` | many | dropped in code and docs; kept at -0.3 in config files, where they may be real weak passwords |
| Documented samples | RFC 6749 tokens, jwt.io sample, `John Doe` JWTs | several | known public samples and tutorial claims filtered |
| Identifiers | `HTTP_401_UNAUTHORIZED`, `'USER_OAUTH_TOKEN'` | several | word/number identifiers and upper-case placeholder constants rejected |

**The remaining 70 findings** are 32 unique values: 50 `generic-password`, 9 entropy, 7
JWT and 4 private keys. 42 are in test paths and 35 have confidence below 0.5, so they sit
at the bottom of the ranked list. The rest are mostly realistic-looking example keys in
documentation (for example a 64-hex `SECRET_KEY` in the Flask and FastAPI tutorials) and
real private keys used by the `requests` test suite. These are reported on purpose:
developers copy tutorial keys into production, and a private key is a private key.

**Second pass: names, paths and templates (2026-11-21).** gitleaks publishes the corpus
it uses to tune its own generic rule: `gitleaks/fake-leaks/some.yaml` holds 3,285 values,
every one labelled "placeholder or non-secret value". LeakLens flagged 92 of them. The
causes were values that *name*, *locate* or *template* a secret instead of being one:
Kubernetes object names (`foo-credentials`), file paths (`/secrets/sa.json`), template
syntax (`[[.Build.Secret]]`, `$(params.X)`), upper-case constants, code fragments and
base64 that decodes to `EXAMPLE`. Generic filters for these cut the corpus to **22 flagged
values (99.3 % correctly ignored)**, `fake-leaks` as a whole from 528 to 312 findings and
the noise corpus from 70 to 66. Two of the first filter versions removed real secrets and
were narrowed before release: "unbalanced parentheses = code" dropped a random Django key
(leaky-repo), and "inside `{{ }}` = template" dropped a `secret_id` hard-coded in an Ansible
lookup. After the fix every finding on the demo and ground-truth repositories is kept.
The 22 that remain are deliberate: passphrase-like values under a password key, a UUID, a
Django `django-insecure-` key and dummy values in configuration files (kept at confidence
0.3 because they may be real weak passwords).

#### 5.4.2 Detection coverage (ground-truth corpora)

| Corpus | Ground truth | Result | False positives |
|---|---|---|---|
| Plazmaz/leaky-repo | 43 files with secrets | 22 -> **28 files (65 %)** after the fixes below | 1 -> **0** |
| trufflesecurity/test_keys | 2 AWS key pairs, 1 OpenSSH key | **5/5**; 3 active, 2 archived (added, then deleted in history) | **0** |

Gaps found with leaky-repo and fixed:

| Gap | Fix |
|---|---|
| `~/.aws/credentials`, `.s3cfg` values dropped as bare identifiers | extensionless dotfiles and credential files count as configuration |
| `//registry.npmjs.org/:_authToken=` treated as a `//` comment | `.npmrc` comments are `#`/`;` only; new `npmrc-auth` rule |
| `https://user:pass@host`, `.git-credentials` not detected | new `url-credentials` rule (example hosts and dummy passwords filtered outside credential files) |
| FileZilla / IDE `<Pass>...</Pass>` not detected | new `xml-password` rule |
| A PEM header inside a scanner's rule file reported as a private key | PEM bodies containing code characters rejected |

Of the 15 files still missed, 14 produce no regex match at all: password hashes
(`/etc/shadow`, `.htpasswd`), which LeakLens ignores by design, and formats without an
assignment key name (`.pgpass` colon lines, positional `login(user, password)` calls, a bare
Rails `master.key`). One (DBeaver) holds a placeholder-like value and is filtered. In
`test_keys` the only unreported item is a Basic-auth URL with `admin:admin`, which is a
documented placeholder.

**Spot check.** A public Wazuh/Sysmon detection-engineering repository (7 commits, 3,684
added lines) was also reviewed by hand, including its configuration screenshots: it
contains no real secrets. LeakLens reported 2 medium findings there, a public Outlook
MAPI profile GUID and a Windows AppX class id inside registry paths. Candidates that are
registry-path segments or `{GUID}`s are now skipped, and that repository scans clean.

### 5.5 Threats to validity

- **Small corpora.** Four noise projects and three labelled repositories do not cover all
  languages, frameworks and secret formats.
- **Tuned on the test data.** Filters were developed against the same corpora they are
  measured on, so the after-numbers are optimistic. A held-out corpus is needed for an
  unbiased estimate.
- **Noise is not precision.** The noise corpus assumes mature projects hold no live
  secrets; it measures how much a team would have to triage, not true precision.
  Leaky-repo is scored per file, not per secret.
- **No head-to-head comparison yet.** gitleaks and TruffleHog were not run on the same
  corpora (`docs/ROADMAP.md`).
- **Moving targets.** Public histories grow; numbers refer to the clone date above.
  Appendix B lists the commands to reproduce them.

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
| Filters tuned on a small corpus (section 5.5) | Larger multi-language corpus with a held-out split; publish precision/recall per rule |
| No comparison with gitleaks / TruffleHog on the same data | Run all three on the corpus and triage the differences |
| Formats without a key name (`.pgpass`, positional `login(user, pass)`, bare `master.key`) | File-type-aware parsers for known credential files |
| Password hashes are ignored by design | Optional low-severity reporting of crackable hashes |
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
On real code, triage-driven tuning cut noise by 87 % over 27,052 commits of four popular
projects (527 to 70 findings) and raised file-level coverage on the leaky-repo benchmark
from 51 % to 65 % with zero false positives, without losing any planted demo secret.
LeakLens is released as v0.5.0, including a public Docker image and ready pipeline
templates, so any team can adopt it with a single `docker pull`. The next step is an
unbiased evaluation: a larger held-out corpus and a head-to-head comparison with gitleaks
and TruffleHog.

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

With Docker only (no Python):

```bash
docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens:0.5.0 scan .
docker compose up        # demo repo -> scan -> dashboard at http://localhost:8000
```

Public-repository evaluation (section 5.4):

```bash
mkdir -p bench/repos && cd bench/repos
for r in pallets/flask psf/requests expressjs/express tiangolo/fastapi; do
  git clone --bare "https://github.com/$r.git"
done
cd ../..
leaklens scan-multi bench/repos --format json --out bench/noise --fail-on none
leaklens scan https://github.com/Plazmaz/leaky-repo.git --format json,html --out bench/truth --fail-on none
leaklens scan https://github.com/trufflesecurity/test_keys.git --format json,html --out bench/truth --fail-on none
# ground truth for leaky-repo: .leaky-meta/secrets.csv in that repository
```
