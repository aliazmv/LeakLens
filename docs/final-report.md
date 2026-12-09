# LeakLens: Git-History Secret Detection and Exposure Prioritization for DevSecOps

**Final Written Project Report.** Theme: *Detecting Secrets and Leaked Credentials in Code and Repositories*

Team: Lala Maharramli (lead), Lala Aliyeva, Khayyam Sharbatli, Heydar Ibrahimov, Fizuli Gasimov, Ali Azimzada

Repository: https://github.com/aliazmv/LeakLens · Final version: release v1.0.0 (tag `v1.0.0`, 9 December 2026; later CI and documentation updates on `main`) · Docker image: `aliazmv/leaklens`

The capstone work was released as v1.0.0 on 9 December 2026 (GitHub Release and Docker image).
This report describes that release. Figures are measured on it unless a section names an
earlier snapshot (the hackathon MVP or the benchmark run).

---

## 1. Project Introduction

### 1.1 The cybersecurity problem

Source-code repositories have become one of the most common places where credentials
leak. API keys, OAuth tokens, database passwords and private keys are hardcoded during
development, committed and pushed. Unlike a file on a server, a Git repository is
**append-only by design**: when a developer notices the mistake and deletes the secret in
a later commit, the value stays in the history of every clone, fork, mirror and CI cache.
Anyone who can read the repository can recover it with `git log -p`. MITRE ATT&CK lists the
technique as *Unsecured Credentials: Credentials in Files* (T1552.001), and MITRE CWE
classifies the weakness as *Use of Hard-coded Credentials* (CWE-798).

The scale is large. Meli et al. (NDSS 2019) found secret leakage in over 100,000 public
GitHub repositories, with thousands of new unique secrets leaked every day. GitGuardian
(*State of Secrets Sprawl 2024*) reports 12.8 million new secrets in public GitHub commits
during 2023. Real incidents show the consequences. In the 2016 Uber breach, attackers used
AWS credentials found in a private GitHub repository to steal data on 57 million riders
and drivers. In 2022 Toyota disclosed that a data-server access key had sat in a public
repository for about five years, exposing around 296,000 customer email addresses. In 2021
a credential extracted from Codecov's Docker image build process let attackers modify its
Bash Uploader and collect secrets from customers' CI environments.

### 1.2 Rationale for selecting this topic

Leaked credentials bypass perimeter defences entirely: the attacker authenticates instead
of exploiting a vulnerability. The problem also has a clear DevSecOps fit. It can be
detected automatically, prevented in CI/CD, and remediated with well-defined steps
(rotate, revoke, purge). Existing open-source scanners tend to report *everything that was
ever leaked* as one flat list. That overwhelms teams and hides the question they actually
need answered: **which of these credentials can an attacker use right now, and how far has
each one spread?** LeakLens is built around that prioritization question, and around a
second constraint that a security tool must respect: it must never become a leak source
itself.

### 1.3 Objectives and intended outcomes

| # | Objective | Intended outcome | Status (v1.0.0) |
|---|---|---|---|
| 1 | Detect hardcoded secrets across the **entire Git history** (all branches, tags, unmerged work) | No secret hides in an old or unmerged commit | Achieved: streamed `git log --all -p` |
| 2 | Useful precision with **rules + entropy + layered false-positive filters** | A list a team can triage in minutes, not hours | Achieved: 99.3 % of gitleaks' labelled non-secrets ignored; noise on four large projects down 87 % |
| 3 | Classify every finding: **severity, confidence, impact, remediation** | Each line says what it is, how bad, and what to do | Achieved |
| 4 | **Prioritize by exposure**: active (still in the current code) vs archived (history only) plus impact radius | "Rotate these first" instead of "you have N secrets" | Achieved |
| 5 | Cross-check with **public breach data** and **vulnerability databases** without leaking data | External evidence raises priority | Achieved (opt-in; k-anonymity for passwords) |
| 6 | **CI/CD policy gate** and a **dashboard** with actionable remediation | Leaks are blocked before merge; results are visible | Achieved; plus DefectDojo import and chat alerts |
| 7 | **Never become a leak source** | No full secret in any output, log or network request | Achieved and tested on every output format |

### 1.4 Target users and stakeholders

| Stakeholder | Need | What LeakLens gives them |
|---|---|---|
| Developers | Know before merging that they committed a key, and how to fix it | CLI and CI gate with provider-specific rotation steps |
| Security engineers / AppSec | A ranked, deduplicated queue across many repositories | Active vs archived prioritization, impact radius, DefectDojo import, dashboard |
| DevOps / platform teams | A control that fits existing pipelines without new infrastructure | Exit codes, SARIF, GitHub Action, GitLab and Jenkins templates, a public Docker image |
| Security managers / CISOs | Evidence of exposure and of improvement over time | Counts of active and archived leaks, days exposed, DefectDojo history (opened / mitigated) |
| Educators and students | A transparent example of secret detection | YAML rules, documented filters, explainable severity |

### 1.5 Operational and strategic value

Operationally, LeakLens shortens the **exposure window**: the time between the first push
of a credential and its rotation, which is exactly the time an attacker can use it. It does
so at three points: before merge (CI gate), at triage (ranked queue in DefectDojo or the
dashboard), and at notification (alerts to Telegram, Slack, Discord or any webhook). It runs
on any Git repository, offline, with no service to host. Strategically, it gives an
organization an inventory of where its credentials have leaked across all repositories,
evidence for audits (each leak's lifecycle in DefectDojo), and a measurable control aligned
with secure-development guidance (NIST SSDF, OWASP Secrets Management).

### 1.6 Scope

| In scope | Out of scope |
|---|---|
| Git repositories (local, bare, remote URL) and plain directories | Binary artifacts, container images, chat or ticket content |
| Text-based secrets: keys, tokens, passwords, PEM private keys, database URIs | Encrypted secret stores (Vault, SOPS) |
| Opt-in breach (HIBP), OSV.dev and liveness checks | Automatic rotation or revocation at providers |
| CI templates, SARIF, DefectDojo, chat alerts, Docker image, local dashboard | Hosted multi-tenant service |

Two horizons were planned: a **24-hour hackathon MVP** (single-repository history scan,
rules + entropy, classification, JSON and HTML reports) and a **two-week capstone**
(multi-repository engine, breach and OSV cross-checks, exposure prioritization, CI/CD gate,
dashboard). Section 5 compares the plan with what was delivered.

---

## 2. Executive Summary (Non-Technical)

### 2.1 The problem and its implications

Software teams store passwords and access keys in their code more often than they intend
to. Once such a key is saved in the project's change history, deleting it later does not
remove it: every copy of the project still contains it, and anyone with access can find it
in minutes. A leaked key lets an outsider log in as the company, with no hacking required.
Breaches at Uber and Toyota started exactly this way, and industry studies count millions
of new leaked keys every year. The business risks are data theft, fraudulent use of paid
services, regulatory penalties and loss of customer trust.

### 2.2 The solution in operational terms

LeakLens is an automated checker for software projects. It reads the complete change
history of a project, finds passwords and keys that were ever saved in it, and sorts them
by urgency. Its most important judgement is whether a key is **still in the current
version** of the software (urgent: anyone reading the code can use it today) or **only in
the past history** (still dangerous, because the history is copied everywhere). For each
key it explains the risk and the exact steps to make it harmless. It never displays a full
key, so its own reports cannot become a new leak.

LeakLens can also stop a key before it is ever saved: a check on the developer's own
machine refuses the save and says why. Keys a team has already reviewed can be marked as
accepted, so only new leaks interrupt the work. Every finding gets a 0-100 urgency score
that explains itself (what the key can do, whether it is still in use, how long it has been
exposed, whether it already appears in public breach data).

LeakLens fits into the way teams already work. It can stop a software release
automatically when a serious leak appears, send the results to the security team's
tracking system (DefectDojo), post an alert to the team's chat, and show everything on a
web dashboard where anyone can start a new check by pasting a project link.

### 2.3 What we found: key findings and performance

- **It finds what matters.** In a test project we built with 14 hidden keys, LeakLens found
  all 14 and raised no false alarms. In public test projects built by other security teams,
  it found every key in one (5 of 5) and the large majority of files in another.
- **It does not drown teams in noise.** The makers of a well-known competing tool publish
  3,285 examples that look like keys but are not. LeakLens correctly ignores 99.3 % of
  them. On four large, popular open-source projects, it reduced noise by 87 % compared with
  our first version, without missing any real key in our test sets.
- **It ranks by urgency.** In one public test project it reported 5 keys: 3 still in the
  current code (fix today) and 2 deleted but still in history (rotate them anyway), some
  exposed for more than four years.
- **It is fast and easy to adopt.** It checks a project with more than 5,000 changes in about
  6 seconds, runs on Windows and Linux, and can be used without installing anything beyond
  a standard container.
- **It holds up against the leading tools.** On ten public projects, checked by hand,
  LeakLens found 65 real keys; the two best-known free tools found 28 and 27.
- **It is reliable.** Close to 500 automated checks run on every change, on Windows and
  Linux, and LeakLens checks its own project for leaks before any change is accepted.

### 2.4 Strategic value and real-world benefits

- **Less time exposed:** leaks are caught before release and reported within seconds.
- **Less effort per leak:** the security team works through a short, ordered list with
  instructions, not thousands of raw alerts.
- **Better oversight:** management can see how many keys are exposed, for how long, and
  whether the number is going down.
- **Low cost and low risk to adopt:** open source, no hosted service, nothing leaves the
  company's machines unless a feature is explicitly switched on.

### 2.5 Conclusions and recommendations

**What was discovered:** leaked keys persist in project history long after they are
"deleted", and the useful question is not "how many keys leaked?" but "which ones can be
used right now?". **Why it matters:** each such key is an open door that needs no hacking.
**What should be done next:**

1. **Treat every key ever saved in code as compromised** and replace it, even if it was
   deleted later.
2. **Add the automatic check to every software project's release process**, so new leaks
   are stopped before they ship.
3. **Run a one-time check across all company projects** and fix the results in LeakLens'
   priority order, starting with keys that are still in current code.
4. **Send results to the existing security tracking system and team chat**, so leaks are
   owned and followed up, not just reported.
5. **Store keys in a dedicated secrets manager** instead of in code, and train developers
   on the reason.

---

## 3. SME Technical Report

### 3.1 Methodology

The project followed a **design-science, build-measure-learn** approach with a fixed
safety constraint (no secret in any output):

1. **Requirements** from the theme brief and from incident analysis (section 1): full
   history, prioritization by exposure, CI enforcement, privacy-preserving intelligence.
2. **MVP in 24 hours**: streaming history reader, rule and entropy detectors, filters,
   exposure classification, severity policy, JSON/HTML/SARIF reports, CI gate.
3. **Controlled evaluation** on a synthetic demo repository with a known ground truth
   (14 planted fake secrets, placeholders and a suppressed line).
4. **Field evaluation** on public corpora the team did not write: a *noise corpus* (four
   mature projects with 27,052 commits) to measure false-positive pressure, and
   *ground-truth corpora* (benchmark repositories with known secrets) to measure coverage.
5. **Triage loop**: every finding on the public corpora was traced to its source line,
   grouped by root cause and fixed **generically** (never by allowlisting a value). Each
   fix got a regression test, and after each change all corpora were re-scanned and every
   dropped finding was inspected, so that precision gains could not silently cost recall.
6. **Integration** into the tools security teams use (DefectDojo, chat, dashboard, CI) and
   **distribution** as a multi-architecture Docker image.

Metrics: detected / planted (recall on labelled data), findings on mature projects (noise),
flagged values on a labelled non-secret corpus (false-positive rate), wall-clock time per
repository, and correctness of exposure labels.

### 3.2 Tools, frameworks and techniques

| Area | Tools and techniques |
|---|---|
| Language and runtime | Python 3.11-3.13, `git` (the only external runtime dependency) |
| CLI and models | Typer, Rich, Pydantic v2 (no model field can hold a raw secret) |
| Detection | Regular expressions with provider prefixes, lengths and context words; keyword prefilter; Shannon entropy (base64 / hex, length-aware thresholds); PEM block reassembly |
| Exposure | `git cat-file --batch` over the HEAD tree; escaped-regex alternation to find which historical secrets remain |
| Intelligence (opt-in) | Have I Been Pwned range API with k-anonymity and padding; OSV.dev batch API; read-only liveness endpoints for GitHub, Slack, Stripe |
| Reporting | JSON, Jinja2 self-contained HTML, SARIF 2.1.0, DefectDojo Generic Findings Import, Markdown job summary |
| Integrations | httpx (DefectDojo `reimport-scan`, Telegram Bot API, Slack / Discord / generic webhooks), FastAPI + vanilla-JS dashboard with a strict CSP |
| Quality | pytest (477 passing tests in v1.0.0), ruff, GitHub Actions on Python 3.11 / 3.12 / 3.13, self-scan gate |
| Distribution | Docker (amd64 + arm64, non-root), docker compose, wrappers, GitHub Action, GitLab CI and Jenkins templates |
| Lab | DefectDojo 3.5 (docker compose), headless browser checks, benchmark repositories |

### 3.3 System architecture

```text
 Target (path | git URL | repos.txt)
          |
 [git/history.py]  git log --all -p --unified=0  --> stream of (commit, file, added lines)
          |
 [detectors/pipeline.py]
     regex.py   : 47 rules, keyword prefilter, context words, PEM reassembly, overlap resolution
     entropy.py : Shannon entropy (base64/hex), identifier and path rejection
     filters.py : ~40 filter reasons: placeholders, templates, names, paths, code references,
                  dummy values, hashes, documented samples, certificates, test paths, allowlist
          |
 [scanner.py]  dedup by (fingerprint, file); first/last seen; commits; authors
          |
 [git/exposure.py]  HEAD + configured branch/tag tips -> ACTIVE | ARCHIVED (+ locations)
          |
 [scoring/]  severity policy, impact radius, impact narrative     [remediation/] steps
 [intel/]    (opt-in) HIBP k-anonymity/cache | offline breach DB | account checks | OSV.dev | liveness verification
          |
 ScanResult (Pydantic, masked) --> JSON | HTML | SARIF | DefectDojo | terminal | alerts
          |                                     |
   [dashboard/] FastAPI + SPA (can start scans)  [reporting/policy.py] exit 0 / 1 / 2 -> CI gate
```

### 3.4 How findings are identified and verified, step by step

1. **History extraction.** `git log --all -p --unified=0 --no-color` runs as a subprocess
   and is parsed line by line by a header-aware state machine, so memory stays bounded by
   one diff. Only **added** lines are kept: every secret enters a repository through an
   added line, and every ref (branches, tags, unmerged work) is included. Remote URLs are
   cloned bare into a temporary directory (`git clone --bare -- <url>`, credential prompts
   disabled) and deleted afterwards.
2. **Candidate detection.** Each added line passes a keyword prefilter, then the 47 YAML
   rules (named `secret` group, provider prefix and length, optional context words such as
   `openai` for a bare `sk-` key). Multi-line PEM private keys are reassembled. Lines with a
   secret-like key name are also checked by the entropy detector with length-aware
   thresholds `min(cfg, k·log2 n)`.
3. **False-positive filtering.** About forty filter reasons reject values that only look
   like secrets: placeholders (`changeme`, `<your-key>`), template syntax (`{{ }}`,
   `$(params.X)`), object names (`foo-credentials`), file paths, code references
   (`os.environ[...]`), password hashes, documented samples (RFC 6749, jwt.io), certificate
   bodies, test paths (down-ranked), inline `# leaklens:ignore` and allowlists. Each
   rejection is counted in the report for transparency.
4. **Deduplication and spread.** Findings are grouped by (SHA-256 fingerprint, file); first
   and last commit, number of commits, authors and files form the **impact radius**.
5. **Exposure classification.** One `git cat-file --batch` process reads the HEAD tree; a
   secret still present there is **active** (with its current locations), otherwise
   **archived**.
6. **Scoring.** The severity policy (section 3.6) combines the credential type, exposure and
   optional external evidence; confidence reflects rule quality and context.
7. **Optional verification.** `--check-breach` compares password findings with the Have I
   Been Pwned corpus using k-anonymity (only 5 hex characters of the SHA-1 leave the
   machine). `--verify` asks the credential's own provider whether it is live (read-only
   identity endpoints; off by default, with an authorization warning). `--check-osv`
   reports vulnerable pinned dependencies.
8. **Reporting and enforcement.** Masked results go to JSON, HTML, SARIF and DefectDojo,
   optionally to chat; the policy gate returns exit code 1 when a finding at or above
   `--fail-on` (default `high`) remains.
9. **Verifying the tool itself.** Planted ground truth (demo repository), public labelled
   corpora, a labelled non-secret corpus, 145 automated tests and a self-scan of the
   project's own history on every CI run (section 3.5).

### 3.5 Technical evidence

#### 3.5.1 Controlled demo repository

`scripts/make_demo_repo.sh` builds 16 commits by 5 authors with 14 planted fake secrets,
template placeholders and a suppressed line.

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

**Result: 14/14 detected, 0 false positives, 14/14 exposure labels correct.** Rejected on
purpose: 6 placeholders, 3 code references, 1 inline-ignored line.

#### 3.5.2 Ground-truth corpora

| Corpus | Ground truth | Result | False positives |
|---|---|---|---|
| Plazmaz/leaky-repo | 43 files with secrets | 22 -> **28 files (65 %)** after the fixes below | 1 -> **0** |
| trufflesecurity/test_keys | 2 AWS key pairs, 1 OpenSSH key | **5/5**; 3 active, 2 archived | **0** |

Gaps found with leaky-repo and fixed generically: extensionless credential files
(`~/.aws/credentials`, `.s3cfg`) now count as configuration; `.npmrc` `//registry/:_authToken=`
lines are no longer read as comments (new `npmrc-auth` rule); new `url-credentials` and
`xml-password` rules; PEM headers inside scanner rule files are rejected. Of the 15 files
still missed, 14 produce no assignment-style match at all: password hashes (`/etc/shadow`,
`.htpasswd`, ignored by design) and formats without a key name (`.pgpass` lines, positional
`login(user, password)` calls, a bare Rails `master.key`).

#### 3.5.3 Noise corpus and false-positive reduction

| Repository | Commits | Added lines | Findings, first version | `high`+ first | Findings, tuned MVP | `high`+ tuned MVP |
|---|---:|---:|---:|---:|---:|---:|
| pallets/flask | 5,607 | 119,612 | 45 | 7 | 6 | 5 |
| psf/requests | 6,738 | 166,677 | 93 | 6 | 12 | 4 |
| expressjs/express | 6,452 | 135,960 | 8 | 3 | 6 | 1 |
| tiangolo/fastapi | 8,255 | 876,174 | 381 | 96 | 42 | 33 |
| **Total** | **27,052** | **1,298,423** | **527** | **112** | **66 (-87 %)** | **43 (-62 %)** |

| Root cause | Example | Fix |
|---|---|---|
| Integrity hashes in lock files (212 findings) | `uv.lock` sha256 lines | `**/*.lock` excluded by default |
| Design file parsed as text (44) | `requests-logo.ai` | design and binary assets excluded |
| Keyword inside the random token (28) | `kEy` inside a CA-bundle line | key names matched as identifier segments outside the candidate; certificate bodies skipped |
| Password hashes | `$2b$12$...`, `hashed_password` | hash formats and `*hash*` keys are not credentials |
| Dummy values | `"test-password"`, `supersecret` | dropped in code and docs; kept at -0.3 confidence in config files |
| Documented samples | RFC 6749 tokens, jwt.io sample | known public samples filtered |
| Names, paths, templates | `"secret": "hidden_v1"`, `[FILTERED]` in Rails logs | generic name / template filters (3.5.4) |

The remaining 66 findings are mostly realistic-looking example keys in documentation (a
64-hex `SECRET_KEY` in the Flask and FastAPI tutorials) and real private keys used by the
`requests` test suite. They are reported on purpose: developers copy tutorial keys into
production, and a private key is a private key.

#### 3.5.4 Labelled non-secret corpus (gitleaks)

gitleaks publishes the corpus it uses to tune its generic rule:
`gitleaks/fake-leaks/some.yaml` contains 3,285 values, each labelled "placeholder or
non-secret value". LeakLens v0.7.0 flagged 92 of them. The causes were values that *name*,
*locate* or *template* a secret instead of being one. New generic filters (object names,
file paths, template syntax, constants, code fragments, sequential placeholders, base64 that
decodes to `EXAMPLE`, and other tools' `# nosec` / `# notsecret` annotations for the
generic rules only) reduced this to **22 flagged values: 99.3 % correctly ignored**. The
whole `fake-leaks` repository went from 528 to 312 findings.

Two early versions of these filters dropped real secrets and were narrowed before release,
which is why every filter change is followed by a full benchmark comparison: "unbalanced
parentheses = code" removed a random Django `SECRET_KEY` in leaky-repo, and "inside `{{ }}`
= template" removed a `secret_id` hard-coded in an Ansible lookup that gitleaks labels as a
valid leak. After the fix, no finding was lost on demo-repo, leaky-repo, test_keys,
sample_secrets, secretsandstuff, NodeGoat or railsgoat.

#### 3.5.5 Sample assessment: trufflesecurity/test_keys

Structured like a security-assessment finding list (values masked; scan of 7 commits).

| ID | Finding | Location | Exposure | Severity | Evidence | First committed | Recommendation |
|---|---|---|---|---|---|---|---|
| F-01 | OpenSSH private key | keys:6 | Active | Critical | `b3Bl****I=`, PEM block | 2022-06-16 (77b2a3e5) | Replace the key pair; remove the public key from every `authorized_keys`; remove from code |
| F-02 | AWS access key id | new_key:2 | Active | Critical | `AKIA****M2` | 2023-10-18 (0416560b) | Deactivate and delete the key in IAM; review CloudTrail for its use |
| F-03 | AWS secret access key | new_key:3 | Active | Critical | `1tUm****IU`, paired with F-02 | 2023-10-18 (0416560b) | As F-02; move credentials to a secrets manager |
| F-04 | AWS secret access key | keys:5 | Archived | Critical | `Zt2U****th`, deleted from HEAD, present in history | 2022-06-16 (fbc14303) | Rotate even though deleted; purge history |
| F-05 | AWS access key id | keys:4 | Archived | High | `AKIA****XG` | 2022-06-16 (fbc14303) | Rotate; purge history |

Policy verdict: gate **failed** (5 findings at or above `high`, exit code 1). Exposure at scan
time: 1,129 to 1,618 days. With `--defectdojo --notify telegram` the same command imports the
five findings into DefectDojo (the `test_keys` product is created by the upload) and posts an
alert with masked values only.

#### 3.5.6 Automated tests and self-scan

| Test module | Focus | Tests |
|---|---|---:|
| `test_regex_rules.py`, `test_checksums.py`, `test_checksum_pipeline.py` | one generated fake per provider rule, negatives, PEM variants, context gating, GitHub/npm checksum validation | 53 + 13 + 8 |
| `test_entropy_filters.py` | entropy, masking, placeholders, every false-positive filter, regression tests for corpus findings, recall guards | 53 |
| `test_breach_v2.py`, `test_intel.py` | Pwned Passwords counts, cache, offline database, account breaches, reasons; HIBP / OSV / verifiers with mocked HTTP | 46 + 6 |
| `test_baseline*.py`, `test_precommit.py` | baseline create/update/match, baselined findings in every report and the dashboard; staged scans, hook install and real `git commit` blocking | 57 + 35 |
| `test_risk.py`, `test_scoring_exposure.py`, `test_branch_exposure.py` | 0-100 risk score and gate, severity policy, active vs archived and branch-tip exposure on real Git repositories | 27 + 10 + 8 |
| `test_ci_formats.py`, `test_pr_comment.py`, `test_reports_cli.py` | Code Quality, JUnit, sticky PR comment, release version check; JSON / HTML / SARIF / DefectDojo structure, CLI exit codes, no-leak checks | 20 + 14 + 13 |
| `test_benchmark_*.py` | benchmark corpus, synthetic repositories, runner and metrics | 68 |
| `test_notify.py` | Telegram, Slack, Discord, webhook: masking, escaping, token never in errors | 14 |
| other (`dashboard`, `history`, `e2e_demo`, `models`, `multi`) | dashboard API and scan guards, streaming parser, demo end to end, aggregation | 33 |
| **Total** | runs on Python 3.11, 3.12 and 3.13 in CI (one optional test skipped without `psutil`) | **478** |

Secrets in tests are **generated at runtime** (`leaklens/fakes.py`), and leak assertions use
`assert_no_leak()`, which fails without echoing the value. LeakLens scans its own full
history on every CI run with `--fail-on high` and posts the result on every pull request.
In v1.0.0 it reports two archived findings below the gate, both from earlier test files: a
`medium` Datadog-shaped test value (confidence 0.10) and a `low` public Windows registry
GUID (confidence 0.15). Both stay in history forever, which is exactly the case LeakLens is
designed to report.

#### 3.5.7 Performance

| Repository (clone over the network included) | Commits | Wall time |
|---|---:|---:|
| trufflesecurity/test_keys | 7 | 1.8 s |
| GitGuardian/sample_secrets | 11 | 1.9 s |
| Plazmaz/leaky-repo | 26 | 2.6 s |
| pallets/flask | 5,607 | 6.0 s |
| psf/requests | 6,738 | 7.9 s |
| OWASP/railsgoat | 2,051 | 8.5 s |
| gitleaks/fake-leaks | 140 | 14.4 s |
| OWASP/NodeGoat | 499 | 21.2 s |

Measured on a Windows 11 laptop. Time depends on the size of added content more than on
the number of commits (NodeGoat and fake-leaks contain large files).

### 3.6 Risk severity analysis and technical justification

| Step | Rule | Justification |
|---|---|---|
| Base | From the rule: what the credential can do (money movement or full cloud control = critical; repository or workspace access = high; billing abuse or posting = medium; test-mode keys = low) | An AWS secret key is worse than a Google Maps key |
| Active | +1 level | Exploitable by anyone who can read the current code |
| Archived | at least medium | History is copied to every clone and fork; deletion is not revocation |
| Breached / live | critical | External evidence of compromise (HIBP) or validity (provider API) |
| Confidence | -0.3 test paths, -0.3 dummy value in a config file, -0.2 low-entropy generic value, +0.1 high-risk file (`.env`, `.key`, `.bak`) | Ranks noise down without hiding it |

The CI gate fails when severity ≥ `--fail-on` and confidence ≥ `--min-confidence`. Findings
map to CWE-798 (*Use of Hard-coded Credentials*) in the DefectDojo export. In the sample
assessment (3.5.5), F-04 remains critical although it is archived: its base severity is
critical (full AWS API access) and archiving only sets a floor, because a deleted key that
was never rotated is still valid. F-05 is high: an access key id alone is less useful than
the secret, but it identifies the account and pairs with F-04.

### 3.7 Mitigation strategies and remediation steps

For every leaked credential, in this order:

1. **Rotate or revoke first.** Deleting the line does not help; the value is in history.
   LeakLens prints provider-specific steps (17 guides, e.g. AWS IAM key rotation, GitHub
   token revocation, Stripe key roll).
2. **Investigate use.** Check the provider's audit logs (CloudTrail, GitHub audit log,
   Stripe events) for the period in "days exposed".
3. **Remove from current code** (active findings only) and load the value from a secrets
   manager or the environment.
4. **Purge history** with `git filter-repo --replace-text` or BFG Repo-Cleaner, force-push,
   ask collaborators to re-clone, and ask the hosting provider to clear cached views. Treat
   forks as out of reach: rotation (step 1) is what actually ends the exposure.
5. **Prevent recurrence:** the CI gate on every push (GitHub, GitLab, Jenkins templates),
   GitHub push protection where available, staged pre-commit scanning, and developer
   guidance (OWASP Secrets Management Cheat Sheet).

Organizational mitigations: a one-time scan across all repositories (`scan-multi`), triage in
DefectDojo (re-imports close a finding as mitigated when the secret leaves HEAD and keep the
archived finding open until rotation), and alerts to the owning team's chat.

### 3.8 Integration into security operations

- **DefectDojo.** `--defectdojo` uploads with `reimport-scan`; product type, product,
  engagement and test are created automatically. Because DefectDojo deduplicates on title,
  CWE, line, file and description and does not update severity on re-import, the exposure
  is part of the title: when a secret leaves the code, the "(Active)" finding is closed as
  mitigated with a date and an "(Archived)" finding opens at the correct severity.
- **Alerts.** `--notify telegram,slack,discord,webhook` sends the verdict, counts and the
  secrets to fix first, with links to the DefectDojo test and the CI run. Configuration
  comes only from environment variables; tokens never appear in output or error messages;
  repository text is escaped per target and Discord mentions are disabled.
- **Dashboard.** A local FastAPI dashboard shows exposure-split charts, a commit timeline
  and each finding's lifecycle, and can start a scan from a pasted URL (clone, scan,
  reports, DefectDojo, alert). Scan requests require a custom header, a loopback `Host` and
  `Origin` (cross-site requests and DNS rebinding are refused), one scan runs at a time, and
  keys never reach the browser.
- **CI/CD.** Exit codes 0 / 1 / 2, SARIF for GitHub code scanning, a reusable GitHub Action
  and pinned-image templates for GitHub Actions, GitLab CI and Jenkins.

### 3.9 Security and ethical considerations of the tool

1. **Masking everywhere:** `first4****last2` and SHA-256 fingerprints only; snippets mask
   every match; PEM snippets show only the header; a test checks every output format.
2. **Fingerprint caveat:** the SHA-256 of a weak password can be dictionary-attacked, so
   reports are confidential; SARIF carries only an id derived from fingerprint and path.
3. **In memory only:** raw values live in a scanner-private dictionary cleared in a
   `finally` block.
4. **Opt-in networking with timeouts:** breach, OSV, verification, DefectDojo and alerts
   run only when requested; failures degrade to a warning.
5. **k-anonymity** for HIBP with response padding.
6. **Responsible verification:** `--verify` is off by default, prints an authorization
   warning, and is documented for owned or authorized credentials only.
7. **Authorized use:** a defensive tool with no bulk-search or credential-export feature;
   the team scanned only public benchmark repositories, its own repositories and projects
   it had permission to test.
8. **Secure-by-design artifacts:** localhost-only dashboard with strict CSP and
   `textContent` rendering, injection-safe GitHub Action inputs, runtime-generated test
   secrets so the repository passes GitHub push protection.

### 3.10 Limitations and threats to validity

- **Detection trade-off:** pattern and entropy detection can miss unusual formats; formats
  without a key name and password hashes are not reported.
- **Exposure scope is configurable.** The default checks HEAD and branch tips; tag tips
  require `exposure_refs: all`, and a safety cap limits unusually large ref sets.
- **Coverage of intelligence:** password and account breach checks are opt-in and depend on
  public/offline providers; liveness checks cover a limited provider set.
- **Evaluation bias:** filters were tuned on some measured corpora. The synthetic
  head-to-head comparison with Gitleaks and TruffleHog is reproducible. All public findings of
  the three tools were triaged by hand. Before tuning, LeakLens' precision was 0.520 against
  0.667 for Gitleaks and 0.711 for TruffleHog. LeakLens found the most real secrets: 65
  distinct, against 28 and 27. After the filters built from that triage, its precision is
  0.774, which is optimistic because they were tuned on the same corpus; they were checked on
  five repositories outside the benchmark. Two later changes are not in these numbers:
  low-confidence generic findings are now `low` (on the public corpus the `--fail-on high`
  gate went from 70 TP + 8 FP to 70 TP + 5 FP), and `pass` is now a password key segment
  (+17 findings on the benchmark and five extra repositories, among them planted secrets in
  leaky-repo and GitGuardian's sample_secrets, 0 removed). By default LeakLens does not scan `node_modules/`
  and `vendor/`, which is where TruffleHog found 8 secrets that LeakLens did not report. Peak memory was measured (150-163 MiB on the
  larger repositories, between Gitleaks and TruffleHog).
- **Scale:** not yet benchmarked on histories of 50,000+ commits.

---

## 4. Literature Review and Referenced Sources

### 4.1 What is already known

Secret leakage in repositories is well documented. Sinha et al. (MSR 2015) showed that API
keys are routinely committed to public Java projects and proposed detection and repair
heuristics. Meli et al. (NDSS 2019) measured leakage at GitHub scale: over 100,000
repositories leaked secrets, thousands of new unique secrets appeared daily, and most leaks
were not removed, or were "removed" in a later commit while staying in history. Industry
telemetry confirms growth: GitGuardian counted 12.8 million new secrets in public commits in
2023. Basak et al. (SecDev 2022) catalogued practices for secret management in software
artifacts, recommending secret managers, scanning in pipelines and rotation after exposure,
and later published SecretBench (MSR 2023), a labelled dataset of real secrets, showing
how hard it is to evaluate detectors without ground truth. Saha et al. (COMSNETS 2020) showed
that rule-based scanners produce many false positives and that context features reduce
them, a result our own triage reproduced with deterministic filters.

### 4.2 Existing technologies

| Capability | gitleaks | TruffleHog (OSS) | detect-secrets | GitHub secret scanning | **LeakLens** |
|---|---|---|---|---|---|
| Full Git history | Yes | Yes | Baseline of current files | Yes (GitHub-hosted only) | **Yes** (all refs, streamed) |
| Rules / detectors | ~150+ | 800+ | plugins | partner patterns | 37 (YAML, documented, context-gated) |
| Entropy | Yes | Limited | Yes | No | **Yes**, length-aware |
| Liveness verification | No | **Yes (default on)** | No | some partners | Opt-in only, 3 providers |
| Active vs archived prioritization | No | No | No | Partially (alert state) | **Yes** |
| Impact radius (commits, authors, days) | No | No | No | No | **Yes** |
| Breach-corpus check (k-anonymity) | No | No | No | No | **Yes** (passwords) |
| Exposure-aware remediation | No | No | No | Generic docs | **Yes**, per secret type |
| DefectDojo import / chat alerts | Report files | Enterprise | No | Native UI | **Yes** (auto-created context; Telegram, Slack, Discord, webhook) |
| Platform | Any | Any | Any | GitHub only | Any, offline |

Commercial platforms (GitGuardian, TruffleHog Enterprise) offer alerting and dashboards;
the open-source CLIs write report files and leave notification to the pipeline.

### 4.3 Techniques and methodologies

- **Pattern matching** on provider formats (`AKIA` + 16 for AWS key ids, `ghp_` + 36 for
  GitHub tokens) is precise because providers design prefixes for scanning.
- **Entropy** (Shannon, 1948) finds keys of unknown providers but is noisy alone; length-aware
  thresholds and charset rules are standard mitigations.
- **Context and machine learning**: variable names, file types and learned classifiers
  reduce false positives (Saha et al. 2020).
- **Verification** against provider APIs (TruffleHog) proves validity but sends the
  credential to the provider; LeakLens makes it opt-in for ethical reasons.
- **k-anonymity** (Sweeney 2002), as used by the Pwned Passwords range API, lets a client
  test a password against a breach corpus while revealing only a 5-character hash prefix.

### 4.4 Industry standards and best practices

- **MITRE CWE-798** *Use of Hard-coded Credentials* and **MITRE ATT&CK T1552.001**
  *Credentials in Files*: the weakness and the attacker technique LeakLens addresses.
- **OWASP Secrets Management Cheat Sheet:** centralize secrets, detect leaks in pipelines,
  rotate on exposure, never rely on deleting history.
- **NIST SP 800-218 (SSDF):** protect code from unauthorized access and tampering, and check
  for security issues automatically during development.
- **NIST SP 800-63B:** check passwords against lists of breached values; LeakLens'
  `--check-breach` applies this idea to passwords found in code.
- **OASIS SARIF 2.1.0:** the interchange format for static-analysis results used for GitHub
  code scanning.
- **Git history rewriting guidance** (git-filter-repo, BFG): purge after rotation, never
  instead of it.

### 4.5 Gaps addressed by this project

1. **Prioritization:** existing open-source tools report flat lists; LeakLens ranks by
   exposure (active vs archived), impact radius and external evidence.
2. **Privacy by design:** no full secret in any output; opt-in networking; k-anonymity.
3. **Operational integration without hosting:** DefectDojo lifecycle tracking, chat alerts
   and a local dashboard from a single CLI or container.
4. **Transparent false-positive handling:** every filter is documented, counted in the
   report and covered by a regression test, and measured on a public labelled corpus.

### 4.6 References

1. M. Meli, M. R. McNiece, B. Reaves. *How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories.* NDSS Symposium, 2019.
2. V. S. Sinha, D. Saha, P. Dhoolia, R. Padhye, S. Mani. *Detecting and Mitigating Secret-Key Leaks in Source Code Repositories.* IEEE/ACM MSR, 2015.
3. S. K. Basak, L. Neil, B. Reaves, L. Williams. *What are the Practices for Secret Management in Software Artifacts?* IEEE SecDev, 2022.
4. S. K. Basak, L. Neil, B. Reaves, L. Williams. *SecretBench: A Dataset of Software Secrets.* IEEE/ACM MSR, 2023.
5. A. Saha, T. Denning, V. Srikumar, S. K. Kasera. *Secrets in Source Code: Reducing False Positives using Machine Learning.* COMSNETS, 2020.
6. GitGuardian. *The State of Secrets Sprawl 2024.* https://www.gitguardian.com/state-of-secrets-sprawl-report-2024
7. U.S. Federal Trade Commission. *Uber Technologies, Inc.* revised proposed order (2018), regarding the 2016 breach.
8. Toyota Motor Corporation. *Notice of possible leakage of e-mail addresses* (T-Connect), October 2022.
9. Codecov. *Bash Uploader Security Update*, April 2021. https://about.codecov.io/security-update/
10. C. E. Shannon. *A Mathematical Theory of Communication.* Bell System Technical Journal, 1948.
11. L. Sweeney. *k-Anonymity: A Model for Protecting Privacy.* International Journal of Uncertainty, Fuzziness and Knowledge-Based Systems, 2002.
12. MITRE. *CWE-798: Use of Hard-coded Credentials.* https://cwe.mitre.org/data/definitions/798.html
13. MITRE ATT&CK. *T1552.001 Unsecured Credentials: Credentials In Files.* https://attack.mitre.org/techniques/T1552/001/
14. OWASP. *Secrets Management Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
15. NIST. *SP 800-218, Secure Software Development Framework (SSDF) Version 1.1*, 2022.
16. NIST. *SP 800-63B, Digital Identity Guidelines: Authentication and Lifecycle Management.*
17. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0*, 2020.
18. Have I Been Pwned. *Pwned Passwords API (range search, k-anonymity, padding).* https://haveibeenpwned.com/API/v3#PwnedPasswords
19. OSV. *OSV.dev API: querybatch.* https://google.github.io/osv.dev/api/
20. gitleaks. https://github.com/gitleaks/gitleaks · fake-leaks corpus: https://github.com/gitleaks/fake-leaks
21. TruffleHog. https://github.com/trufflesecurity/trufflehog
22. Yelp. detect-secrets. https://github.com/Yelp/detect-secrets
23. GitHub Docs. *About secret scanning* and *Push protection.* https://docs.github.com/code-security/secret-scanning
24. DefectDojo documentation: Generic Findings Import and `reimport-scan`. https://docs.defectdojo.com
25. Telegram Bot API. https://core.telegram.org/bots/api
26. git-filter-repo. https://github.com/newren/git-filter-repo · BFG Repo-Cleaner. https://rtyley.github.io/bfg-repo-cleaner/

---

## 5. Project Plan Reflection

### 5.1 Plan versus implementation

| Planned (hackathon / two-week roadmap) | Outcome |
|---|---|
| 24-hour MVP: history scan, rules + entropy, classification, JSON/HTML | Delivered, plus SARIF and the CI gate |
| Multi-repository engine | Delivered (`scan-multi`, parallel, combined gate) |
| HIBP / OSV / liveness checks | Delivered (opt-in), 3 liveness providers |
| Reusable GitHub Action and GitLab template | Delivered, plus Jenkins and a public Docker image |
| Dashboard v2 | Delivered (KPIs, timeline, lifecycle, light/dark); later extended with scanning from the browser |
| Evaluation corpus and precision/recall tables | Delivered: synthetic and public corpora, triage of all public findings of all three tools (LeakLens 0.520 -> 0.774 after filters, Gitleaks 0.667, TruffleHog 0.711; 158 -> 103 findings), peak memory |
| Head-to-head run against gitleaks and TruffleHog | Delivered with pinned tools and inputs; synthetic metrics reported in `docs/EVALUATION.md` |
| Baseline mode, pre-commit hook | Delivered: staged-only scan, safe hook lifecycle, strict reviewed-finding baseline and report/dashboard integration |
| Exposure across all branch tips, 0-100 risk score | Delivered with configurable ref scope, explainable factors and severity/risk policy gates |
| CI/CD Integrations v2 | Delivered: Code Quality, JUnit, GitLab template, sticky PR comment (verified on PR #29, posted by the self-scan job), non-publishing release dry-run and the tag-gated v1.0.0 release |
| Breach Intelligence v2 | Delivered: password counts/cache, offline database, opt-in account checks, reasons and regression coverage |
| Not planned, added on request | DefectDojo import with lifecycle tracking; Telegram / Slack / Discord / webhook alerts; browser-initiated scans; seven hackathon releases (v0.2.0 to v0.7.1) |

### 5.2 Technical learnings

- **History changes the threat model.** Designing around "active vs archived" made us
  separate *removal* from *revocation*, which became the core message of the tool.
- **Precision is earned on other people's code.** Our demo repository scored 100 % from the
  start; the first run on four public projects produced 527 findings. Only a triage loop on
  real code made the tool usable.
- **Every precision gain must be checked for recall.** Two filters that looked obviously
  right removed real secrets (a random Django key containing `(`, a key inside a Jinja
  template). A before/after comparison of every finding on all benchmark repositories caught
  both before release.
- **Integration semantics matter.** DefectDojo deduplicates on fields that excluded
  severity, so re-imports never upgraded a finding; putting the exposure into the title gave
  correct lifecycle tracking.
- **Platform details are product features.** Windows reserved ports (Hyper-V 8048-8247),
  PowerShell variable syntax, execution policy and path-length limits each broke a demo
  step until documented or worked around.

### 5.3 Professional learnings

- Writing for two audiences (developers and decision-makers) forced us to state results as
  outcomes ("rotate these first") rather than counts.
- A tool that handles secrets must be careful about its own outputs, logs, test data and
  error messages: tokens in URLs (Telegram) and test fixtures (GitHub push protection) were
  real risks we had to design out.
- Honest limitations and threats to validity make results more credible, not less.

### 5.4 Time management, performance and issues

The project was compressed into a 24-hour hackathon followed by an intensive capstone integration
period. Hackathon releases were cut as features stabilized (v0.2.0 to v0.7.1). Capstone work
used pull requests and was released as v1.0.0 through the tag-gated release pipeline, after a
non-publishing dry-run passed build, package validation and clean-wheel smoke testing. The
main time sinks were environment issues (Windows ports and paths, DefectDojo setup),
false-positive triage on public corpora, and late feature requests (alerts, browser scans).
One late issue was self-inflicted: a long-running dashboard process kept an older version in
memory and produced different numbers from the CLI until it was restarted, which looked like
inconsistent results.

### 5.5 Team dynamics and communication

Work was split by current capstone ownership (Appendix A), and conventions were written down early (`CONTRIBUTING.md`: Conventional Commits, tests
first for detection changes, no literal secrets). CI on every push (lint, tests on three
Python versions, demo scan, self-scan) acted as a shared definition of "done". Integration
happened through a shared account during the hackathon, so those commit identities do not
prove personal authorship. Capstone ownership therefore follows the approved plan, task
briefs, reviewed code and acceptance evidence rather than commit counts.

### 5.6 Challenges, risks and how they were addressed

| Challenge or risk | Strategy |
|---|---|
| The tool itself leaking secrets | Masking by construction (no model field for raw values), no-leak tests on every format, tokens only from environment variables and never in error messages |
| Test data blocked by GitHub push protection and our own self-scan | Fake secrets generated at runtime from split prefixes and a seeded RNG |
| Too many false positives on real code | Root-cause triage on public corpora, generic filters, regression tests, labelled corpus as a reference |
| Filters silently removing real secrets | Full before/after diff of findings on all benchmark repositories after each change |
| Live demo fragility (network, DefectDojo, ports, environment) | Step-by-step demo guide with expected output, offline demo repository, reserved-port override, documented recovery steps |
| Distribution without CI secrets for Docker Hub | Multi-architecture images built and pushed manually per release; CI still builds and smoke-tests every commit |
| Scope creep from new integration ideas | Integrations kept opt-in and isolated behind flags; evaluation items moved to the roadmap |

### 5.7 Opportunities for improvement

- Measure precision and recall on a labelled corpus that none of the filters were tuned on.
- Use pull requests per member with review, and a project board linking roadmap items to
  commits.
- Add a "what changed" check (version shown in every UI, restart after upgrade) to demos.
- Automate release publishing with protected CI secrets once the team owns the registry
  account.

### 5.8 Lessons on execution and leadership

Clear ownership plus a shared, automated definition of done (CI gate, self-scan) let six
people change the same codebase without dropping existing interfaces. Leadership required
separating historical roles from current assignments, stopping PR #16 for a reproducible
correctness defect, and keeping PR #17 open until its stated benchmark acceptance evidence
is complete. Measured claims and explicit limitations make the result defensible.

---

## Appendix A: Team Contributions

| Member | Role | Responsibilities (owned modules) |
|---|---|---|
| Lala Maharramli | Team Lead / Pre-commit and Baseline | Staged scanning, safe pre-commit hook lifecycle, baseline engine, baseline-aware reports/dashboard, coordination and acceptance evidence |
| Ali Azimzada | Core Architect / Breach Intelligence | Breach Intelligence v2, privacy-safe online/offline checks, account association, architecture and integration |
| Lala Aliyeva | Detection Rules Engineer | Detection Rules v2, provider patterns, runtime fakes, remediation guidance and GitHub/npm checksum validation |
| Khayyam Sharbatli | Benchmark and Evaluation | Deterministic corpus, tool normalization, accuracy/performance metrics and final integrated evaluation |
| Heydar Ibrahimov | Risk and Policy | Explainable 0–100 risk score, risk factors and risk-based policy across reports and CI |
| Fizuli Gasimov | Reporting and CI/CD | Code Quality/JUnit, GitLab template, GitHub Action/PR reporting and release engineering; original reporting work preserved historically |

## Appendix B: Reproducing the results

```bash
pip install -e ".[dev]"
pytest                                    # 477 passed, 1 skipped in v1.0.0; the skipped resource test needs psutil
bash scripts/make_demo_repo.sh ./demo-repo
leaklens scan ./demo-repo --format json,html,sarif --out reports/   # exit code 1 expected
leaklens dashboard --reports reports/
```

With Docker only:

```bash
docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens:1.0.0 scan .
docker compose up        # demo repo -> scan -> dashboard at http://localhost:8000
```

Public-repository evaluation:

```bash
for r in pallets/flask psf/requests expressjs/express tiangolo/fastapi; do
  git clone --bare "https://github.com/$r.git" "bench/repos/$(basename $r).git"
done
leaklens scan-multi bench/repos --format json --out bench/noise --fail-on none
leaklens scan https://github.com/Plazmaz/leaky-repo --out bench/truth --fail-on none
leaklens scan https://github.com/trufflesecurity/test_keys --out bench/truth --fail-on none
leaklens scan https://github.com/gitleaks/fake-leaks --out bench/truth --fail-on none
```
