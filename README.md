# LeakLens

**Git-History Secret Detection and Exposure Prioritization for DevSecOps**

[![LeakLens CI](https://github.com/lalamaharramli/LeakLens/actions/workflows/leaklens.yml/badge.svg)](https://github.com/lalamaharramli/LeakLens/actions/workflows/leaklens.yml)
[![Docker image](https://github.com/lalamaharramli/LeakLens/actions/workflows/docker.yml/badge.svg)](https://github.com/lalamaharramli/LeakLens/actions/workflows/docker.yml)
[![Docker Hub](https://img.shields.io/badge/docker-aliazmv%2Fleaklens-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/aliazmv/leaklens)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

LeakLens scans the **entire Git commit history** of a repository, across every branch and
tag, for hardcoded secrets: API keys, tokens, passwords and private keys. It combines 30
provider-specific regex rules with Shannon-entropy analysis and false-positive filters.
Each finding is classified by severity, confidence and impact. Every leak is labeled
**active** (still in `HEAD`, exploitable now) or **archived** (deleted from HEAD but still
recoverable from history), so teams rotate the most exposed credentials first. Opt-in
intelligence checks passwords against public breach data using k-anonymity, adds
supply-chain context from OSV.dev, and can verify token liveness. Results go to JSON, a
self-contained HTML report, SARIF for GitHub code scanning, and a FastAPI dashboard. A
reusable GitHub Action enforces a severity policy gate in CI/CD.

> Capstone project: *"LeakLens: Git-History Secret Detection and Exposure Prioritization
> for DevSecOps"*. Theme: Detecting Secrets and Leaked Credentials in Code and Repositories.

**Quick start** (only Docker needed, run inside the repository you want to check):

```bash
docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens scan .
```

---

## How it works

### 1. What a scan does

```
Git history ──► 1. Read ──► 2. Detect ──► 3. Filter ──► 4. Prioritize ──► 5. Report ──► gate
```

1. **Read.** `git log --all -p` is streamed and the lines *added* in every commit, on every
   branch and tag, are extracted.
2. **Detect.** 30 rules (AWS, GitHub, Stripe, Slack, Google, private keys, DB URIs,
   passwords and more) plus an entropy check that catches random-looking secrets with no
   known prefix.
3. **Filter.** False positives are dropped: placeholders (`password="changeme"`),
   variables (`${API_KEY}`, `$PWD`), code references (`os.environ["TOKEN"]`), test
   fixtures, allowlists and inline `# leaklens:ignore`.
4. **Prioritize.** Each secret is checked against the current `HEAD`:
   - **Active**: still in the code today. Most urgent, so severity is raised one level.
   - **Archived**: deleted later but still in history. Anyone with a clone can recover it,
     so it is never rated below `medium`.
   - Opt-in checks: breached passwords (HIBP, k-anonymity) and token liveness (`--verify`).
     Either one makes the finding `critical`.
5. **Report.** Terminal table, HTML, JSON and SARIF (GitHub Security tab). Secrets are
   **always masked** (`AKIA****7Q`) and never printed or stored in full.

The **policy gate** decides the exit code: with `--fail-on high`, any `high` or `critical`
finding returns exit code 1 and stops the pipeline. Exit 0 = clean, 2 = scan error.

### 2. How it is distributed

```
GitHub repository (source)                 Docker Hub (ready-to-run tool)
lalamaharramli/LeakLens   ──── build ────► aliazmv/leaklens  (public, amd64 + arm64)
                                                   ▲
                                                   │ docker pull
                                   developers, demos and CI pipelines
```

The image already contains Python, Git and LeakLens, so users install nothing and build
nothing: they pull the image and run it.

### 3. Ways to use it

| Who / where | How |
|---|---|
| Developer on a laptop | Copy [`bin/leaklens`](bin/leaklens) (Linux/macOS) or [`bin/leaklens.cmd`](bin/leaklens.cmd) (Windows) onto `PATH`, then run `leaklens scan .` in any repo |
| One-off check | `docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens scan .` |
| Presentation / demo | `docker compose up`: builds a demo repo with fake secrets, scans it and opens the dashboard at http://localhost:8000 |
| Another project's CI | Copy a file from [`examples/ci/`](examples/ci) (GitHub Actions, GitLab CI, Jenkins). Every push is scanned and the build fails if a secret is found |
| Contributors | `pip install -e ".[dev]"`, then `leaklens scan .` (see [Install](#install)) |

### 4. What runs automatically in this repository

On every push to GitHub:

- **LeakLens CI**: ruff, the full test suite on Python 3.11 to 3.13, a demo scan that
  must find the planted secrets, and a **self-scan** of LeakLens' own history that fails on
  `high` or above.
- **Docker image**: builds the image and smoke-tests it (lists the rules and scans this
  repo). Publishing to Docker Hub from CI is optional and only runs when the
  `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` secrets exist. Otherwise maintainers publish
  with `docker buildx build --platform linux/amd64,linux/arm64 -t aliazmv/leaklens:latest --push .`

**In one sentence:** the source lives on GitHub, the ready image lives on Docker Hub, and
anyone can pull it and check any repository, on a laptop or in a pipeline, with one
command: which secrets leaked, whether they are still active, and what to fix first.

---

## Features

### 24-hour hackathon MVP
- [x] Scan a single repository's **full Git history** (`git log --all -p`, streamed, constant memory)
- [x] Regex rule library (30 rules: AWS, GitHub, GitLab, Slack, Stripe, Google, Azure, Twilio, SendGrid, OpenAI, Anthropic, npm, PyPI, JWT, PEM private keys, DB URIs, generic passwords)
- [x] Entropy detector for unknown providers (base64 / hex charsets, length-aware thresholds)
- [x] False-positive reduction: placeholders, `{interpolation}`, code references, test paths, allowlists, inline `# leaklens:ignore`
- [x] Severity (critical/high/medium/low), confidence and impact metadata per finding
- [x] Masked secrets only (`first4****last2`) plus SHA-256 fingerprint. Full values are never stored or printed
- [x] Deduplication by fingerprint + file, with first-seen / last-seen commit tracking
- [x] JSON + HTML reports (+ SARIF 2.1.0) and a Rich terminal summary
- [x] Demo repository with planted fake secrets and an end-to-end test

### Final capstone (2 weeks)
- [x] **Active vs archived** exposure classification against the HEAD tree, plus impact radius (commits, authors, files, days exposed)
- [x] Multi-repository scanning engine (`scan-multi`, parallel workers, aggregated summary)
- [x] HIBP Pwned Passwords check via **k-anonymity** (only 5 hex chars of SHA-1 leave the machine)
- [x] OSV.dev lookup of pinned dependencies (supply-chain context)
- [x] Opt-in liveness verification (`--verify`) for GitHub, Slack and Stripe tokens
- [x] Reusable **GitHub Action** (`action.yml`) with policy gate, SARIF upload and job summary
- [x] **FastAPI dashboard**: repo overview, severity distribution, active vs archived, filters, remediation panel
- [x] Per-secret-type **remediation guides** (rotate, revoke, purge history, move to a vault)
- [ ] Benchmarks on large real-world repositories (see [ROADMAP](docs/ROADMAP.md))
- [ ] Pre-commit hook and incremental scans (`--since-last-scan` baseline)
- [ ] More liveness verifiers (AWS STS, OpenAI, SendGrid)

---

## Architecture

```mermaid
flowchart LR
    A["Target: path / git URL / repos.txt"] --> B["git/history.py<br/>streaming git log --all -p"]
    B -->|added lines per file| C[detectors/pipeline.py]
    C --> C1["regex.py<br/>30 rules + keyword prefilter + PEM"]
    C --> C2["entropy.py<br/>Shannon base64/hex"]
    C1 & C2 --> C3["filters.py<br/>placeholders, test paths, allowlist, ignore"]
    C3 --> D["scanner.py<br/>dedup fingerprint+file, first/last seen"]
    D --> E["git/exposure.py<br/>HEAD tree index: active vs archived"]
    E --> F["scoring/severity.py<br/>severity, confidence, impact radius"]
    F --> G{opt-in intel}
    G --> G1[intel/breach.py HIBP k-anon]
    G --> G2[intel/osv.py OSV.dev]
    G --> G3[intel/verify.py liveness]
    F --> H[remediation/guides.yaml]
    G1 & G2 & G3 & H --> I["ScanResult (masked values only)"]
    I --> R1[JSON] & R2[HTML] & R3[SARIF] & R4[Rich terminal]
    I --> P["reporting/policy.py<br/>--fail-on gate, exit 0/1/2"]
    R1 --> DB[dashboard/app.py FastAPI + SPA]
    R3 --> GH[GitHub code scanning]
```

Full details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Install

Requirements: Python 3.11+ and Git on `PATH`.

```bash
git clone https://github.com/lalamaharramli/LeakLens.git && cd LeakLens
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .                 # core CLI
pip install -e ".[dashboard]"    # + FastAPI dashboard
pip install -e ".[dev]"          # + pytest, ruff (contributors)
```

### Docker (nothing to install or build)

Only Docker is required; works the same on Linux, macOS and Windows. The public multi-arch
image (amd64 + arm64) [`aliazmv/leaklens`](https://hub.docker.com/r/aliazmv/leaklens) is
published by the maintainers; you only pull it. `.github/workflows/docker.yml` builds and
smoke-tests the image on every change (publishing from CI is optional, see the file).

**1. One-off run** (from inside the repository you want to scan):

```bash
docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens scan .     # Linux/macOS
docker run --rm -v "${PWD}:/src/repo" -w /src/repo aliazmv/leaklens scan .   # PowerShell
```

**2. Use it like an installed command.** The wrappers in [`bin/`](bin) run the image for
you, so `leaklens ...` works exactly as in [Usage](#usage):

```bash
# Linux/macOS/Git Bash
cp bin/leaklens ~/.local/bin/ && chmod +x ~/.local/bin/leaklens
cd my-repo && leaklens scan .            # reports in ./reports
```
```powershell
# Windows (PowerShell or cmd, no execution-policy change needed)
Copy-Item bin\leaklens.cmd $env:LOCALAPPDATA\Microsoft\WindowsApps\
cd my-repo; leaklens scan .
```

**3. CI pipelines.** Ready-to-copy files in [`examples/ci/`](examples/ci) pull the image and
fail the job on findings at or above `high`:

| CI | File | Copy to |
|---|---|---|
| GitHub Actions | [`github-actions.yml`](examples/ci/github-actions.yml) | `.github/workflows/leaklens.yml` |
| GitLab CI | [`gitlab-ci.yml`](examples/ci/gitlab-ci.yml) | merge into `.gitlab-ci.yml` |
| Jenkins | [`Jenkinsfile`](examples/ci/Jenkinsfile) | `Jenkinsfile` (agent with Docker) |

They pin `aliazmv/leaklens:0.1.0` for reproducible builds and need full history
(`fetch-depth: 0` / `GIT_DEPTH: "0"`).

**4. Demo + dashboard with Compose:**

```bash
docker compose up                  # demo repo -> scan -> dashboard at http://localhost:8000
TARGET=/path/to/repo docker compose run --rm scan              # scan your own repo
docker compose down -v             # stop and remove the demo volume
```

On Windows PowerShell set the target with `$env:TARGET="C:\path\to\repo"` first. Reports
land in `./reports`. The container runs as a non-root user and the dashboard is published
on `127.0.0.1` only (it has no auth). Contributors testing local changes rebuild the image
with `docker build -t aliazmv/leaklens:latest .`.

## Usage

```bash
# Scan the full history of a local repo (all branches and tags)
leaklens scan ./my-repo

# All report formats, custom output dir, stricter gate
leaklens scan ./my-repo --format json,html,sarif --out reports/ --fail-on medium

# Remote repository (bare clone into a temp dir, deleted afterwards)
leaklens scan https://github.com/org/repo.git

# Only recent history / cap commits
leaklens scan . --since 2025-01-01 --max-commits 500

# Opt-in intelligence (network, with timeouts and offline-safe fallback)
leaklens scan . --check-breach --check-osv
leaklens scan . --verify          # ONLY on repositories and credentials you own!

# Plain directory without git history
leaklens scan ./unpacked-source --no-git

# Many repositories (directory of repos or a repos.txt with paths/URLs)
leaklens scan-multi ./all-repos --workers 8 --format json,html,sarif --out reports/

# Re-render reports from JSON, list rules, launch the dashboard
leaklens report reports/my-repo.json --format html,sarif
leaklens rules list
leaklens dashboard --reports reports/     # http://127.0.0.1:8000
```

**Exit codes:** `0` = no findings at or above `--fail-on`, `1` = policy violation, `2` = error.

### Try the demo

```bash
bash scripts/make_demo_repo.sh ./demo-repo      # 16 commits, 14 planted FAKE secrets
leaklens scan ./demo-repo --format json,html,sarif --out reports/
```

## Sample output

```text
+--------------------------- LeakLens scan summary ---------------------------+
| demo-repo  (git-history, 16 commits, 55 added lines, 0.1s)                  |
| Findings: 14   critical: 6   high: 6   medium: 2   low: 0                   |
| Active (in HEAD): 8   Archived (history only): 6                            |
+-----------------------------------------------------------------------------+
 Severity  Rule                    Location                   Exposure  Secret      Commit
 CRITICAL  anthropic-api-key       app/ai.py:1                active    sk-a****AA  15d3edcb
 CRITICAL  aws-secret-access-key   app/settings.py:2          active    OAYG****9D  803d7a88
 CRITICAL  stripe-live-secret-key  .env:2                     archived  sk_l****gC  b1cc8d39
 CRITICAL  stripe-live-secret-key  app/payments.py:1          archived  sk_l****af  a9d58031
 HIGH      github-pat              .env:1                     archived  ghp_****P4  b1cc8d39
 HIGH      private-key             deploy/id_ed25519:1        archived  a5kz****6J  79aa16bc
 MEDIUM    generic-high-entropy    app/signing.py:1           active    uT5D****is  0430e8d7
 ...
Policy gate FAILED: 12 finding(s) at or above 'high'.
```

Each finding includes an impact narrative, for example:

> *Signs AWS API requests. Together with the access key ID it gives full programmatic
> control within the IAM policy... ACTIVE: still present in HEAD (app/settings.py:2);
> anyone who can read the current code can use it right now. Radius: 1 commit(s),
> 1 author(s), 1 file(s), exposed for 681 day(s).*

## Severity policy

| Step | Rule |
|---|---|
| Base | From the rule (what the credential can do), e.g. AWS secret = critical, Google key = medium |
| Active in HEAD | Raised **one level** |
| Archived (history only) | At least **medium**, because the history is still public |
| Breached (HIBP) or verified live | **Critical** |
| Confidence | Lowered for test/fixture paths and low-entropy generic matches |

## CI usage (GitHub Actions)

```yaml
name: secret-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # SARIF upload
jobs:
  leaklens:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # REQUIRED: scan the full history
      - uses: lalamaharramli/LeakLens@v0.1.0
        with:
          fail-on: high             # critical|high|medium|low|none
          format: json,html,sarif
          check-breach: "false"
```

The action installs LeakLens, scans the repository, uploads SARIF to code scanning and the
reports as an artifact, writes a Markdown job summary, and fails the job on policy
violations. Inputs reach the shell only through environment variables, which prevents
script injection. This repository dogfoods it in
[`.github/workflows/leaklens.yml`](.github/workflows/leaklens.yml).

## Report formats

| Format | File | Purpose |
|---|---|---|
| JSON | `reports/<repo>.json` | Machine-readable `ScanResult` (findings, summary, settings, advisories); dashboard input |
| HTML | `reports/<repo>.html` | Self-contained, offline report: summary cards, severity bar, filters (severity, exposure, category, search), expandable impact + remediation |
| SARIF 2.1.0 | `reports/<repo>.sarif` | GitHub code scanning alerts with `security-severity` |
| Markdown | `$GITHUB_STEP_SUMMARY` | CI job summary (written automatically inside GitHub Actions) |
| Multi-repo | `reports/leaklens-multi-summary.json` | Aggregated `scan-multi` results |

## Configuration

Put a `.leaklens.yml` at the repository root (see the [example](.leaklens.yml)): gate
threshold, entropy thresholds, excluded paths, and an allowlist by fingerprint, path, rule,
regex or commit. Suppress a single line with `# leaklens:ignore`
(`pragma: allowlist secret` and `gitleaks:allow` are also honored).

## Security notes

- **No full secrets anywhere.** Reports, terminal output, SARIF, the dashboard and logs only
  contain `secret_masked` (first 4 + `****` + last 2; less for short values) and a
  SHA-256 fingerprint. Raw values exist only in memory during a scan.
- **Fingerprint caveat:** a SHA-256 of a *weak password* can be brute-forced by
  dictionary. Treat reports as confidential.
- **All network features are opt-in** (`--check-breach`, `--check-osv`, `--verify`), use
  timeouts, and degrade to `unknown` when offline. Nothing is sent by default.
- **k-anonymity:** the HIBP check sends only the first 5 hex characters of the SHA-1 hash
  and asks for response padding.
- **`--verify` contacts the provider with the credential.** Use it only on repositories and
  credentials you own or are authorized to test. The CLI prints a warning.
- The dashboard binds to `127.0.0.1`, sends a strict CSP, and renders all repository text
  with `textContent`.
- Tests and the demo build fake secrets at runtime, so this repository contains no literal
  secrets and passes GitHub push protection.

## Project structure

```text
leaklens/
  cli.py                  Typer CLI: scan, scan-multi, report, dashboard, rules list
  config.py               .leaklens.yml loading (thresholds, allowlist, excludes)
  models.py               Pydantic Finding, ScanResult, RepoSummary
  scanner.py              orchestration: history -> detect -> dedup -> exposure -> score
  multi.py                multi-repository engine
  masking.py              masking, fingerprints, line redaction
  fakes.py / demo.py      runtime fake-secret generators and demo repo builder
  git/history.py          streaming git log parser, HEAD blob reader
  git/exposure.py         active vs archived (HEAD tree index)
  detectors/rules.yaml    rule library
  detectors/regex.py      rule engine, keyword prefilter, PEM reassembly
  detectors/entropy.py    Shannon entropy + generic high-entropy detector
  detectors/filters.py    false-positive reduction
  detectors/pipeline.py   combines detectors + filters
  scoring/severity.py     severity, impact radius, impact narrative
  intel/breach.py         HIBP k-anonymity
  intel/osv.py            OSV.dev batch queries
  intel/verify.py         opt-in liveness checks
  reporting/              json_report, html_report (+templates), sarif, terminal, markdown, policy
  remediation/            guides.yaml + guides.py
  dashboard/              app.py (FastAPI) + static/ (index.html, app.js, style.css)
tests/                    pytest suite (unit, integration, end-to-end, offline intel mocks)
scripts/make_demo_repo.sh demo repository builder
action.yml                reusable GitHub Action
.github/workflows/        CI: lint, tests, demo scan, self-scan gate
docs/                     architecture, rules, roadmap, demo script, presentation, final report
```

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for the 2-week, day-by-day plan with owners.
Other documents: [Architecture](docs/ARCHITECTURE.md) · [Adding rules](docs/RULES.md) ·
[Demo script](docs/DEMO.md) · [Phase 1 presentation](docs/phase1-presentation.md) ·
[Final report](docs/final-report.md) · [Contributing](CONTRIBUTING.md)

## Team & Contributions
| Member | Role | Responsibilities (owned modules) |
|---|---|---|
| Lala Maharramli | Team Lead / Core Architect | Overall architecture, CLI (`cli.py`, `config.py`), Git history engine (`git/history.py`), integration, code reviews, release |
| Lala Aliyeva | Detection Rules Engineer | Regex rule library (`detectors/rules.yaml`, `detectors/regex.py`), provider-specific patterns, `docs/RULES.md` |
| Khayyam Sharbatli | Entropy & Quality Engineer | Entropy analysis (`detectors/entropy.py`), false-positive filters (`detectors/filters.py`), test suite, demo repo script |
| Heydar Ibrahimov | Risk & Threat Intelligence | Severity/impact scoring (`scoring/`), active vs archived exposure (`git/exposure.py`), breach/OSV/verification (`intel/`) |
| Fizuli Gasimov | Reporting & CI/CD Engineer | JSON/HTML/SARIF reports (`reporting/`), GitHub Actions workflow and reusable action, policy gates |
| Ali Azimzada | UX, Dashboard & Documentation | Dashboard (`dashboard/`), HTML report UX, remediation guides (`remediation/`), presentation and final report |

## License

[MIT](LICENSE). LeakLens is a defensive tool. Scan only repositories you are authorized to assess.
