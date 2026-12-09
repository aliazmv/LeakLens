# LeakLens

**Git-History Secret Detection and Exposure Prioritization for DevSecOps**

[![LeakLens CI](https://github.com/aliazmv/LeakLens/actions/workflows/leaklens.yml/badge.svg)](https://github.com/aliazmv/LeakLens/actions/workflows/leaklens.yml)
[![Docker image](https://github.com/aliazmv/LeakLens/actions/workflows/docker.yml/badge.svg)](https://github.com/aliazmv/LeakLens/actions/workflows/docker.yml)
[![Docker Hub](https://img.shields.io/badge/docker-aliazmv%2Fleaklens-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/aliazmv/leaklens)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

LeakLens scans the **entire Git commit history** of a repository, across every branch and
tag, for hardcoded secrets: API keys, tokens, passwords and private keys. It combines 37
provider-specific regex rules with Shannon-entropy analysis and false-positive filters.
Each finding is classified by severity, confidence and impact. Every leak is labeled
**active** (still in `HEAD`, exploitable now) or **archived** (deleted from HEAD but still
recoverable from history), so teams rotate the most exposed credentials first. Opt-in
intelligence checks passwords against public breach data using k-anonymity, adds
supply-chain context from OSV.dev, and can verify token liveness. Results go to JSON, a
self-contained HTML report, SARIF for GitHub code scanning, and a FastAPI dashboard. A
reusable GitHub Action enforces a severity policy gate in CI/CD.

> ### 🛡️ Capstone Project Theme Guide
> **Theme Title:** Detecting Secrets and Leaked Credentials in Code and Repositories  
> **Description:** Develop a DevSecOps scanner that meticulously analyzes source-code repositories and the complete Git commit history. The goal is to identify hardcoded secrets such as API keys, tokens, passwords, and private certificates by employing entropy and regex rules. The scanner will also verify leaked credentials against open breach databases, prioritize active threats, and ensure automated CI/CD pipeline gating.

**Quick start** (only Docker needed, run inside the repository you want to check):

```bash
docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens scan .       # Linux / macOS / Git Bash
```
```powershell
docker run --rm -v "${PWD}:/src/repo" -w /src/repo aliazmv/leaklens scan .     # Windows PowerShell
```

Want to run the full presentation demo (live scan into DefectDojo + dashboard)? See
[docs/DEMO.md](docs/DEMO.md).

---

## How it works

### 1. What a scan does

```
Git history ──► 1. Read ──► 2. Detect ──► 3. Filter ──► 4. Prioritize ──► 5. Report ──► gate
```

1. **Read.** `git log --all -p` is streamed and the lines *added* in every commit, on every
   branch and tag, are extracted.
2. **Detect.** 47 rules (AWS, GitHub, Stripe, Square, Shopify, Slack, Google, private keys, DB and URL credentials,
   passwords and more) plus an entropy check that catches random-looking secrets with no
   known prefix.
3. **Filter.** False positives are dropped: placeholders (`password="changeme"`),
   variables (`${API_KEY}`, `$PWD`), code references (`os.environ["TOKEN"]`), test
   fixtures, allowlists and inline `# leaklens:ignore`.
4. **Prioritize.** Each secret is checked against the current `HEAD` and the tip of every
   branch (and, with `exposure_refs: all`, every tag):
   - **Active**: still in the code today, in `HEAD` or on a branch such as an unmerged
     `feature/*` or `release/1.x` (shown as `active@feature/x`). Most urgent, so severity
     is raised one level.
   - **Archived**: deleted from every tip but still in history. Anyone with a clone can
     recover it, so it is never rated below `medium`.
   - Opt-in checks: breached passwords (HIBP, k-anonymity, cached or fully offline), breached
     accounts next to leaked passwords (XposedOrNot / HIBP v3), with the reasons explained in
     every report ([docs/BREACH.md](docs/BREACH.md)), and token liveness (`--verify`).
     Either one makes the finding `critical`.
5. **Report.** Terminal table, HTML, JSON and SARIF (GitHub Security tab). Secrets are
   **always masked** (`AKIA****7Q`) and never printed or stored in full.

The **policy gate** decides the exit code: with `--fail-on high`, any `high` or `critical`
finding returns exit code 1 and stops the pipeline. Exit 0 = clean, 2 = scan error.

### 2. How it is distributed

```
GitHub repository (source)                 Docker Hub (ready-to-run tool)
aliazmv/LeakLens   ──── build ────► aliazmv/leaklens  (public, amd64 + arm64)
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
| One-off check | `docker run ... aliazmv/leaklens scan .` (see Quick start; PowerShell needs `${PWD}`) |
| Python, no Docker | `pip install -e ".[dashboard]"` in a clone, then `leaklens scan .` (see [Install](#install), option B) |
| Presentation / demo | `docker compose up`: builds a demo repo with fake secrets, scans it and opens the dashboard at http://localhost:8000. Live scan into DefectDojo: [docs/DEMO.md](docs/DEMO.md) |
| Another project's CI | Copy a file from [`examples/ci/`](examples/ci) (GitHub Actions, GitLab CI, Jenkins). Every push is scanned and the build fails if a secret is found |
| Browser only | `leaklens dashboard`: paste a repository URL into **Scan a repository**; the result appears in the dashboard and, if configured, in DefectDojo and Telegram |
| Phone / team chat | `--notify telegram` (or `slack`, `discord`, `webhook`): the verdict and the secrets to fix first arrive as a message (see [Alerts](#alerts-telegram-slack-discord-webhook)) |
| Contributors | `pip install -e ".[dev]"`, see [CONTRIBUTING.md](CONTRIBUTING.md) |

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

## Capstone MVP Expectations & Fulfillment

### 24-Hour Hackathon MVP Expectations
- [x] **Repository Scanning:** Analyze a single repository's full Git commit history across all branches and tags (`git log --all -p`, streamed with constant memory overhead).
- [x] **Secret Detection:** Identify hardcoded API keys, tokens, passwords, and private certificates using 47 provider-specific regex rules and Shannon entropy heuristics for high-entropy secrets without known prefixes.
- [x] **Findings Classification:** Categorize findings with severity levels (`critical`, `high`, `medium`, `low`), confidence scores (0..1), and impact metadata (blast radius, compromised capabilities).
- [x] **Report Generation:** Generate structured machine-readable JSON reports, self-contained interactive HTML dashboards, SARIF 2.1.0 (for GitHub code scanning), and formatted Rich terminal summaries. Masked secrets only (`first4****last2`); raw secrets are never persisted.

### Final Project MVP Expectations
- [x] **Multi-Repository Detection Engine:** Engine capable of scanning multiple repositories concurrently (`leaklens scan-multi`), supporting directories or `repos.txt`, producing per-repo reports and an aggregated `leaklens-multi-summary.json`.
- [x] **Credential Cross-Checking:** Compare leaked credentials against open breach databases (Have I Been Pwned Pwned Passwords via privacy-preserving **k-anonymity**, with breach counts, a 7-day cache and an offline `--breach-db` mode; opt-in account checks via XposedOrNot / HIBP v3 with breach names, dates and leaked data types; see [docs/BREACH.md](docs/BREACH.md)) and cross-check pinned dependencies against OSV.dev advisories, with opt-in live token verification (`--verify`).
- [x] **Exposure Prioritization:** Differentiate between **active** exposures (present in current `HEAD` or at any branch tip, exploitable immediately) and **archived** exposures (deleted from HEAD but recoverable from history), escalating severity accordingly and quantifying blast-radius impact (commits, authors, files, days exposed).
- [x] **CI/CD Integration:** Enforce automated policy gates in CI/CD pipelines via a reusable **GitHub Action** (`action.yml`) with configurable failure thresholds (`--fail-on critical|high|medium`), standard exit codes (`0` clean, `1` breach, `2` error), and ready-to-use GitLab CI / Jenkins templates.
- [x] **Results Dashboard:** Provide a modern web-based results dashboard (FastAPI + client-side rendered SPA) with real-time filtering, repository overviews, and actionable, provider-specific remediation guides (`remediation/guides.yaml`).

### Capstone additions (v1.0.0)
- [x] **Prevention:** `leaklens scan --staged` and `leaklens install-hook` block a secret before it is committed; works with the pre-commit framework (`.pre-commit-hooks.yaml`), Git Bash and Docker.
- [x] **Baselines:** `leaklens baseline create/update/show` records reviewed findings, so only new leaks fail the gate.
- [x] **Risk score:** an explainable 0-100 score per finding and a `--fail-on-risk` gate ([docs/RISK.md](docs/RISK.md)).
- [x] **Detection Rules v2:** 47 rules (10 new providers) and GitHub/npm checksum validation ([docs/RULES.md](docs/RULES.md)).
- [x] **CI/CD Integrations v2:** GitLab Code Quality and JUnit reports, an include-able GitLab template, a sticky GitHub PR comment and a tag-gated release pipeline ([docs/CI.md](docs/CI.md), [docs/RELEASE.md](docs/RELEASE.md)).
- [x] **Evaluation:** a reproducible benchmark against Gitleaks and TruffleHog with every public finding triaged by hand ([docs/EVALUATION.md](docs/EVALUATION.md)).

---

## Architecture

```mermaid
flowchart LR
    A["Target: path / git URL / repos.txt / staged index"] --> B["git/history.py<br/>streaming git log --all -p or staged diff"]
    B -->|added lines per file| C[detectors/pipeline.py]
    C --> C1["regex.py<br/>47 rules + keyword prefilter + PEM"]
    C --> C2["entropy.py<br/>Shannon base64/hex"]
    C1 & C2 --> C3["filters.py<br/>placeholders, test paths, allowlist, ignore"]
    C3 --> D["scanner.py<br/>dedup fingerprint+file, first/last seen"]
    D --> E["git/exposure.py<br/>HEAD + branch tip index: active vs archived"]
    E --> F["scoring/severity.py + risk.py<br/>severity, confidence, impact, 0-100 risk"]
    F --> G{opt-in intel}
    G --> G1["intel/breach.py + accounts.py<br/>Pwned Passwords, account breaches"]
    G --> G2[intel/osv.py OSV.dev]
    G --> G3[intel/verify.py liveness]
    F --> H[remediation/guides.yaml]
    G1 & G2 & G3 & H --> I["ScanResult (masked values only)"]
    I --> BL["baseline.py<br/>reviewed findings marked baselined"]
    BL --> R1[JSON] & R2[HTML] & R3[SARIF] & R4[Rich terminal] & R5["Code Quality / JUnit / PR comment"]
    BL --> P["reporting/policy.py<br/>--fail-on / --fail-on-risk gate, exit 0/1/2"]
    R1 --> DB[dashboard/app.py FastAPI + SPA]
    R3 --> GH[GitHub code scanning]
```

Full details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Prerequisites

| Tool | Version | Needed for | Download | Check |
|---|---|---|---|---|
| **Git** | any recent | everything (LeakLens reads Git history) | https://git-scm.com/downloads | `git --version` |
| **Python** | 3.11 or newer | install option B, dashboard, live demo | https://www.python.org/downloads/ (Windows: tick *Add python.exe to PATH*) | `python --version` |
| **Docker Desktop** | recent; Compose 2.24 or newer | install option A, `docker compose` demo, DefectDojo | https://www.docker.com/products/docker-desktop/ (Windows: uses WSL 2) | `docker --version` and `docker compose version` |

- **Just scanning** needs only one of them: Docker (option A) *or* Python + Git (option B).
- **The full demo with DefectDojo** needs all three, about **8 GB RAM** (DefectDojo uses ~3 GB
  while running), about **5 GB of free disk** and internet for the first download.
- Windows commands in this README are for **PowerShell**; Linux/macOS equivalents are given
  next to them.

## Install

Two ways; both give the same `leaklens` command.

| | A. Docker | B. Python |
|---|---|---|
| Needs | Docker | Python 3.11+ and Git |
| Best for | trying it, CI pipelines | the dashboard and the live DefectDojo demo on a laptop |

### A. Docker (nothing to install or build)

The ready image [`aliazmv/leaklens`](https://hub.docker.com/r/aliazmv/leaklens) is pulled on
first run.

**Step 1. Install the `leaklens` command** (one time):

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/aliazmv/LeakLens/main/bin/leaklens -o ~/.local/bin/leaklens
chmod +x ~/.local/bin/leaklens
```
```powershell
# Windows (PowerShell)
iwr https://raw.githubusercontent.com/aliazmv/LeakLens/main/bin/leaklens.cmd -OutFile $env:LOCALAPPDATA\Microsoft\WindowsApps\leaklens.cmd
```

**Step 2. Scan a repository:**

```bash
cd my-repo
leaklens scan .          # reports are written to ./reports
```

That's it. Every command in [Usage](#usage) now works the same way.

**Without installing anything**, run the image directly (as in Quick start; in PowerShell
write `"${PWD}:/src/repo"`, because `"$PWD:..."` is a parse error there).

With Docker the current folder is mounted into the container, so scan `.` or a URL, not a
path outside the folder. To reach a DefectDojo on the same machine from the container, use
`DD_URL=http://host.docker.internal:<port>`.

**In CI**, copy a ready file from [`examples/ci/`](examples/ci):
[GitHub Actions](examples/ci/github-actions.yml) ·
[GitLab CI](examples/ci/gitlab-ci.yml) · [Jenkins](examples/ci/Jenkinsfile).

**Demo + dashboard** (clone this repo first):

```bash
docker compose up        # demo repo -> scan -> dashboard at http://localhost:8000
docker compose down -v   # stop
```

### B. Python (no Docker)

```powershell
git clone https://github.com/aliazmv/LeakLens.git leaklens
cd leaklens
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"     # Linux/macOS: .venv/bin/python
.\.venv\Scripts\leaklens.exe --version
```

On Windows, call `.\.venv\Scripts\leaklens.exe` directly (no need to activate the venv;
`Activate.ps1` is often blocked by the execution policy). On Linux/macOS use
`source .venv/bin/activate` and then `leaklens`. Try it on the built-in demo:

```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo        # 16 commits, 14 FAKE secrets
.\.venv\Scripts\leaklens.exe scan demo-repo --format json,html --out reports
.\.venv\Scripts\leaklens.exe dashboard --reports reports        # http://127.0.0.1:8000
```

> Contributors who want to change the code: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Full demo, step by step: scan → DefectDojo → dashboard

Everything needed to reproduce the presentation on a fresh computer, with nothing but this
README. Commands are for **Windows PowerShell**; Linux/macOS equivalents are in the comments.

**You need:** Git, Python 3.11+ and Docker Desktop, see [Prerequisites](#prerequisites)
(Docker running). About 15 minutes the first time, mostly the DefectDojo download.

### Step 1. Install LeakLens (one time)

```powershell
cd $HOME                                   # Linux/macOS: cd ~
git clone https://github.com/aliazmv/LeakLens.git leaklens
cd leaklens
python -m venv .venv                       # Linux/macOS: python3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"      # Linux/macOS: .venv/bin/pip install -e ".[dashboard]"
.\.venv\Scripts\leaklens.exe --version     # Linux/macOS: .venv/bin/leaklens --version
```

On Linux/macOS replace `.\.venv\Scripts\leaklens.exe` with `.venv/bin/leaklens` in every
command below.

### Step 2. Install DefectDojo (one time)

[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) is the open-source
vulnerability management platform the findings are sent to. Use its official Docker setup:

```powershell
cd $HOME
git -c core.longpaths=true clone --depth 1 https://github.com/DefectDojo/django-DefectDojo.git defectdojo
cd defectdojo
```

`core.longpaths` matters on Windows: some DefectDojo test files have very long names, and
without it the clone stops with "Filename too long" in deeper folders.

Publish DefectDojo on **127.0.0.1:9080** (localhost only). On Windows this is required:
Hyper-V usually reserves ports 8048-8247, so the default 8080 fails with "An attempt was
made to access a socket in a way forbidden by its access permissions". Create the file
`docker-compose.override.yml` next to DefectDojo's `docker-compose.yml`:

```powershell
@"
services:
  nginx:
    ports: !override
      - "127.0.0.1:9080:8080"
"@ | Set-Content -Encoding ascii docker-compose.override.yml
```
```bash
# Linux/macOS
cat > docker-compose.override.yml <<'EOF'
services:
  nginx:
    ports: !override
      - "127.0.0.1:9080:8080"
EOF
```

Start it (the first time downloads about 3 GB and takes 5-10 minutes):

```powershell
docker compose up -d
docker compose logs initializer | Select-String "Admin password"      # Linux/macOS: | grep "Admin password"
```

If the password line is not there yet, wait a minute and run the second command again (the
initializer needs 2-3 minutes). **Write the password down.** Then:

1. Open http://127.0.0.1:9080 and log in as **admin** with that password.
2. User menu (top right) → **API v2 Key** → copy the key.

### Step 3. Live scan into DefectDojo

In a PowerShell window in the LeakLens folder (keep this window for the demo):

```powershell
cd $HOME\leaklens
$env:DD_URL = "http://127.0.0.1:9080"       # Linux/macOS: export DD_URL=http://127.0.0.1:9080
$env:DD_API_KEY = "<the API v2 key>"        # Linux/macOS: export DD_API_KEY=<the API v2 key>

.\.venv\Scripts\leaklens.exe scan https://github.com/trufflesecurity/test_keys --format json,html --out reports\live --defectdojo
```

Expected: 7 commits scanned, **5 findings (4 critical, 1 high; 3 active, 2 archived)**,
`Policy gate FAILED` (exit code 1: in CI the build would stop), then
`DefectDojo: 5 findings in asset 'test_keys' ... {'imported': 5}` and an `Open:` link.
`trufflesecurity/test_keys` is a public repository published for testing secret scanners;
its keys are deactivated.

### Step 4. Show it in DefectDojo

In the browser: sidebar **Assets → All Assets → test_keys → Findings**. DefectDojo 3.x calls
products *Assets* and product types *Organizations*; the asset, its engagement and test, and
the `LeakLens` organization were created by the upload. Open a finding: *Description*
(masked value, file, first commit), *Severity Justification* (active vs archived, days
exposed) and *Mitigation* (rotate, remove, purge history).

Run the same command again: `{'created': 0, ..., 'untouched': 5}`, no duplicates. To show the
creation again later, delete the asset (asset page → Delete) **a few minutes before**:
DefectDojo deletes in the background.

### Step 5. LeakLens dashboard

```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo
@"
demo-repo
https://github.com/Plazmaz/leaky-repo.git
https://github.com/trufflesecurity/test_keys.git
https://github.com/GitGuardian/sample_secrets.git
https://github.com/dustin-decker/secretsandstuff.git
https://github.com/OWASP/NodeGoat.git
https://github.com/OWASP/railsgoat.git
"@ | Set-Content -Encoding ascii showcase.txt
.\.venv\Scripts\leaklens.exe scan-multi showcase.txt --workers 4 --format json,html --out reports\showcase --fail-on none
.\.venv\Scripts\leaklens.exe dashboard --reports reports\showcase
```

Open http://127.0.0.1:8000 (`?theme=light` for projectors): 7 repositories, 179 findings,
a timeline of when the secrets were committed, and per finding its lifecycle (committed →
still in the code / deleted but in history → next step). Stop with Ctrl+C. The dashboard
shows every report in the folder, so keep private scans out of `reports\showcase`.

Everything on one screen: start the dashboard in the PowerShell window where `DD_URL`,
`DD_API_KEY` (and optionally `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) are set, type a
repository URL into **Scan a repository** and press **Scan**: the scan, the DefectDojo
upload and the Telegram alert run from the browser, and the dashboard focuses on the new
repository.

### Step 6. Stop and start again later

```powershell
cd $HOME\defectdojo
docker compose stop        # frees about 3 GB of RAM; data is kept
docker compose start       # next time (log in again in the browser)
```

### More public repositories to try

All are real GitHub repositories made for testing secret scanners (fake or deactivated
secrets). Numbers: LeakLens 0.5, November 2026.

| Repository | Findings | What it shows |
|---|---|---|
| `https://github.com/trufflesecurity/test_keys` | 5 (3 active, 2 archived) | deleted keys still in history ("woops, some keys") |
| `https://github.com/GitGuardian/sample_secrets` | 9 (3 active, 6 archived) | AWS, DB URIs, private key |
| `https://github.com/dustin-decker/secretsandstuff` | 5 | small second demo |
| `https://github.com/Plazmaz/leaky-repo` | 51 | 40+ file formats, ships a ground-truth list |
| `https://github.com/Skyscanner/whispers` | 90 | XML, `.npmrc`, YAML, properties |
| `https://github.com/gitleaks/fake-leaks` | 528 (288 unique secrets) | volume test |
| `https://github.com/OWASP/NodeGoat`, `https://github.com/OWASP/railsgoat` | 10, 85 | intentionally vulnerable apps |

Scan only repositories you own or that exist for testing; do not publish other people's leaks.

### Troubleshooting

| Problem | Fix |
|---|---|
| `Activate.ps1 ... running scripts is disabled` | Not needed: call `.\.venv\Scripts\leaklens.exe` directly |
| `bind: An attempt was made to access a socket...` when starting DefectDojo | Port reserved by Windows: create the override file from step 2 |
| `--defectdojo needs the DD_URL and DD_API_KEY environment variables` | New PowerShell window: set both again (step 3) |
| `DefectDojo returned HTTP 403` | Wrong API key: copy it again from **API v2 Key** |
| `cannot reach DefectDojo` | `cd $HOME\defectdojo; docker compose start`, wait 1-2 minutes |
| No internet during the demo | Prepare a mirror before: `git clone --mirror https://github.com/trufflesecurity/test_keys.git $HOME\leaklens-demo-mirrors\test_keys.git`, then scan `$HOME\leaklens-demo-mirrors\test_keys.git` instead of the URL |
| Dashboard port 8000 busy | add `--port 8765` |

## Usage

```bash
# Run inside the repository you want to scan (all branches and tags)
cd my-repo
leaklens scan .

# All report formats, custom output dir, stricter gate
leaklens scan . --format json,html,sarif --out reports/ --fail-on medium

# Also fail on any finding with a 0-100 risk score of 80 or more (docs/RISK.md)
leaklens scan . --fail-on high --fail-on-risk 80

# Remote repository (bare clone into a temp dir, deleted afterwards)
leaklens scan https://github.com/org/repo.git

# Only recent history / cap commits
leaklens scan . --since 2025-01-01 --max-commits 500

# Opt-in intelligence (network, with timeouts and offline-safe fallback)
leaklens scan . --check-breach --check-osv
# Breach intelligence: offline corpus, and accounts next to leaked passwords (docs/BREACH.md)
leaklens scan . --breach-db pwned-passwords-sha1.txt
leaklens scan . --check-breach --check-account-breach --include-authors
leaklens scan . --verify          # ONLY on repositories and credentials you own!

# Plain directory without git history
leaklens scan . --no-git

# Many repositories: run in a folder that contains them (or a repos.txt with URLs)
leaklens scan-multi . --workers 8 --format json,html,sarif --out reports/

# Alert to Telegram / Slack / Discord / a webhook (see Alerts below)
leaklens scan . --notify telegram

# Re-render reports from JSON, list rules
leaklens report reports/my-repo.json --format html,sarif
leaklens rules list
```

### Prevent secrets before commit

`scan --staged` reads only added lines in Git's index: it ignores history, unstaged edits,
untracked files and deleted lines. It uses the normal policy threshold and returns exit code 1
when the commit must be blocked.

```powershell
git add src\config.py
.\.venv\Scripts\leaklens.exe scan --staged

# Install the same check as this repository's pre-commit hook.
.\.venv\Scripts\leaklens.exe install-hook
git commit -m "change"                       # blocked if staged additions contain a secret
.\.venv\Scripts\leaklens.exe uninstall-hook # removes only a LeakLens-owned hook
```

An existing hook is never overwritten unless `install-hook --force` is used; in that case it is
saved as `pre-commit.bak` (then `.bak.1`, and so on). The hook runs the interpreter that installed
it, works under Git Bash on Windows, and fails closed with recovery instructions if LeakLens cannot
be started. The repository also exposes a standard [pre-commit](https://pre-commit.com) hook in
`.pre-commit-hooks.yaml`; Docker users can use [`examples/hooks/`](examples/hooks/).

### Baseline reviewed findings

A baseline records finding identity and review metadata—never a raw or masked secret. Matching
findings remain in JSON/HTML/SARIF/DefectDojo and the dashboard, but do not fail the policy gate.
It is accepted-risk metadata, not evidence that a credential is safe: rotate the credential and
clean the history anyway.

```powershell
# Review the current findings, then record the accepted set.
.\.venv\Scripts\leaklens.exe baseline create . --reason "reviewed for migration"

# Auto-discovers .leaklens-baseline.json; only new/escalated findings can fail the gate.
.\.venv\Scripts\leaklens.exe scan . --show-baselined
.\.venv\Scripts\leaklens.exe baseline show .

# Prunes findings no longer present. New findings stay gated unless explicitly accepted.
.\.venv\Scripts\leaklens.exe baseline update . --dry-run
.\.venv\Scripts\leaklens.exe baseline update . --accept-new --reason "reviewed 2026-12-01"
```

Matching uses `fingerprint + file`: copying the same secret to another file is new. An archived
entry also stops matching if that secret becomes active again. Configure an explicit path with
`baseline: .leaklens-baseline.json` in `.leaklens.yml`; a missing configured file is an error,
not a silent downgrade. HTML and the dashboard expose New/Baselined filters, SARIF uses
`baselineState`, and DefectDojo imports accepted findings with `risk_accepted: true`.

Open the dashboard for the reports in `./reports` (http://localhost:8000):

```bash
leaklens dashboard --reports reports                       # Python install (option B)

# Docker: Linux / macOS / Git Bash
docker run --rm -p 127.0.0.1:8000:8000 -v "$PWD/reports:/work/reports:ro" aliazmv/leaklens dashboard --reports /work/reports --host 0.0.0.0
```
```powershell
# Docker: Windows PowerShell
docker run --rm -p 127.0.0.1:8000:8000 -v "${PWD}/reports:/work/reports:ro" aliazmv/leaklens dashboard --reports /work/reports --host 0.0.0.0
```

The dashboard shows every report in the folder: point it at a folder that holds only the
scans you want to show.

**Scan from the dashboard.** With the Python install the dashboard (on 127.0.0.1) has a
**Scan a repository** panel: paste a URL such as `https://github.com/org/repo` (or the full
path of a local repository), press **Scan**, and watch the steps: clone → scan history →
reports → DefectDojo → alert. The new repository appears in the dashboard at once, with
an **Open in DefectDojo** button. The DefectDojo and alert switches are enabled when the
dashboard was started with their environment variables:

```powershell
$env:DD_URL = "http://127.0.0.1:9080"; $env:DD_API_KEY = "..."      # optional: DefectDojo
$env:TELEGRAM_BOT_TOKEN = "..."; $env:TELEGRAM_CHAT_ID = "..."      # optional: Telegram alert
.\.venv\Scripts\leaklens.exe dashboard --reports reports
# prints: Scan from the browser: on | DefectDojo: on (...) | Alerts: telegram
```

Safety: scanning from the browser is on only when the dashboard listens on loopback
(`--no-scan` turns it off, `--scan` forces it). Scan requests must come from the dashboard
page itself (custom header, loopback `Host` and `Origin`), so another website open in the
same browser cannot start scans and DNS rebinding is refused. Targets must be `https://`
URLs or existing local folders (never git options); one scan runs at a time; private
repositories fail at once instead of waiting for a password. The browser only learns
*whether* DefectDojo and alerts are configured, never the keys.

**Exit codes:** `0` = no findings at or above `--fail-on` (and none with risk >= `--fail-on-risk`),
`1` = policy violation, `2` = error.

### Try the demo

```bash
docker compose up      # 16-commit demo repo with 14 planted FAKE secrets -> scan -> dashboard
```

## Sample output

```text
+--------------------------------------- LeakLens scan summary ---------------------------------------+
| demo-repo  (git-history, 16 commits, 55 added lines, 0.1s)                                          |
| Findings: 14   critical: 6   high: 6   medium: 2   low: 0                                           |
| Active: 9   Archived (history only): 5   Active only on other branches: 1                            |
+-----------------------------------------------------------------------------------------------------+
| Severity | Rule                   | Location             | Exposure | Secret             | Commit   |
|----------+------------------------+----------------------+----------+--------------------+----------|
| CRITICAL | anthropic-api-key      | app/ai.py:1          | active   | sk-a****AA #162387 | 15d3edcb |
| CRITICAL | aws-access-key-id      | app/settings.py:1    | active   | AKIA****A7 #d4b09c | 803d7a88 |
| CRITICAL | aws-secret-access-key  | app/settings.py:2    | active   | OAYG****9D #ccb57b | 803d7a88 |
| CRITICAL | database-uri           | docker-compose.yml:5 | active   | F4u1****Dm #d0ab8d | ba944f4e |
| CRITICAL | stripe-live-secret-key | .env:2               | archived | sk_l****gC #e9e5e8 | b1cc8d39 |
| CRITICAL | stripe-live-secret-key | app/payments.py:1    | active@feature/payments-v2 | sk_l****af #8f6f15 | a9d58031 |
| HIGH     | slack-webhook          | app/notify.py:1      | active   | http****Eq #dbf809 | ba944f4e |
+-----------------------------------------------------------------------------------------------------+
... and 7 more (see the reports)
Policy gate FAILED: 12 finding(s) at or above 'high'.
```

`#162387` is a short fingerprint: the same id means the same secret (a secret copied into
several files is listed once per file), a different id means a different secret even when
the masks look alike. When copies exist, the summary also shows `N findings (M unique secrets)`.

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

### Risk score (0-100)

Findings are sorted by a **risk score** that adds urgency to severity: severity base
(critical 55 … low 10), exposure (HEAD +20, another branch +15, archived 0), breached or
live +15, age up to +10, spread up to +5, all scaled by confidence (× 0.6-1.0) and halved
when the provider says the token is invalid. Every report shows the score and its
breakdown, and `--fail-on-risk N` / `fail_on_risk: N` gates on it. Formula, reasoning and
worked examples: [docs/RISK.md](docs/RISK.md).

## CI usage (GitHub Actions)

```yaml
name: secret-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # SARIF upload
  actions: read                   # private repos: upload-sarif reads the workflow run
jobs:
  leaklens:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0            # REQUIRED: scan the full history
      - uses: aliazmv/LeakLens@v1.0.0
        with:
          fail-on: high             # critical|high|medium|low|none
          fail-on-risk: "80"        # optional: also fail on risk score >= 80
          format: json,html,sarif
          check-breach: "false"
```

The action installs LeakLens, scans the repository, uploads SARIF to code scanning and the
reports as an artifact, writes a Markdown job summary, and fails the job on policy
violations. Inputs reach the shell only through environment variables, which prevents
script injection. This repository dogfoods it in
[`.github/workflows/leaklens.yml`](.github/workflows/leaklens.yml).

With `comment-on-pr: "true"` the action also writes (and on later pushes updates) a
pull-request comment with the gate verdict and the top masked findings — see
`leaklens pr-comment`. For GitLab CI/CD (include template, Code Quality + JUnit MR widgets)
and Jenkins (`junit` step), see [docs/CI.md](docs/CI.md).

## Report formats

| Format | File | Purpose |
|---|---|---|
| JSON | `reports/<repo>.json` | Machine-readable `ScanResult` (findings, summary, settings, advisories); dashboard input |
| HTML | `reports/<repo>.html` | Self-contained, offline report: summary cards, severity bar, filters (severity, exposure, category, search), expandable impact + remediation |
| SARIF 2.1.0 | `reports/<repo>.sarif` | GitHub code scanning alerts with `security-severity` |
| DefectDojo | `reports/<repo>.defectdojo.json` | Generic Findings Import for DefectDojo; upload with `leaklens defectdojo-upload` |
| Code Quality | `reports/<repo>.codequality.json` | GitLab Code Quality MR widget: severity-mapped findings, stable finding-id `fingerprint` |
| JUnit XML | `reports/<repo>.junit.xml` | GitLab unit test reports, Jenkins `junit` step, Azure DevOps: gate violations become `<failure>` |
| Markdown | `$GITHUB_STEP_SUMMARY` | CI job summary (written automatically inside GitHub Actions) |
| Multi-repo | `reports/leaklens-multi-summary.json` | Aggregated `scan-multi` results |

### DefectDojo

Send findings to [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) for
dashboards, history and triage. Product, engagement and test are created automatically,
re-uploads do not duplicate findings, and a secret removed from the code is closed as
mitigated while its archived (history) finding stays open:

```bash
export DD_URL=https://defectdojo.example.org DD_API_KEY=...
leaklens scan . --format json,defectdojo --out reports
leaklens defectdojo-upload reports/my-repo.defectdojo.json --product my-repo

# or in one step: scan, upload and open the findings in the browser
leaklens scan https://github.com/org/repo --defectdojo --open
```

The CI templates in `examples/ci/` include this step (it runs when `DD_URL` / `DD_API_KEY`
are set). In DefectDojo 3.x the product appears under **Assets** (product types are called
**Organizations**). `--open` opens a browser only with the Python install; inside Docker
use the printed `Open:` link. Local DefectDojo setup (including the Windows reserved-port
issue), Docker notes and field mapping: [docs/DEFECTDOJO.md](docs/DEFECTDOJO.md).

## Alerts: Telegram, Slack, Discord, webhook

Get the result on your phone or in the team chat the moment a scan finishes. Open-source
history scanners such as gitleaks only write report files; LeakLens can push the verdict
itself, from a laptop or from CI:

```text
🔴 LeakLens · test_keys
Policy gate FAILED: 5 finding(s) at or above 'high'.

5 findings · 5 unique secrets
critical 4 · high 1 · medium 0 · low 0
active (in HEAD) 3 · archived (history only) 2

Fix first:
• CRITICAL · Private Key (PEM block) · active
   keys:6 b3Bl****I= #befba5
• CRITICAL · AWS Access Key ID · active
   new_key:2 AKIA****M2 #53de5b
• CRITICAL · AWS Secret Access Key · active
   new_key:3 1tUm****IU #19c385
• CRITICAL · AWS Secret Access Key · archived
   keys:5 Zt2U****th #385b6c
• HIGH · AWS Access Key ID · archived
   keys:4 AKIA****XG #bf838e

DefectDojo: http://127.0.0.1:9080/test/12
```

| Channel | Environment variables |
|---|---|
| `telegram` | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (optional `TELEGRAM_API_URL` for a self-hosted Bot API server) |
| `slack` | `SLACK_WEBHOOK_URL` (incoming webhook) |
| `discord` | `DISCORD_WEBHOOK_URL` |
| `webhook` | `LEAKLENS_WEBHOOK_URL`: JSON POST with summary, top findings and a `text` field (works with Mattermost / Rocket.Chat hooks, n8n, Zapier, a SOAR) |

**Telegram in two minutes**

1. In Telegram open **@BotFather**, send `/newbot`, pick a name: you get the bot token.
2. Send any message to your new bot (or add it to a group).
3. Set the token and find your chat id:

```bash
export TELEGRAM_BOT_TOKEN='<token from BotFather>'
leaklens notify --test --to telegram        # lists the chats that wrote to the bot
export TELEGRAM_CHAT_ID='<id printed above>'
leaklens notify --test --to telegram        # "Test alert sent: telegram"
```
```powershell
# Windows PowerShell
$env:TELEGRAM_BOT_TOKEN = "<token from BotFather>"
leaklens notify --test --to telegram
$env:TELEGRAM_CHAT_ID = "<id printed above>"
leaklens notify --test --to telegram
```

**Use it**

```bash
leaklens scan https://github.com/org/repo --notify telegram            # alert when anything is found
leaklens scan . --notify telegram,slack --notify-on fail                # only when the gate fails
leaklens scan . --defectdojo --notify telegram                          # the alert links the DefectDojo test
leaklens scan-multi repos.txt --notify discord                          # one alert for all repositories
leaklens notify reports/my-repo.json --to webhook --link DefectDojo=https://dd/test/9   # from a saved report
```

`--notify-on`: `findings` (default, any finding), `fail` (policy gate failed) or `always`
(also "clean" messages, e.g. for nightly scans). In CI the alert links the run
automatically (GitHub Actions, GitLab CI, Jenkins). The Docker wrappers, `docker compose
run scan` and all templates in `examples/ci/` pass these variables through when they are
set; the GitHub Action takes `notify:` / `notify-on:` inputs.

**Safety:** alerts contain only masked values and short fingerprint ids. Configuration is
read from environment variables only, never from command-line flags (no tokens in shell
history). Bot tokens and webhook URLs are credentials too: they are never printed, not
even in error messages. Text from the scanned repository is escaped and Discord mentions
are disabled, so a crafted file name cannot format the message or ping `@everyone`. Each
request has a 10 s timeout; a failed alert is a warning and never changes the exit code.
Alerts send file names and masked values to the chat provider: for private repositories
make sure that is acceptable. LeakLens itself detects leaked Telegram bot tokens and
Slack / Discord webhook URLs, so keep them in CI secrets, not in code.

## Configuration

Put a `.leaklens.yml` at the repository root (see the [example](.leaklens.yml)): gate
thresholds (`fail_on`, `fail_on_risk`), entropy thresholds, excluded paths, and an allowlist by fingerprint, path, rule,
regex or commit. Suppress a single line with `# leaklens:ignore`
(`pragma: allowlist secret` and `gitleaks:allow` are also honored).

`exposure_refs` decides which code counts as "today" for the active/archived label:

| Value | A secret is active when it is still at the tip of |
|---|---|
| `head` | `HEAD` only (behaviour before v1.0.0) |
| `branches` (default) | `HEAD` or any local or remote-tracking branch |
| `all` | `HEAD`, any branch or any tag (released versions) |

Each distinct file is read once however many branches share it. Up to 200 tips besides
`HEAD` are checked; if a repository has more, the scan says so in its warnings.

## Security notes

- **No full secrets anywhere.** Reports, terminal output, SARIF, the dashboard and logs only
  contain `secret_masked` (first 4 + `****` + last 2; less for short values) and a
  SHA-256 fingerprint. Raw values exist only in memory during a scan.
- **Fingerprint caveat:** a SHA-256 of a *weak password* can be brute-forced by
  dictionary. Treat reports as confidential.
- **All network features are opt-in** (`--check-breach`, `--check-account-breach`,
  `--check-osv`, `--verify`, `--defectdojo`, `--notify`), use timeouts, and degrade
  gracefully when offline. Nothing is sent by default.
- **k-anonymity:** the HIBP check sends only the first 5 hex characters of the SHA-1 hash
  and asks for response padding. Only rules with `breach_check: true` (human-chosen
  passwords) are checked; API tokens are never sent. The 7-day range cache stores only the
  public API answer, never a secret or full hash. `--breach-db` works with no network.
- **`--check-account-breach` sends e-mail addresses in clear text** (to XposedOrNot, or HIBP
  v3 when `HIBP_API_KEY` is set): the e-mail in a leaked `postgres://user%40host:pw@...`
  URI and, with `--include-authors`, commit-author e-mails. It is a separate opt-in flag,
  prints a warning, asks each address once, and reports show addresses only masked
  (`al***@corp.com`), including inside code snippets. Details: [docs/BREACH.md](docs/BREACH.md).
- **`--verify` contacts the provider with the credential.** Use it only on repositories and
  credentials you own or are authorized to test. The CLI prints a warning.
- The dashboard binds to `127.0.0.1`, sends a strict CSP, and renders all repository text
  with `textContent`.
- Tests and the demo build fake secrets at runtime, so this repository contains no literal
  secrets and passes GitHub push protection.

## Development and tests

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"     # Windows: .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv/bin/pytest                      # 477 passed, 1 skipped: unit, real-git integration, end-to-end demo, mocked network
.venv/bin/ruff check .                # lint rules in pyproject.toml; .editorconfig for editors
.venv/bin/leaklens scan . --fail-on high   # self-scan of the full history, as CI does
```

CI (`.github/workflows/leaklens.yml`) runs lint and the tests on Python 3.11, 3.12 and 3.13,
a demo scan and the self-scan on every push. Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md).
Handover overview for new maintainers: [docs/CODEBASE.md](docs/CODEBASE.md).

## Project structure

```text
leaklens/
  cli.py                  Typer CLI: scan, scan-multi, baseline, install-hook, pr-comment, report, notify, defectdojo-upload, dashboard, rules list
  config.py               .leaklens.yml loading (thresholds, allowlist, excludes)
  models.py               Pydantic Finding, ScanResult, RepoSummary
  scanner.py              orchestration: history -> detect -> dedup -> exposure -> score
  multi.py                multi-repository engine
  baseline.py             reviewed-finding baselines (fingerprint + file)
  hooks.py                pre-commit hook install / uninstall (foreign hooks backed up)
  masking.py              masking, fingerprints, line redaction
  fakes.py / demo.py      runtime fake-secret generators and demo repo builder
  git/history.py          streaming git log parser, HEAD blob reader
  git/exposure.py         active vs archived (HEAD and branch/tag tip index)
  detectors/rules.yaml    rule library
  detectors/regex.py      rule engine, keyword prefilter, PEM reassembly
  detectors/entropy.py    Shannon entropy + generic high-entropy detector
  detectors/checksums.py  GitHub / npm token checksum validation
  detectors/filters.py    false-positive reduction
  detectors/pipeline.py   combines detectors + filters
  scoring/severity.py     severity, impact radius, impact narrative
  scoring/risk.py         explainable 0-100 risk score
  intel/breach.py         Pwned Passwords (k-anonymity, cache, offline corpus)
  intel/accounts.py       account breaches (XposedOrNot / HIBP v3), masked e-mails
  intel/reasons.py        plain-language breach reasons
  intel/osv.py            OSV.dev batch queries
  intel/verify.py         opt-in liveness checks
  reporting/              json_report, html_report (+templates), sarif, defectdojo, codequality, junit, pr_comment, terminal, markdown, policy
  remediation/            guides.yaml + guides.py
  dashboard/              app.py (FastAPI) + static/ (index.html, app.js, style.css)
tests/                    pytest suite (unit, integration, end-to-end, offline intel mocks)
benchmark/                corpus, runner and metrics: LeakLens vs Gitleaks vs TruffleHog
bin/                      leaklens (sh) / leaklens.cmd: run the Docker image like a local command
examples/ci/              ready GitHub Actions, GitLab CI and Jenkins pipelines
examples/hooks/           pre-commit hook examples (native and Docker)
.pre-commit-hooks.yaml    pre-commit framework manifest
.env.example              integration variables to fill in (copy to .env, never commit .env)
ci/gitlab/                include-able GitLab CI/CD template (spec: inputs)
scripts/                  make_demo_repo.sh (demo repo), live_demo.ps1 (presentation script), check_version.py
Dockerfile, docker-compose.yml   image and the demo / scan / dashboard stack
action.yml                reusable GitHub Action
.github/workflows/        CI: lint, tests, demo scan, self-scan gate, action-test; Docker image build; release pipeline
docs/                     architecture, rules, roadmap, demo script, DefectDojo, CI, release, presentation, final report
CHANGELOG.md              release notes
```

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for the original 2-week, day-by-day plan with owners
(kept as a historical record). The current six-member capstone plan, priorities and progress dashboard are
in [docs/CAPSTONE_FINAL_PLAN.md](docs/CAPSTONE_FINAL_PLAN.md); documentation changes are recorded in
[docs/TASK_RECONCILIATION.md](docs/TASK_RECONCILIATION.md).
Other documents: [Architecture](docs/ARCHITECTURE.md) · [Adding rules](docs/RULES.md) ·
[Breach intelligence](docs/BREACH.md) · [Risk score](docs/RISK.md) · [CI/CD](docs/CI.md) ·
[Evaluation](docs/EVALUATION.md) · [Releasing](docs/RELEASE.md) · [Codebase handover](docs/CODEBASE.md) ·
[Final presentation](docs/presentation/final-presentation.html) ·
[Demo script](docs/DEMO.md) · [DefectDojo](docs/DEFECTDOJO.md) ·
[Phase 1 presentation](docs/phase1-presentation.md) · [Final report](docs/final-report.md) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Team & Contributions
This table records the **current capstone ownership**. Hackathon commits used a shared
account, so commit identity alone does not establish individual authorship; historical
roles remain documented in the roadmap and reconciliation log.

| Member | Current role | Current capstone responsibility |
|---|---|---|
| Lala Maharramli | Team Lead / Pre-commit and Baseline | Staged scanning, pre-commit hook, baseline engine, baseline-aware reporting/dashboard and team acceptance |
| Ali Azimzada | Core Architect / Breach Intelligence | Breach Intelligence v2, architecture and integration |
| Lala Aliyeva | Detection Rules Engineer | Detection Rules v2 and token checksum validation |
| Khayyam Sharbatli | Benchmark and Evaluation | Deterministic benchmark, tool comparison and detection evaluation |
| Heydar Ibrahimov | Risk and Policy | Explainable risk scoring and risk-based policy |
| Fizuli Gasimov | Reporting and CI/CD | Code Quality/JUnit, GitLab, GitHub Action/PR reporting and release engineering |

## License

[MIT](LICENSE). LeakLens is a defensive tool. Scan only repositories you are authorized to assess.
