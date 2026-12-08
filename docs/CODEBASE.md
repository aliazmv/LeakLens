# LeakLens Codebase: Handover Document

Repository: https://github.com/aliazmv/LeakLens · Branch: `main` · Release: v0.7.1 ·
Docker image: `aliazmv/leaklens` (amd64 + arm64)

---

## 1. Overview

LeakLens scans the **entire Git history** of a repository for hardcoded secrets (API keys,
tokens, passwords, private keys), tells apart secrets that are **still in the current code
(active)** from those that only remain **in history (archived)**, and ranks every finding by
severity with remediation steps. It never prints or stores a full secret. Results go to
JSON, HTML, SARIF and DefectDojo, to chat (Telegram, Slack, Discord, webhook), to a local web
dashboard, and to CI as a policy gate (exit code 0 / 1 / 2).

| Item | Value |
|---|---|
| Language | Python 3.11-3.13 (CI runs all three) |
| Runtime dependency | `git` |
| Packages | typer, rich, pydantic, jinja2, pyyaml, httpx; optional fastapi + uvicorn (dashboard) |
| Size | 43 package files, 14 test files, 145 automated tests |
| Licence | MIT (`LICENSE`) |

This document maps the repository to the five codebase requirements of the capstone.

## 2. Repository structure and documentation

### 2.1 Folder structure

```text
LeakLens/
├── leaklens/                    the Python package
│   ├── cli.py, config.py        Typer CLI (scan, scan-multi, report, notify, dashboard, ...)
│   │                            and validated .leaklens.yml configuration
│   ├── scanner.py, multi.py     single- and multi-repository scan orchestration
│   ├── git/                     history.py (streaming git log parser), exposure.py (active/archived)
│   ├── detectors/               rules.yaml (47 rules), regex.py, entropy.py, filters.py, pipeline.py
│   ├── scoring/                 severity policy and impact radius
│   ├── intel/                   breach.py (HIBP k-anonymity), osv.py, verify.py (opt-in)
│   ├── reporting/               JSON, HTML, SARIF, DefectDojo, Markdown, policy gate
│   ├── remediation/             provider-specific remediation guides (guides.yaml)
│   ├── dashboard/               FastAPI app, scan jobs, static SPA (index.html, app.js, style.css)
│   ├── notify.py                Telegram / Slack / Discord / webhook alerts
│   ├── masking.py, models.py    masking and fingerprints; Pydantic result models
│   └── fakes.py, demo.py        runtime fake-secret generators; demo repository builder
├── tests/                       pytest suite (unit, integration with real git, end-to-end)
├── docs/                        architecture, rules, DefectDojo, demo, roadmap, report
├── examples/ci/                 GitHub Actions, GitLab CI, Jenkins pipeline templates
├── scripts/                     make_demo_repo.sh, live_demo.ps1
├── bin/                         leaklens (sh) and leaklens.cmd: Docker wrappers
├── .github/workflows/           lint + tests (3 Python versions), self-scan gate, Docker build
├── action.yml                   reusable GitHub Action
├── Dockerfile, docker-compose.yml, .dockerignore
├── pyproject.toml               packaging, ruff and pytest configuration
├── .leaklens.yml                example configuration (thresholds, excludes, allowlist)
├── .editorconfig, .gitattributes, .gitignore
├── README.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE
```

### 2.2 README coverage

| Requirement | Where in `README.md` |
|---|---|
| What the project does | Title block and "How it works" (what a scan does, how it is distributed, ways to use it) |
| Key features and architecture | "Capstone MVP Expectations & Fulfillment" and "Architecture" (Mermaid diagram) |
| Prerequisites with versions | "Prerequisites": Git, Python 3.11+, Docker Desktop with Compose 2.24+, RAM and disk, download links and check commands |
| Step-by-step setup and run | "Install" (A: Docker only, B: Python), "Full demo, step by step" (LeakLens, DefectDojo, dashboard) |
| How to run tests | "Development and tests": `pytest`, `ruff check .`, self-scan; details in `CONTRIBUTING.md` |
| Usage, configuration, security notes | "Usage", "Alerts", "Configuration", "Security notes", "Troubleshooting" |

### 2.3 Inline and design documentation

- Every Python module starts with a docstring that states its purpose and an
  `Author/Owner:` line; public functions have type hints and docstrings.
- `docs/ARCHITECTURE.md`: components, data flow, data model, design decisions.
- `docs/RULES.md`: rule schema, how to add a rule, every false-positive technique.
- `docs/DEFECTDOJO.md`, `docs/DEMO.md`: integration and demo procedures.
- `CHANGELOG.md`: every release with Added / Changed / Fixed / Security sections.

## 3. Code quality and standards

| Practice | Implementation |
|---|---|
| Style and linting | ruff (`pyproject.toml`: rules E, F, W, I, B, UP, SIM, RUF; line length 100); CI fails on any lint error |
| Formatting conventions | `.editorconfig` (UTF-8, LF, final newline, 4 / 2 spaces), `.gitattributes` (LF, CRLF only for `.cmd`) |
| Naming | snake_case modules and functions, PascalCase models, kebab-case rule ids and CLI options |
| No dead code | no commented-out blocks or temporary files in the repository; generated outputs (`reports/`, `demo-repo/`) are git-ignored |
| Error handling | typed errors (`GitError`, `DefectDojoError`, `NotifyError`); CLI maps them to exit code 2 with a clear message; network failures degrade to warnings |
| Input validation | Pydantic config with unknown keys rejected; `--fail-on`, formats and alert channels validated before scanning; dashboard scan targets limited to `https://` URLs or existing folders; `git clone -- <url>` so a URL can never become a git option |
| Security-aware coding | masking by construction (no model field for a raw secret); tokens read only from environment variables and never echoed, even in errors; dashboard with strict CSP, `textContent` rendering, header / Host / Origin checks; GitHub Action inputs passed through environment variables |

## 4. Configuration, security and deployment

### 4.1 Configuration

`.leaklens.yml` (example in the repository root) sets the gate threshold, entropy thresholds,
excluded paths and an allowlist by fingerprint, path, rule, regex or commit. Integrations are
configured only through environment variables:

| Variable | Used by | Must be changed by the user |
|---|---|---|
| `DD_URL`, `DD_API_KEY` | `--defectdojo`, `defectdojo-upload`, dashboard | Yes: your DefectDojo URL and API v2 key |
| `DD_PRODUCT_TYPE`, `DD_ENGAGEMENT` | DefectDojo upload | Optional (defaults `LeakLens`, `Secrets (CI)`) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | `--notify telegram` | Yes, if Telegram alerts are wanted |
| `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `LEAKLENS_WEBHOOK_URL` | `--notify slack / discord / webhook` | Yes, if used |
| `LEAKLENS_IMAGE` | `bin/` wrappers | Optional: pin an image version |

### 4.2 No secrets in the repository

- Test and demo secrets are **generated at runtime** (`leaklens/fakes.py`, split prefixes and
  a seeded RNG), so the repository contains no literal secret and passes GitHub push
  protection.
- `.gitignore` excludes `.env`, `.env.*` (except `.env.example`), reports and demo repositories.
- CI runs a **LeakLens self-scan of the full history** on every push and fails on any finding
  at or above `high`.
- Tests assert that no output format contains a full secret (`assert_no_leak`, which never
  echoes the value).

### 4.3 Deployment

| Scenario | How |
|---|---|
| Local, Python | `pip install -e ".[dashboard]"`, then `leaklens scan <path or URL>` |
| Local, Docker only | `docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens:0.7.1 scan .` or the `bin/` wrappers |
| Demo stack | `docker compose up` (builds a demo repository, scans it, serves the dashboard on 127.0.0.1:8000) |
| Linux host service | `leaklens dashboard --reports /srv/leaklens/reports` behind a reverse proxy, or the Docker image with `--scan` |
| CI/CD | `action.yml` or the templates in `examples/ci/` (GitHub Actions, GitLab CI, Jenkins), pinned to an image tag |

## 5. Version control hygiene

- **Conventional Commits** throughout (`feat`, `fix`, `docs`, `ci`, `chore`, `release`), one
  commit per coherent change, for example:

```text
7c157f1 fix(detection): stop reporting names, paths and templates as secrets (v0.7.1)
6b42f59 feat(dashboard): scan a repository from the browser (v0.7.0)
2fc8025 feat(notify): alerts to Telegram, Slack, Discord and webhooks (v0.6.0)
088032d feat(cli): scan --defectdojo uploads after the scan, --open shows the result
d7f7720 feat(defectdojo): DefectDojo export and auto-creating upload (v0.3.0)
0a8d3ba ci(docker): build and smoke-test only; publish to Docker Hub only when secrets exist
532f008 fix: eliminate false positives found by the history self-scan
9a104a6 feat: severity/impact scoring and active vs archived exposure
2d24896 feat: streaming git history parser and regex rule engine
c2f5cb6 chore: scaffold LeakLens package, CLI skeleton, models and CI
```

- **`main` is the release branch** and is green: lint, 452 passing tests on the integrated
  candidate (with one optional resource-measurement skip when `psutil` is absent) on Python 3.11 / 3.12 / 3.13,
  the self-scan gate and the Docker build all pass on the latest commit.
- **Tags and releases:** v0.2.0, v0.3.0, v0.4.0, v0.5.0, v0.6.0, v0.7.0, v0.7.1, each with a
  GitHub release, a `CHANGELOG.md` entry and a matching Docker image tag.
- No stale branches are kept.

## 6. Reproducibility and handover

### 6.1 From clone to a working scan

```bash
git clone https://github.com/aliazmv/LeakLens.git && cd LeakLens
python -m venv .venv && .venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\...
.venv/bin/pytest                                              # 145 passed
.venv/bin/ruff check .                                        # All checks passed
.venv/bin/python -m leaklens.demo demo-repo                   # synthetic repo, 14 fake secrets
.venv/bin/leaklens scan demo-repo                             # 14 findings, gate FAILED, exit 1
.venv/bin/leaklens dashboard --reports reports                # http://127.0.0.1:8000
```

Without Python: `docker compose up`.

### 6.2 Sample data, fixtures and examples

| Asset | Purpose |
|---|---|
| `leaklens/demo.py`, `scripts/make_demo_repo.sh` | Build a synthetic repository with 14 planted fake secrets, placeholders and a suppressed line (the end-to-end ground truth) |
| `leaklens/fakes.py` | Deterministic fake secrets for every provider rule (no real values) |
| `.leaklens.yml` | Example configuration |
| `examples/ci/` | Ready pipeline files |
| `tests/test_e2e_demo.py` | Proves the main workflow: demo repository through the CLI, detection, exposure labels, reports |

### 6.3 Test suite

| Test module | Tests |
|---|---:|
| `test_entropy_filters.py` (entropy, masking, every false-positive filter, recall guards) | 41 |
| `test_regex_rules.py` (one fake per rule, negatives, PEM, context) | 32 |
| `test_reports_cli.py` (all report formats, exit codes, DefectDojo, no-leak checks) | 13 |
| `test_notify.py` (alerts: masking, escaping, token safety, end-to-end over HTTP) | 12 |
| `test_scoring_exposure.py` (severity policy, active vs archived on real git) | 9 |
| `test_dashboard.py`, `test_dashboard_scan.py` (API, request guards, scan flow) | 12 |
| `test_history.py`, `test_e2e_demo.py`, `test_intel.py` | 18 |
| `test_models.py`, `test_multi.py` | 8 |
| **Total** | **145** |

### 6.4 Handover notes

- Owners per module are listed in each module's docstring and in `README.md`.
- Open work is tracked in `docs/ROADMAP.md`: baseline mode, pre-commit hook, exposure across
  all branch tips, a 0-100 risk score, a held-out evaluation corpus and a head-to-head
  comparison with gitleaks and TruffleHog.
- To add a detection rule, follow `docs/RULES.md` (rule, fake generator, positive and negative
  tests); to release, follow `CONTRIBUTING.md` (tag on green `main`, Docker image, changelog).
