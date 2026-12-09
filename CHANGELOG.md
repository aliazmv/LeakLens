# Changelog

All notable changes to LeakLens. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- GitLab template: the Code Quality and JUnit reports are copied to fixed names
  (`leaklens.codequality.json`, `leaklens.junit.xml`), so the merge request widgets work even
  when the project name differs from its path.
- The self-scan job posts the sticky LeakLens report comment on every pull request
  (`comment-on-pr: "true"`, `pull-requests: write`); SARIF upload also gets `actions: read`.
- GitHub Actions on Node 24: `checkout@v5`, `setup-python@v6`, `upload-artifact@v6`,
  `download-artifact@v7`, `codeql-action/upload-sarif@v4` (workflows, `action.yml`, examples).

### Fixed
- The Git Bash pre-commit tests decode hook output as UTF-8, so they pass on Windows too.

## [1.0.0] - 2026-12-09

Capstone release. Pre-commit prevention, reviewed-finding baselines, exposure across every
branch, a 0-100 risk score for every finding, Breach Intelligence v2, Rules v2 with checksum
validation, CI/CD integrations v2 (GitLab Code Quality, JUnit, PR comment, release pipeline)
and a three-tool benchmark. Published as a GitHub Release and the `aliazmv/leaklens:1.0.0`
Docker image; not on PyPI/TestPyPI (the `leaklens` name belongs to another project).

### Added
- **Breach Intelligence v2** ([docs/BREACH.md](docs/BREACH.md)):
  - Rule-level `breach_check` in `rules.yaml` (on for `generic-password`, `database-uri`,
    `url-credentials`, `xml-password`, `npmrc-auth`); API tokens are never sent. `npmrc-auth`
    `_auth` is base64-decoded and only the password half is checked.
  - `Finding.breach_count` (times seen in Pwned Passwords) and `breach_source`
    (`api` / `cache` / `offline-db`).
  - 7-day disk cache of range answers (`$LEAKLENS_CACHE_DIR`, `%LOCALAPPDATA%\leaklens\cache`,
    `~/.cache/leaklens`; `--no-breach-cache`). Stores only the public answer, never a secret
    or full hash. A second scan sends no request.
  - `--breach-db FILE`: offline binary search over a sorted `SHA1:COUNT` corpus, no network.
  - `--check-account-breach` (+ `--include-authors`): e-mails next to leaked passwords (and
    commit authors) checked against XposedOrNot, or HIBP v3 with `HIBP_API_KEY`. Breach
    names, dates, leaked data types and record counts; one request per address, throttled,
    `429`/`Retry-After` honoured, privacy warning printed.
  - Severity rule 6: a breached account raises severity one level; `breach_live` risk
    factor includes it. `RepoSummary.breached_accounts`.
  - `Finding.breach_reasons`: plain-language reasons (what, which source, why it matters)
    in the terminal (**Breach intelligence** section), HTML (reasons + breach table),
    dashboard (**Found in breaches** lifecycle step), DefectDojo justification + `breached`
    / `account-breached` tags, SARIF properties and chat alerts.
  - E-mail addresses are masked (`al***@corp.com`) everywhere, including code snippets.
- `leaklens scan --staged` scans only staged additions with the shared Git diff parser and
  keeps normal masking, allowlists, policy thresholds and exit codes.
- `install-hook` / `uninstall-hook`, safe foreign-hook backups, the pre-commit framework
  manifest and a Docker hook example. `python -m leaklens` is supported for installed hooks.
- Baseline schema `leaklens-baseline/1`; `baseline create`, `update` and `show`; `scan
  --baseline` / `--show-baselined`; config and automatic `.leaklens-baseline.json` discovery.
  Matching uses fingerprint + file and never accepts an archived finding that becomes active.
- Baseline-aware terminal/HTML/dashboard counters and filters, SARIF `baselineState`, and
  DefectDojo `risk_accepted` metadata. Accepted findings remain reportable but do not fail the gate.
- **Risk score** (`leaklens/scoring/risk.py`, [docs/RISK.md](docs/RISK.md)): every finding
  gets `risk_score` (0-100) and `risk_factors` (points per component, summing to the score)
  from severity, exposure, breach/live status, age, spread and confidence. Findings are
  sorted by it. The summary has `max_risk`, `avg_risk` and `risk_buckets`. The score is
  recomputed after `--check-breach` / `--verify`.
- `--fail-on-risk N` (`scan`, `scan-multi`), `fail_on_risk` in `.leaklens.yml` and a
  `fail-on-risk` input in the GitHub Action: the gate also fails when any finding's risk is
  `>= N`. The verdict names both rules.
- Risk in every output: terminal column and summary line, HTML column, card and per-factor
  breakdown, Markdown job summary, SARIF `properties.risk_score`, DefectDojo
  `severity_justification` (never in the hashed fields), the dashboard API, and alerts
  (the top 3 findings by risk).
- A secret removed from `HEAD` but still at the tip of another branch (an unmerged
  `feature/*`, a `release/1.x`) is now **active**, not archived: anyone who checks out,
  merges or deploys that branch can use it. Findings carry `active_refs` (the branches)
  and `ref_locations` (`branch:path:line`), the impact text names the branches, and the
  terminal, Markdown, HTML report, dashboard, DefectDojo description and alerts show
  `active@<branch>`. The summary counts `active_other_refs`.
- `exposure_refs` in `.leaklens.yml`: `head` (previous behaviour), `branches` (default)
  or `all` (branches plus tags; annotated tags are peeled).
- Each distinct blob is read once across all tips; more than 200 tips besides HEAD are
  skipped with a warning in the scan's `errors`.
- **CI/CD integrations v2.** Two new report formats: `--format codequality` (GitLab Code
  Quality, shown in the merge request widget; the `fingerprint` is the stable finding id,
  never the secret's SHA-256) and `--format junit` (GitLab unit test reports, Jenkins
  `junit` step, Azure DevOps; gate-violating findings become `<failure>`, the rest
  `<skipped>`). Both are masked-only and carry the 0-100 risk score; JUnit failures and
  the PR comment verdict honour `--fail-on-risk`, and baselined findings are labelled and
  never fail.
- `leaklens pr-comment <report.json>` and the GitHub Action `comment-on-pr` input: post or
  (via a hidden marker) update a pull-request comment with the gate verdict and the top 10
  masked findings. On a fork PR the read-only token degrades to a `::warning::`.
- `ci/gitlab/leaklens.yml`: an include-able GitLab template (`spec: inputs`) with
  `artifacts:reports:codequality` / `:junit`, `rules:` for MR and default-branch pipelines
  and a pinned image tag.
- `.github/workflows/release.yml` (tag push + `workflow_dispatch` dry-run): tests, tag vs
  `pyproject.toml` check (`scripts/check_version.py`), build + `twine check`, a clean-venv
  smoke test, TestPyPI via trusted publishing and a GitHub Release from the CHANGELOG.
  Docker Hub is still pushed by hand.
- `docs/CI.md` (formats, templates, permissions, tiers) and `docs/RELEASE.md`.

### Changed
- `generic-password` now treats `pass` as a password key when it is a whole key segment
  (`pg_pass`, `DB_PASS`, `smtp.pass`, `dbPass`, `"pass":`), not inside a word (`bypass`,
  `compass`, `passthrough`, `passenger`). Found while demoing on GitGuardian's
  `sample_secrets`, where `var pg_pass="..."` was missed. Two false positives this exposed
  are fixed for every password key: PHP's `::` is not an assignment
  (`AddEventAliasesPass::class`), and a key that is a ternary branch
  (`$ok ? 'pass' : 'cancelled'`) is not a field name. On the 10 public benchmark
  repositories plus WrongSecrets, DVWA, dvna, juice-shop and WebGoat: 2,893 -> 2,910
  findings (+17, 0 removed), among them `pg_pass` in sample_secrets, three planted
  leaky-repo secrets (`.ftpconfig`, `.bash_profile`, `.docker/config`), `DB_PASS` in
  WrongSecrets and DVWA's `pass=` config. Synthetic recall unchanged (1.000).
- Generic findings with confidence below 0.2 (test data, dummy values) are reported as
  `low` instead of the rule's base severity, so they no longer fail a `--fail-on high` gate. On
  the public corpus this removed 3 of 8 false positives from the gate and no real secret.
- Two more false-positive filters from the cross-tool triage: a value followed by a static
  asset extension (`key-<digest>.png` in a Rails manifest) is a file name, and the RFC 6455
  sample `Sec-WebSocket-Key` is a documented sample.
- Policy evaluation ignores only explicitly baselined findings; JSON additions are backward
  compatible and old reports default to `baselined: false`.
- Alerts list the 3 findings with the highest risk (previously 5, ordered by severity).
- Demo repository: the Stripe key on the unmerged `feature/payments-v2` branch is now
  active (9 active, 5 archived instead of 8 and 6). Severity counts are unchanged.
- `examples/ci/gitlab-ci.yml` now includes `ci/gitlab/leaklens.yml`; the Jenkins template
  publishes a JUnit report with the `junit` step. The GitHub Action counts findings from
  JSON reports only (ignoring the new `.codequality.json` array).
- Fewer false positives from the generic rules, from the public-benchmark triage
  (`docs/EVALUATION.md`). Each filter is narrow on purpose: names followed by `(` and
  word-built camelCase names used as code (`jjMoveStringLiteralDfa0_3`, not a quoted or
  assigned passphrase); values of hash fields (`"JSHash": ...`, but not
  `HMAC_SHA256_SECRET`); base64 Basic `admin:password` in tests only; Rails route targets in
  `routes.rb` only; `@ivar.member` / `Module::Class.method` references; `MyString` /
  `notsupplied`; epoch timestamps under time keys (`timePasswordChanged`); `123` / `123456`
  in Markdown/reST examples only. On the public corpus this removes 53 findings, all reviewed
  as false positives (158 -> 105); synthetic recall is unchanged (1.000). On five
  repositories outside the corpus (WrongSecrets, DVWA, dvna, juice-shop, WebGoat) it removes
  3 findings, all Java identifiers, and no planted WrongSecrets secret.

## [0.7.1] - 2026-11-21

Fewer false positives from the generic password rule.

### Changed
- Values that name, locate or template a secret are no longer reported by the generic
  rules: object names (`foo-credentials`, `ClientSecretReference`; under a password key
  only with a credential noun), file paths and names, lower-case property names, template
  syntax (`{{ }}`, `[[ ]]`, `#{ }`, `{.path}`, closed `$(params.X)` / `@@VAR@@`,
  `$ENV_VAR-suffix`, `[NAME]`), upper-case constants, code fragments, shebangs, enum values,
  CSS selectors, sequential placeholders and base64 that decodes to `EXAMPLE`.
- `# nosec`, `//nolint:gosec` and `# notsecret` comments silence the generic rules (not the
  provider-specific ones).
- gitleaks generic false-positive corpus: 92 -> 22 of 3,285 values flagged; `fake-leaks`
  528 -> 312 findings; noise corpus 70 -> 66; no finding lost on the demo or benchmark
  repositories.

## [0.7.0] - 2026-11-21

Scan from the dashboard.

### Added
- **Scan a repository** panel in the dashboard: paste a git URL (or a local repository
  path), press Scan and follow the steps live (clone, scan history, reports, DefectDojo,
  alert). Reports land in the served folder, so the dashboard focuses on the new
  repository at once; an **Open in DefectDojo** button links the uploaded test. The
  DefectDojo and alert switches use the server's `DD_*` / alert environment variables.
- API: `GET /api/scans/config`, `POST /api/scans`, `GET /api/scans/{id}`,
  `GET /api/scans/latest` (progress survives a page reload). `leaklens dashboard --scan /
  --no-scan` (default: on when bound to loopback) and a startup line that says what is
  configured.

### Security
- Scan requests need the `X-LeakLens: scan` header, a loopback `Host` (DNS rebinding) and
  a loopback `Origin` when present, so other websites cannot start scans; strict target
  validation (`https://` URLs or existing local folders); one scan at a time; DefectDojo
  keys and alert tokens never reach the browser.
- `git clone` now passes `--` before the URL and disables credential prompts
  (`GIT_TERMINAL_PROMPT=0`, `GCM_INTERACTIVE=never`), so a private repository fails fast.

### Fixed
- Elements with the `hidden` attribute stay hidden even when their class sets `display`.

## [0.6.0] - 2026-11-21

Alerts to chat apps and webhooks.

### Added
- `scan --notify telegram,slack,discord,webhook` and `scan-multi --notify ...`: the gate
  verdict, counts (active / archived, unique secrets) and the secrets to fix first are sent
  as a message, with links to the DefectDojo test and the CI run. `--notify-on
  findings|fail|always` decides when.
- `leaklens notify REPORT.json --to ...` sends an alert from a saved report (separate CI
  step); `leaklens notify --test --to telegram` sends a test message and lists the chat ids
  that wrote to the bot.
- Configuration only through environment variables (`TELEGRAM_BOT_TOKEN`,
  `TELEGRAM_CHAT_ID`, `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `LEAKLENS_WEBHOOK_URL`).
  Masked values only; tokens and webhook URLs never appear in output or errors; repository
  text is escaped and Discord mentions are disabled; 10 s timeout; a failed alert is a
  warning and does not change the exit code.
- Docker wrappers, `docker compose run scan`, the GitHub Action (`notify`, `notify-on`
  inputs) and the GitHub Actions / GitLab CI / Jenkins templates pass the alert settings.
- `fakes.make("telegram-bot-token")` for tests of the Telegram token rule.
- Unique secret count: `summary.unique_secrets` in JSON, a "Unique secrets" card in the HTML
  report, and "N findings (M unique secrets)" in the terminal summary.
- The terminal table shows a short fingerprint id next to each masked value (`MIIE****0= #017151`),
  so different secrets that mask alike (every PEM body starts with `MIIE`) stay distinguishable.

## [0.5.0] - 2026-11-21

One-command live scan into DefectDojo.

### Added
- `scan --defectdojo`: upload to DefectDojo right after the scan (uses `DD_URL` /
  `DD_API_KEY`, fails before scanning if they are missing; `--dd-product` overrides the
  product name). `scan --open` opens the DefectDojo findings, or the HTML report.
- `defectdojo-upload` prints a link to the uploaded test.
- `scripts/live_demo.ps1`: presentation script with an offline mirror fallback.
- The `bin/leaklens` and `bin/leaklens.cmd` Docker wrappers pass `DD_URL`, `DD_API_KEY`,
  `DD_PRODUCT_TYPE` and `DD_ENGAGEMENT` through to the container.
- Upload output starts with the number of findings now in the DefectDojo asset.

## [0.4.0] - 2026-11-21

Dashboard redesign.

### Added
- New dashboard: hero figure with KPI tiles (need action now, critical, active, archived,
  longest active exposure), severity-by-exposure bars, a timeline of when secrets were
  committed (SVG, monthly or yearly), most leaked secret types, repositories by risk with
  a severity mix bar, and a finding panel with the secret's lifecycle (committed, spread,
  today, next step) plus impact and remediation.
- Light and dark themes (toggle, remembered per browser; `?theme=light|dark` for
  projectors). The active/archived colour pair is CVD-validated in both themes.
- `/api/overview` returns `timeline`, `unique_secrets`, `needs_action`,
  `max_days_exposed` and `top_types`.
- `docs/DEMO.md`: showcase data set and a 2-minute dashboard walk-through.

### Fixed
- Timeline buckets for multi-year spans include the last year.

## [0.3.0] - 2026-11-21

DefectDojo integration.

### Added
- `--format defectdojo`: DefectDojo "Generic Findings Import" file with the final,
  exposure-adjusted severity per finding, CWE-798, masked value, remediation steps as
  mitigation, and exposure / rule / category tags.
- `leaklens defectdojo-upload`: uploads with `reimport-scan` and `auto_create_context`, so
  the product type, product, engagement and test are created on the first upload. Reads
  `DD_URL` / `DD_API_KEY` from the environment; 2-minute timeout; clear errors (exit 2).
- Optional DefectDojo step in the GitHub Actions, GitLab CI and Jenkins templates.
- `docs/DEFECTDOJO.md`: local setup (including the Windows reserved-port issue), CI and
  field mapping.

### Verified end to end (DefectDojo 3.5, local Docker)
- First upload: context auto-created, 14 findings. Same scan again: 0 created, 14 untouched.
- Secret deleted from the code: the "(active)" Critical finding is closed as mitigated with
  a date, and an "(archived)" High finding opens.

### Changed
- The GitHub Action counts findings only from LeakLens JSON reports (not from
  `*.defectdojo.json`).

## [0.2.0] - 2026-11-21

Detection quality release, plus Docker distribution.

### Added
- Public multi-arch Docker image `aliazmv/leaklens` (amd64 + arm64), `docker compose`
  stack (demo, scan, dashboard), `bin/leaklens` and `bin/leaklens.cmd` wrappers, and
  ready CI configs for GitHub Actions, GitLab CI and Jenkins in `examples/ci/`.
- 7 new rules (30 -> 37): Square access token and OAuth secret, Shopify tokens, OpenAI
  `sk-` keys gated by OpenAI/GPT context, credentials in URLs (`https://user:pass@host`,
  git credential store), npm `_auth` / `_authToken`, passwords in XML elements.
- Rule `context` field: platform words that must also appear on the line.
- `generic-password` recognises `access_key`, `app_key` / `appkey`, `application_key`.
- Findings in high-risk file types (`.env`, `.key`, `.bak`, `.secret`, ...) get +0.1
  confidence.

### Changed: fewer false positives
- Entropy context: key names are matched as identifier segments outside the candidate
  token, so `kEy` inside a base64 blob no longer counts.
- Skipped: lock files, design and binary assets, public certificate bodies, password
  hashes, documented samples (RFC 6749, jwt.io), tutorial JWTs, dummy passwords in code
  and docs, upper-case placeholder constants, word/number identifiers, Windows registry
  path segments and `{GUID}`s, and PEM headers inside code.
- Extensionless dotfiles and credential files (`.s3cfg`, `~/.aws/credentials`, `.netrc`)
  are treated as configuration; `//registry/:` lines in `.npmrc` are not comments.

### Measured
- Full history of flask, requests, express and fastapi: **527 -> 70 findings** (-87%),
  `high`+ 112 -> 43.
- Plazmaz/leaky-repo ground truth: files found 22 -> 28 of 43, false positives 1 -> 0.
- Demo repository: 14/14 planted secrets still found.

## [0.1.0] - 2026-11-20

First release: full-history scanning, 30 rules plus entropy, active vs archived
exposure, severity policy, HIBP k-anonymity, OSV.dev, opt-in verification, JSON / HTML /
SARIF / terminal reports, multi-repository scanning, FastAPI dashboard and the GitHub
Action.
