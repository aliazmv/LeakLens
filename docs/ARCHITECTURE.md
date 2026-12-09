# LeakLens Architecture

*Owner: Lala Maharramli (Team Lead / Core Architect)*

## 1. Goals and constraints

| Goal | Design decision |
|---|---|
| See **every** secret ever committed | Read `git log --all -p --unified=0` (all refs: branches, tags, unmerged work), not just the working tree |
| Constant memory on huge histories | Stream the subprocess output line by line; hold at most one file diff (capped at 20,000 lines) |
| Prioritize what matters now | Classify every secret **active** (in HEAD) vs **archived** (history only), then compute severity + impact radius |
| Never become a leak source itself | Raw values live only in memory during a scan; every output carries mask + SHA-256 fingerprint |
| Safe by default | All network calls opt-in, with timeouts, caching and an offline circuit breaker |
| Fit DevSecOps pipelines | Exit codes 0/1/2, SARIF 2.1.0, reusable GitHub Action, Markdown job summary, GitLab Code Quality / JUnit, sticky PR comment |
| Stop leaks before they exist | `--staged` scan of the index, installed as a pre-commit hook |
| Only new leaks interrupt work | Baselines of reviewed findings (fingerprint + file) that stay visible but do not fail the gate |

## 2. Component view

```text
                         +---------------------------+
   path / URL / list --> |  cli.py  (Typer)          |  scan | scan-multi | baseline | install-hook | pr-comment | report | dashboard | rules
                         +-------------+-------------+
                                       |
                         +-------------v-------------+        +--------------------+
                         |  scanner.py  (Scanner)    |<------>|  config.py         |
                         |  multi.py (thread pool)   |        |  .leaklens.yml     |
                         +--+----------+----------+--+        +--------------------+
                            |          |          |
        +-------------------v--+   +---v------+   +-v-------------------+
        | git/history.py       |   | detectors|   | git/exposure.py     |
        |  iter_file_diffs()   |   | pipeline |   |  build_head_index() |
        |  iter_head_blobs()   |   |  regex   |   |  (cat-file --batch) |
        +----------------------+   |  entropy |   +---------------------+
                                   |  filters |
                                   +----+-----+
                                        |
               +------------------------v-------------------------+
               | scoring/severity.py   remediation/guides.py      |
               | intel/breach.py  intel/osv.py  intel/verify.py   |  (opt-in)
               +------------------------+-------------------------+
                                        |  ScanResult (Pydantic, masked)
          +-------------+---------------+---------------+-------------------+
          v             v               v               v                   v
     JSON report   HTML report     SARIF 2.1.0     Rich terminal     policy gate (exit code)
          |                              |                                  |
          v                              v                                  v
   dashboard (FastAPI + SPA)    GitHub code scanning              GitHub Action / CI
```

### 2.1 Components added in the capstone (v1.0.0)

| Component | Module | Role |
|---|---|---|
| Staged scanning and hooks | `scanner.py` (`--staged`), `git/history.py` (staged diff parser), `hooks.py` | scan only what is about to be committed; install/uninstall a pre-commit hook safely (foreign hooks backed up) |
| Baselines | `baseline.py` | `leaklens-baseline/1` file; matches by fingerprint + file; an accepted archived finding that becomes active is not accepted |
| Branch-tip exposure | `git/exposure.py` | a secret alive on another branch or tag tip is `active`, with the refs in `active_refs` |
| Checksums | `detectors/checksums.py` | GitHub and npm token checksums (CRC32, Base62): a look-alike string is tagged `checksum-invalid` and reported as `low` |
| Risk score | `scoring/risk.py` | explainable 0-100 score with per-factor breakdown; `--fail-on-risk` gate |
| Breach Intelligence v2 | `intel/breach.py`, `intel/accounts.py`, `intel/reasons.py` | breach counts, 7-day cache, offline corpus, account breaches, plain-language reasons |
| CI formats | `reporting/codequality.py`, `reporting/junit.py`, `reporting/pr_comment.py` | GitLab Code Quality, JUnit, sticky GitHub pull-request comment |
| Evaluation | `benchmark/` | synthetic and public corpora, LeakLens vs Gitleaks vs TruffleHog, metrics |

## 3. Data flow of one scan

1. **Resolve the target** (`scanner.Scanner.scan`). A git URL is bare-cloned into a
   temporary directory, which is deleted afterwards. A path that is not a git
   repository falls back to a filesystem scan (`--no-git`). With `--staged`, only the
   additions in the index are read (pre-commit hook). Configuration comes from
   `--config` or the repository's `.leaklens.yml`.
2. **Stream history** (`git/history.iter_file_diffs`). The command is
   `git log --all -p --no-color --unified=0 --no-ext-diff --no-textconv
   --format=\x01LEAKLENS\x01%H\x01%an\x01%aI`. A small state machine tracks the commit
   marker, `diff --git`, the `+++ b/<path>` header (only while inside the header, so
   content lines such as `++ x` are never mistaken for headers), and hunk headers
   `@@ -a,b +c,d @@` to compute new-file line numbers. Only `+` lines are kept, since
   every secret enters history through an added line. The output is one `FileDiff`
   (commit, author, date, path, `[(line_no, text)]`) per file per commit.
3. **Detect** (`detectors/pipeline.DetectionPipeline.scan`):
   - `regex.RuleEngine.scan_lines`: for each line, only the rules whose **keywords**
     occur in the lowercased line run their regex. A PEM `BEGIN ... PRIVATE KEY` line
     triggers multi-line reassembly of the body (or single-line `\n`-escaped form).
     When matches overlap on the same span, the higher `priority` wins, so a GitHub
     token inside `password = "ghp_..."` is reported as `github-pat`.
   - `entropy.EntropyDetector`: on lines containing secret-like words, tokens of 16+
     chars from the base64/hex alphabets are checked with character-class heuristics
     and a length-aware Shannon entropy threshold. Spans already claimed by a regex
     rule are skipped.
   - `checksums` validates GitHub and npm tokens; a wrong checksum is tagged `checksum-invalid`.
   - `filters.FindingFilter.evaluate` decides keep/drop and adjusts confidence (see §5).
4. **Aggregate** (`scanner._record`). Findings are keyed by `(fingerprint, file)`. Each
   key tracks all commits, authors, and the earliest and latest sighting, comparing
   author dates with a stable fallback on `git log` order. Raw secrets go into
   `Scanner._secrets` (in memory only).
5. **Exposure** (`git/exposure.build_head_index`). `git ls-tree -r HEAD` plus one
   `git cat-file --batch` process stream every text blob of the HEAD tree. One combined
   regex of all escaped history secrets finds which ones still exist in HEAD and where
   (`path:line`). PEM bodies are compared against a whitespace-normalized copy. The same
   check runs on the other branch tips (and tag tips with `exposure_refs: all`). Present
   in HEAD or at a tip means `active`; absent everywhere means `archived`.
6. **Score** (`scoring/severity`, `scoring/risk`): severity policy (§4), impact radius
   (commits, authors, files, days exposed), an impact narrative, and the 0-100 risk score
   with its factors (`docs/RISK.md`).
7. **Enrich (opt-in)**: Pwned Passwords counts (k-anonymity, cache or offline corpus)
   for rules with `breach_check`, account breaches for e-mails next to leaked passwords,
   liveness for supported tokens, OSV for `requirements*.txt` / `package.json` in HEAD.
   Breached or live findings are re-scored and get plain-language reasons.
8. **Baseline, report and gate**: findings matching the baseline are marked `baselined`;
   JSON / HTML / SARIF / Code Quality / JUnit / DefectDojo writers, Rich summary, Markdown
   job summary, PR comment; `policy.evaluate_gate` (severity, confidence, risk) over the
   non-baselined findings, mapped to exit codes.

## 4. Severity model

```
base = rule.base_severity
if breach_status == found or verification == live:  severity = critical
elif exposure == active:                             severity = base + 1 level
else (archived):                                     severity = max(base, medium)
confidence = rule.confidence - 0.3 (test/fixture path) - 0.2 (generic + entropy < 2.5)
if checksum-invalid, or generic rule with confidence < 0.2: severity = low (unless breached/live)
if account_breach_status == found:                   severity = one level higher
```

Rationale: an archived secret is still public to anyone with a clone or fork, so it never
drops below medium. An active secret is one `git clone` away from abuse, so it is raised.
External evidence (breach corpus, live credential) overrides everything.

## 5. False-positive strategy

| Layer | Examples rejected |
|---|---|
| Keyword prefilter + specific regexes | Most lines never reach a regex |
| Rule `entropy_min` | `aws_secret = "AAAAAAAA..."` |
| Placeholders | `changeme`, `your-api-key-here`, `xxxx`, `<TOKEN>`, `${VAR}`, `{secret}`, `$VAR`, `%VAR%`, `AKIA...EXAMPLE`, `****` |
| Code references (generic rule, unquoted) | `password = os.environ["X"]`, `self.password`, `get_password()` |
| Bare identifiers outside config files | `password = new_password` in `.py` (kept in `.env`, `.yml`, ...) |
| Inline suppression | `# leaklens:ignore`, `pragma: allowlist secret`, `gitleaks:allow` |
| Allowlist | fingerprints, paths, rules, regexes, commits |
| Default excludes | lockfiles, `node_modules`, `vendor`, minified JS, images |
| Confidence penalty (not dropped) | test / fixture / mock paths |

The rejection counts are written to `ScanResult.settings.filtered`, which gives
transparency during evaluation.

## 6. Security design

- **Masking**: `first4 + **** + last2` for values of 12+ chars, `first2 + ****` for
  6-11 chars, `****` otherwise. Snippets are redacted for **every** match on the line;
  PEM snippets show only the header.
- **Fingerprint**: SHA-256 of the raw value (dedup, allowlisting, cross-run tracking).
  SARIF carries only the finding id (a hash of fingerprint and path).
- **Memory hygiene**: `Scanner._secrets` is cleared in a `finally` block at the end of
  every scan.
- **HIBP**: only the SHA-1 prefix (5 hex chars) is sent, with `Add-Padding: true`.
  Padding entries (count 0) are ignored.
- **Verification**: opt-in, read-only "who am I" endpoints, warning printed, results
  cached per fingerprint.
- **Dashboard**: localhost by default, CSP `default-src 'self'`, no `innerHTML` for
  repository-controlled text, report ids are dictionary keys (no path traversal).
- **GitHub Action**: inputs passed through `env:` only (no `${{ inputs.* }}` inside
  `run:`), so a malicious input cannot inject shell.

## 7. Extensibility points

| Extension | Where |
|---|---|
| New provider rule | `detectors/rules.yaml` (+ fake generator in `fakes.py`, test) |
| New detector type | `Rule.detector` + `DetectionPipeline.raw_matches` |
| New verifier | `intel/verify.VERIFIERS` |
| New report format | `reporting/__init__.write_reports` |
| New remediation guide | `remediation/guides.yaml` |

## 8. Performance notes

- Keyword prefiltering means most lines do only a few `in` checks.
- A single `git cat-file --batch` process serves the whole HEAD tree.
- The exposure check is one regex alternation over all secrets per blob, roughly linear
  in HEAD size.
- `scan-multi` uses a thread pool, because work is dominated by git subprocess I/O.
- Known hot spot: extremely long minified lines. Lines are truncated at
  `max_line_length` (4,000 chars) and minified files are excluded by default.
