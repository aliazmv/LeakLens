# LeakLens Evaluation

Benchmark of LeakLens against Gitleaks and TruffleHog.
Owner: Khayyam Sharbatli (Entropy & Quality Engineer).

How to reproduce:

```bash
python -m benchmark.run --synthetic-only --tools leaklens,gitleaks,trufflehog --out benchmark/out/synthetic
python -m benchmark.run --public-only    --tools leaklens,gitleaks,trufflehog --out benchmark/out/public
python -m benchmark.metrics benchmark/out/public
```

Tool versions are pinned in `benchmark/corpus.yaml`: Gitleaks `v8.30.1`, TruffleHog `3.100.1`
(Docker images pinned by digest). Public repositories are checked out at pinned commit SHAs.

## Synthetic corpus (ground truth known)

Four generated repositories with a known list of planted secrets, so precision and recall can be
computed exactly. Run on 2026-12-02, LeakLens from `main` (without the detection fixes below).

| Repository | Tool | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| noisy | LeakLens | 1.000 | 1.000 | 1.000 |
| noisy | Gitleaks | 1.000 | 1.000 | 1.000 |
| noisy | TruffleHog | 1.000 | 0.800 | 0.889 |
| history | LeakLens | 1.000 | 1.000 | 1.000 |
| history | Gitleaks | 1.000 | 0.933 | 0.966 |
| history | TruffleHog | 1.000 | 0.733 | 0.846 |
| providers | LeakLens | 1.000 | 0.963 | 0.981 |
| providers | Gitleaks | 1.000 | 0.704 | 0.826 |
| providers | TruffleHog | 1.000 | 0.444 | 0.615 |
| demo | LeakLens | 1.000 | 1.000 | 1.000 |
| demo | Gitleaks | 0.786 | 0.786 | 0.786 |
| demo | TruffleHog | 0.875 | 0.500 | 0.636 |

Caveat: the synthetic repositories were written by the same team that wrote LeakLens' rules, so
they favour LeakLens. They show that each planted exposure kind is detected, not how LeakLens
compares on code it has never seen. The public corpus below is the fairer comparison.

## Detection fixes found by the benchmark

Running the benchmark surfaced two detection gaps in LeakLens:

1. **PuTTY private keys (`.ppk`) were not detected** (the one missed item in `providers`).
2. **Placeholder markers matched inside words**, and PuTTY `Private-MAC:` lines (a MAC, not a
   secret) could be reported as high-entropy findings.

The fixes (PuTTY `.ppk` detection, whole-token placeholder matching, `Private-MAC` filter) are in a
**separate pull request** (`fix/ppk-and-placeholders`), not in the benchmark branch, so that the
numbers above measure LeakLens as it was before it was tuned on this corpus.

**Important:** these fixes were made *after* looking at the benchmark corpus. Results measured
on the same corpus after the fix are therefore optimistic.

### Before / after

| Corpus | Before fix | After fix |
|---|---|---|
| Synthetic `providers` (LeakLens recall) | 0.963 | 1.000 |
| Synthetic `noisy`, `history`, `demo` | 1.000 / 1.000 / 1.000 | unchanged |
| Public corpus, 10 repositories (LeakLens findings / unique) | 158 / 125 | 158 / 125 (identical in every repository) |

The fixes close the gap they were written for and change nothing else: on all 10 public
repositories LeakLens reports exactly the same findings before and after. This is evidence that
the fixes did not overfit LeakLens to the corpus or add new false positives.

## Public corpus (no ground truth)

Ten pinned public repositories: positive controls built for secret scanners (`leaky-repo`,
`test_keys`, `sample_secrets`), intentionally vulnerable apps (`NodeGoat`, `railsgoat`) and ordinary
projects (`flask`, `gson`, `gin`, `express`, `symfony-console`). There is no answer key, so these
numbers are raw finding counts, not precision or recall: a higher count is not automatically
better until the findings are triaged.

| Repository | LeakLens | Gitleaks | TruffleHog |
|---|---:|---:|---:|
| leaky-repo | 51 / 44 | 26 / 16 | 10 / 10 |
| test_keys | 5 / 5 | 5 / 5 | 4 / 4 |
| sample_secrets | 3 / 2 | 1 / 1 | 2 / 1 |
| NodeGoat | 10 / 6 | 5 / 3 | 48 / 18 |
| railsgoat | 40 / 34 | 20 / 10 | 9 / 3 |
| flask | 6 / 4 | 12 / 2 | 0 / 0 |
| gson | 28 / 17 | 0 / 0 | 0 / 0 |
| gin | 8 / 6 | 6 / 5 | 3 / 2 |
| express | 6 / 6 | 0 / 0 | 1 / 1 |
| symfony-console | 1 / 1 | 0 / 0 | 0 / 0 |

Cells are *findings / unique secrets*. LeakLens reports findings in ordinary projects where the
other tools report none (`gson` 17, `express` 6). The triage below (2026-12-08) confirmed
that these gson and express findings are false positives (identifiers and test vectors).

## Rerun on the integrated `main` (2026-12-03)

The same benchmark was run again on `main` at `7bbe28c`, after Rules v2 (#11), the key-echo
filter (#7), baselines (#4), the risk score (#13) and the CI/CD formats (#15) were merged.
Tool versions and repository commits are unchanged (pinned).

### Synthetic corpus

| Repository | Tool | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| noisy | LeakLens | 1.000 | 1.000 | 1.000 |
| noisy | Gitleaks | 1.000 | 1.000 | 1.000 |
| noisy | TruffleHog | 1.000 | 0.800 | 0.889 |
| history | LeakLens | 1.000 | 1.000 | 1.000 |
| history | Gitleaks | 1.000 | 0.933 | 0.966 |
| history | TruffleHog | 1.000 | 0.733 | 0.846 |
| providers | LeakLens | 1.000 | 1.000 | 1.000 |
| providers | Gitleaks | 1.000 | 0.676 | 0.806 |
| providers | TruffleHog | 1.000 | 0.432 | 0.604 |
| demo | LeakLens | 1.000 | 1.000 | 1.000 |
| demo | Gitleaks | 0.786 | 0.786 | 0.786 |
| demo | TruffleHog | 0.750 | 0.429 | 0.545 |

What changed and why:

- **`providers` grew from 27 to 37 planted secrets**, because Rules v2 added generators for its
  10 new providers. LeakLens finds all 37; Gitleaks finds 25 and TruffleHog 16 (their recall drops
  only because the corpus is larger). The new items were written by the same team as the new
  rules, so this corpus favours LeakLens even more than before.
- **TruffleHog on `demo`** moved from 0.875 / 0.500 to 0.750 / 0.429 (6 of 14 found) with the
  same pinned image and the same repository. The difference is TruffleHog's own run-to-run
  behaviour, not a LeakLens change; it is reported as measured.

### Public corpus

LeakLens' total is unchanged at **158 findings**; two repositories moved by one finding each:

| Repository | Before (2026-12-02) | After (2026-12-03) | Cause |
|---|---:|---:|---|
| gson | 28 / 17 | 27 / 16 | Key-echo filter (#7) drops `String authToken = "authToken";` in `ExampleClient.java`, a label rather than a secret. Confirmed by scanning the pinned gson commit with the code before and after #7. |
| railsgoat | 40 / 34 | 41 / 35 | New `mailgun-api-key` rule from Rules v2 (#11). Not yet triaged. |

All other repositories and both other tools produced identical counts.

### Speed (wall-clock seconds per repository)

| Repository | Commits | LeakLens | Gitleaks | TruffleHog |
|---|---:|---:|---:|---:|
| express | 6,186 | 3.2 | 7.6 | 5.9 |
| flask | 5,566 | 2.9 | 7.4 | 5.9 |
| symfony-console | 5,004 | 2.7 | 5.7 | 5.7 |
| gson | 2,289 | 8.4 | 33.5 | 8.0 |
| gin | 2,024 | 1.7 | 3.4 | 3.9 |
| railsgoat | 1,944 | 2.3 | 5.4 | 3.9 |
| NodeGoat | 461 | 1.8 | 3.5 | 4.0 |

Gitleaks and TruffleHog run in Docker, which adds about 0.4 s and 1.2 s of container start-up
to each of their times; LeakLens runs natively. Even without start-up LeakLens was the fastest on
every repository except gson, where TruffleHog (6.8 s without start-up) was faster. Peak memory
was not recorded for LeakLens in this run because `psutil` was not installed; it was measured
separately on 2026-12-08 (below).

### Check after Breach Intelligence v2 (2026-12-08)

LeakLens was run again on `main` at `0a35ad6`, after Breach Intelligence v2 (#16), on the same
corpus. Breach checks are opt-in and send no requests in a default scan, so detection was
expected not to change, and it did not:

- synthetic: precision and recall 1.000 on all four repositories (unchanged);
- public: 158 findings in total, and the findings of every repository are identical to the
  `7bbe28c` run (same rule, file, commit and fingerprint for each finding);
- speed: within about 0.2 s of the table above on every repository.

Gitleaks and TruffleHog were not run again because they did not change.

### Peak memory (2026-12-08)

LeakLens was run once more with the `benchmark` extra installed (`psutil`), on `main` at
`0a35ad6`. The runner samples the resident memory (RSS) of the LeakLens process and all of its
child processes, including the `git` processes it starts. Gitleaks and TruffleHog numbers are
from the 2026-12-03 run, measured with `docker stats` polling of their containers.

| Repository | LeakLens (MiB) | Gitleaks (MiB) | TruffleHog (MiB) |
|---|---:|---:|---:|
| express | 150 | 115 | 415 |
| flask | 163 | 120 | 427 |
| symfony-console | 154 | 126 | 414 |
| gson | 152 | 115 | 523 |
| railsgoat | 90 | 71 | n/a |
| gin | 100 | n/a | n/a |
| NodeGoat | 91 | n/a | n/a |

On the four repositories where all three tools were measured, LeakLens used 150-163 MiB:
about 30-40 MiB more than Gitleaks (a single Go binary) and about a third of TruffleHog's
memory. LeakLens memory does not grow with history size (express has 6,186 commits, gson
2,289, both about 150 MiB) because the diff parser streams the history. "n/a" means the
container finished before `docker stats` returned a sample. The two methods are not identical
(process-tree RSS vs container memory), so small differences should not be over-read.
Sampling the process tree every 20 ms slowed LeakLens down (gson 13.9 s instead of 8.7 s), so the
times in this run are not used in the speed table.

### Triage of LeakLens-only findings (2026-12-08)

The 122 public findings that only LeakLens reported (97 distinct values) were reviewed by hand
in their source context and marked TP or FP in [`benchmark/triage.csv`](../benchmark/triage.csv)
(short fingerprint, verdict and a one-line reason; no secret values). Rule used: **TP** = a
value that would give access if it were live, including test private keys, hard-coded
application secrets, seeded application passwords and database URIs with credentials;
**FP** = not a credential (identifiers, timestamps, route strings, test vectors, placeholders,
documentation examples). Findings reported by more than one tool, and the Gitleaks-only and
TruffleHog-only findings, are not yet reviewed.

`python -m benchmark.metrics benchmark/out/public --triage-summary`:

| Rule | Reviewed | TP | FP | Precision (95% Wilson) |
|---|---:|---:|---:|---|
| private-key | 9 | 9 | 0 | 1.000 [0.701, 1.000] |
| database-uri | 5 | 5 | 0 | 1.000 [0.566, 1.000] |
| npmrc-auth, url-credentials | 2 | 2 | 0 | 1.000 (1 each) |
| generic-password | 58 | 32 | 26 | 0.552 [0.425, 0.673] |
| xml-password | 4 | 1 | 3 | 0.250 [0.046, 0.699] |
| generic-high-entropy | 44 | 2 | 42 | 0.045 [0.013, 0.152] |
| **All LeakLens-only** | **122** | **51** | **71** | **0.418 [0.334, 0.507]** |

What this shows:

- The extra findings from the **specific rules** (keys, database URIs, npm auth, URL
  credentials) are all real. Some of them may be the same secret that another tool reported at
  a different line (Gitleaks-only and TruffleHog-only also contain private keys), so "only
  LeakLens" means "not matched", not always "missed by the others".
- Almost all false positives come from the two **generic** rules:
  - `generic-high-entropy` (42 FP): generated Java parser method names in gson
    (`jjMoveStringLiteralDfa…`, 26), version hashes in a minified Google loader in railsgoat
    (9), a Java class name, a CSRF token in a tutorial, test vectors (base64 test credentials,
    signed cookies).
  - `generic-password` (26 FP): Rails route strings (`"forgot_password" =>
    "password_resets#…"`, 5), Firefox `timePasswordChanged` timestamps (4), variable
    references (`@normal_user.clear_password`), code (`BCrypt::Engine.generate_salt`), test
    data and placeholders (`MyString`, `notsupplied`).
- These patterns are concrete false-positive filters for future work (numeric timestamps,
  `controller#action` route strings, member/variable references, identifiers in generated
  code). They were found on this corpus, so after any fix the corpus can no longer measure it
  without bias; a fix should be validated on repositories that are not in this benchmark.

### After the false-positive filters (#21, 2026-12-08)

The patterns above were turned into narrow filters in #21 (numeric timestamps under time keys,
`controller#action` route strings in `routes.rb`, member/variable references, generated
identifiers, values under hash keys, placeholders, documentation examples). LeakLens was then
run again on the public corpus on `main` (`9e8c9f2`) and every finding was matched against
`benchmark/triage.csv`.

| Repository | Before | After |
|---|---:|---:|
| gson | 27 | 1 |
| railsgoat | 41 | 21 |
| leaky-repo | 51 | 47 |
| gin | 8 | 5 |
| NodeGoat, express, flask, sample_secrets, symfony-console, test_keys | 31 | 31 |
| **Total** | **158** | **105** |

LeakLens-only findings that were triaged above:

| Rule | TP | FP before | FP after | Precision after (95% Wilson) |
|---|---:|---:|---:|---|
| private-key, database-uri, npmrc-auth, url-credentials | 16 | 0 | 0 | 1.000 |
| generic-password | 32 | 26 | 11 | 0.744 [0.598, 0.851] |
| xml-password | 1 | 3 | 1 | 0.500 (2 findings) |
| generic-high-entropy | 2 | 42 | 6 | 0.250 [0.071, 0.591] |
| **All LeakLens-only** | **51** | **71** | **18** | **0.739 [0.625, 0.828]** (was 0.418) |

All 51 true positives are still reported; 53 of
the 71 false positives are gone. The remaining 18 are test data and tutorial examples
(signed-cookie test vectors, a CSRF token in a lesson, placeholder passwords in fixtures);
hiding them would need path-based rules that could also hide real secrets committed in tests.

**Bias:** the filters were written from these exact findings, so 0.739 is an optimistic
number for this corpus. To check that they generalise, the old and new code were compared on
five repositories that are not in the benchmark (OWASP WrongSecrets, DVWA, dvna, Juice Shop,
WebGoat): 3 findings were removed, all Java identifiers, and none of the planted WrongSecrets
secrets were lost. Every filter also has regression tests that real secrets in the same shape
(for example `HMAC_SHA256_SECRET`, PINs, URLs with `root:123456`) are still reported.

### Cross-tool triage (2026-12-08)

The rest of the public findings were reviewed with the same TP/FP rule: the Gitleaks-only and
TruffleHog-only findings in [`benchmark/triage.csv`](../benchmark/triage.csv), and the 28
values reported by more than one tool in
[`benchmark/triage-shared.csv`](../benchmark/triage-shared.csv). For each finding the matched
value was recovered by hashing the tokens of every historical version of the file and
comparing with the benchmark fingerprint, then judged in its source line. Every public finding
of the 2026-12-03 run now has a verdict.

Tool-exclusive findings (`python -m benchmark.metrics benchmark/out/public --triage-summary`,
counted per finding):

| Group | Rule | TP | FP | Precision (95% Wilson) |
|---|---|---:|---:|---|
| Gitleaks only | private-key | 8 | 0 | 1.000 [0.676, 1.000] |
| Gitleaks only | generic-api-key | 0 | 13 | 0.000 [0.000, 0.228] |
| **Gitleaks only** | | **8** | **13** | **0.381 [0.208, 0.591]** |
| TruffleHog only | PrivateKey | 30 | 0 | 1.000 [0.886, 1.000] |
| TruffleHog only | AWS | 5 | 0 | 1.000 [0.566, 1.000] |
| TruffleHog only | MongoDB | 14 | 2 | 0.875 [0.640, 0.965] |
| TruffleHog only | URI | 1 | 5 | 0.167 [0.030, 0.564] |
| TruffleHog only | Box, Dockerhub, JDBC | 0 | 12 | 0.000 |
| **TruffleHog only** | | **50** | **19** | **0.725 [0.610, 0.816]** |
| **LeakLens only** (12-03 run) | | **51** | **71** | **0.418 [0.334, 0.507]** |

Findings shared by two or three tools: 21 TP and 7 FP (28 values). The 7 FP are two example
secret keys in the Flask documentation, two MD5 password hashes and a CSRF token in RailsGoat
tutorial pages and logs, the RFC 6455 sample WebSocket key, and a Rails asset file name
`key-<digest>.png` that matched LeakLens' Mailgun rule.

Each tool's precision over all distinct values it reported (exclusive plus shared, 2026-12-03
run):

| Tool | TP / reviewed | Precision (95% Wilson) |
|---|---:|---|
| LeakLens (12-03 run) | 65 / 125 | 0.520 [0.433, 0.606] |
| Gitleaks | 28 / 42 | 0.667 [0.516, 0.790] |
| TruffleHog | 27 / 38 | 0.711 [0.552, 0.830] |
| **LeakLens after #21 and this triage** | **65 / 84** | **0.774 [0.674, 0.850]** |

What this shows:

- **No tool is precise on its generic rules.** Gitleaks' `generic-api-key` found no real
  secret outside the shared set (test map keys, MD5 hashes, an asset digest, a tutorial
  token). TruffleHog's Box, Docker Hub and JDBC detectors matched UUIDs, a README image URL, a
  piece of a PuTTY key and a JDBC URL without credentials. Before #21, LeakLens'
  generic rules had the same problem at a larger scale.
- **"Only" usually means "not matched", not "missed".** All 8 Gitleaks-only private keys and
  all TruffleHog-only TPs outside `node_modules` except one are in files where LeakLens
  reports the same secret. The tools cut the value differently (the whole PEM block or only
  its body, the whole MongoDB URI or only its password), so the fingerprints differ.
- **The secrets LeakLens actually misses on this corpus** are:
  - 7 test keys and one AWS key pair inside `node_modules` (TruffleHog). LeakLens excludes
    `node_modules/` and `vendor/` by default, as third-party code; remove the exclude to scan
    it;
  - `https://admin:admin@...` for a public demo site (TruffleHog). LeakLens drops default
    passwords in URLs outside configuration files (`dummy-password`). These credentials work,
    but the site publishes them on its own page.
- **Two LeakLens FPs from this triage were fixed:**
  - a value followed by a static-asset extension (`.png`, `.css`, `.js`, ...) is a file name,
    not a key;
  - the RFC 6455 sample WebSocket key was added to the documented samples.

  The public corpus went from 105 to 103 findings, removing exactly those two. On the five
  repositories outside the benchmark (WrongSecrets, DVWA, dvna, Juice Shop, WebGoat) all 2,528
  findings stayed identical.
- **Bias:** the LeakLens filters were developed on this corpus, while Gitleaks and TruffleHog
  ran with their default configuration. The 0.774 after the fixes therefore cannot be compared
  fairly with the other tools' 0.667 and 0.711. The fair comparison is the 2026-12-03 run:
  0.520 for LeakLens against 0.667 and 0.711. LeakLens reported more values than either tool
  (125 against 42 and 38), and more of them were real (65 against 28 and 27).

### Severity of low-confidence findings (2026-12-08)

Some generic findings were kept with very low confidence (test assertions, signed-cookie test
vectors, dummy values in test configuration), but still had severity `high` and failed the CI
gate. Severity now ignores the rule's base level for a generic finding (`generic-password`,
`generic-high-entropy`, `xml-password`) with confidence below 0.2. Such a finding is reported
as `low`, the same treatment as a token whose checksum is invalid. A breach hit or a live
verification still makes it `critical`. Nothing is removed from the report.

On the public corpus (103 LeakLens findings, counted per finding, all triaged), all 13 findings
below 0.2 were FP and none was TP:

| Severity | TP before | FP before | TP after | FP after |
|---|---:|---:|---:|---:|
| critical + high (fails `--fail-on high`) | 70 | 8 | 70 | **5** |
| medium | 9 | 16 | 9 | 6 |
| low | 0 | 0 | 0 | 13 |

93% of the findings that fail the gate are now real secrets (70 of 75). The synthetic corpus
is unchanged: precision and recall are 1.000 on all four repositories.

## Still to do

- A labelled corpus that none of the filters were tuned on, to measure precision and recall
  without bias.
- Benchmark on histories of 50,000+ commits.
