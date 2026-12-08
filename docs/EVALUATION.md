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
other tools report none (`gson` 17, `express` 6). Until they are triaged they should be read as
possible false positives, not as extra true detections.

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

## Still to do

- Triage the public findings (true / false positive per finding) and report precision with
  confidence intervals: `python -m benchmark.metrics <out> --triage-summary`.
