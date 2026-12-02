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

## Still to do

- Triage the public findings (true / false positive per finding) and report precision with
  confidence intervals: `python -m benchmark.metrics <out> --triage-summary`.
- Add the performance and memory tables from `benchmark.metrics` to this document.
