# Task: Benchmarking and Detection Evaluation

**Owner:** Khayyam Sharbatli, Entropy and Quality Engineer
**Branch:** `feat/benchmark`
**Status:** Core merged in PR #10; PR #17 rerun after PR #16 is green, but peak-memory
measurement and public-finding triage remain required before final acceptance
**Reviewer:** Lala Aliyeva

**CLEANUP ONLY — NO SCOPE CHANGE**

This English brief is the distributable task record. Detailed behavior is documented in
the source, tests, project documentation and the current capstone plan.

## P0 scope

1. Build deterministic synthetic repositories and ground truth for clean files, active/history findings,
   rename, deletion, branches and merges.
2. Normalize LeakLens, gitleaks and TruffleHog results into one privacy-safe schema.
3. Calculate TP, FP, FN, precision, recall, F1 and exposure recall.
4. Record wall-clock time, peak memory and finding counts with pinned tool versions.
5. Add offline unit tests for corpus generation, normalization and metric calculations.
6. Document methodology, limitations, results and reproduction commands in `docs/EVALUATION.md`.
7. Never persist raw competitor output containing secret values.

## Implemented and merged

PR #10 merged the deterministic corpus, ground truth, metric implementation, runner/normalizers, regression
tests and evaluation documentation. Detection corrections discovered during evaluation were separated into
their own reviewed changes before the benchmark merge.

## Relevant files

`benchmark/corpus.py`, `benchmark/corpus.yaml`, `benchmark/synthetic.py`, `benchmark/metrics.py`,
`benchmark/run.py`, benchmark tests and `docs/EVALUATION.md`.

## Required final rerun

- Breach Intelligence v2 and CI/CD Integrations v2 are now merged.
- Pin every external tool version and public repository commit SHA.
- Run the same ground truth against the final product.
- Recalculate precision, recall, F1, exposure recall, timing and memory.
- Manually triage tool disagreements without copying raw credentials into the repository.
- Add a chart and measured, reproducible conclusions to the English final report.

PR #17 confirms that default detection is unchanged after Breach Intelligence v2 and records
the integrated timing/accuracy rerun. Its own evaluation document still lists peak memory and
public triage as unfinished, so the PR is under changes-requested review until those items are
completed or the team lead explicitly approves a scope reduction.

## Individual demonstration

Use one corpus to show normalized output and TP/FP/FN for all three tools, then explain the resulting
precision/recall/F1 values and limitations without revealing raw secrets.

## Definition of Done

The final integrated run is reproducible from pinned inputs, all unit tests and CI are green, raw values are
absent, and the published comparison contains measured claims rather than estimates.
