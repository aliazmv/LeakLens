# Task: Benchmarking and Detection Evaluation

**Owner:** Khayyam Sharbatli, Entropy and Quality Engineer
**Branch:** `feat/benchmark`
**Status:** Merged in PR #10; final complete-product rerun remains
**Reviewer:** Lala Aliyeva

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

Detailed technical specification (field and flag names, API endpoints, manual verification steps and
the starter AI prompt): [`az/khayyam-sharbatli.md`](az/khayyam-sharbatli.md), the original Azerbaijani brief. This English brief
defines the scope; where the two differ, this brief wins.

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

- Wait until Breach Intelligence v2 and CI/CD Integrations v2 are merged.
- Pin every external tool version and public repository commit SHA.
- Run the same ground truth against the final product.
- Recalculate precision, recall, F1, exposure recall, timing and memory.
- Manually triage tool disagreements without copying raw credentials into the repository.
- Add a chart and measured, reproducible conclusions to the English final report.

## Individual demonstration

Use one corpus to show normalized output and TP/FP/FN for all three tools, then explain the resulting
precision/recall/F1 values and limitations without revealing raw secrets.

## Definition of Done

The final integrated run is reproducible from pinned inputs, all unit tests and CI are green, raw values are
absent, and the published comparison contains measured claims rather than estimates.
