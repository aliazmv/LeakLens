# Lala Maharramli — Capstone Defense Guide

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

This guide explains Lala Maharramli's verified capstone contribution. It is intended for the final defense:
understand the problem, design, implementation, tests and limitations instead of memorizing source code.

## 1. Actual contribution

Lala owns five engineering milestones:

1. **Staged Scanning** — scans added staged lines before they enter Git history.
2. **Pre-commit Hook** — installs a safe repository hook that calls staged scanning.
3. **Baseline Engine** — records reviewed findings so the gate blocks only new risk.
4. **Reporting Integration** — exposes baseline state in terminal, HTML, SARIF and DefectDojo.
5. **Dashboard Integration** — provides New/Baselined counters, filters and finding detail state.

These features were implemented and tested on `feat/precommit-baseline` and merged through PR #4. Hackathon
commits used a shared account, so this guide does not infer personal authorship from historical commit names.

## 2. Staged Scanning

### Problem

A full-history scan is useful in CI, but a developer needs fast feedback about the exact content of the next
commit. Scanning unstaged or unrelated history would be noisy and slow.

### Design

- `leaklens/git/history.py` invokes `git diff --cached -U0 --no-color` with external diff/text-conversion
  helpers disabled.
- The shared `_DiffParser` interprets added lines and preserves their file/line positions.
- `leaklens/scanner.py::Scanner.scan_staged()` sends those lines through the same detection pipeline and
  allowlists as a history scan.
- `leaklens/cli.py` exposes `leaklens scan --staged` with normal masking and policy exit codes.

### Security decisions

Disabling repository-defined diff helpers avoids unexpected executable behavior. Reusing the normal detector,
masking and policy logic prevents a weaker hook-only security path.

## 3. Pre-commit Hook

`leaklens/hooks.py` resolves Git's hook directory, writes a POSIX shell hook and calls
`leaklens scan --staged` through the installing Python environment.

- An existing foreign hook is never overwritten by default.
- `--force` preserves it as `.bak`, `.bak.1`, and so on.
- Uninstall removes only a LeakLens-managed hook.
- `.pre-commit-hooks.yaml` supports the pre-commit framework.
- `examples/hooks/` documents direct and Docker-oriented use.

Expected demonstration: stage a runtime-generated fake credential, attempt a commit, show exit code 1 and
prove that HEAD did not change.

## 4. Baseline Engine

`leaklens/baseline.py` implements strict baseline loading, saving, matching, creation, update and discovery.
A record contains an ID/fingerprint, rule ID, file path, accepted exposure state, creation time and optional
reason. It never contains raw secret text, a masked secret or a source snippet.

Important semantics:

- Matching uses both fingerprint and file identity; copying the same value to another file is new risk.
- An accepted archived finding that becomes active again is new risk.
- `create` records the current reviewed state.
- `show` displays safe metadata.
- `update` removes stale entries but does not silently accept new findings.
- Resolution follows CLI option, configuration and repository discovery in a predictable order.

`reporting/policy.py` still evaluates severity and confidence, but a matched baselined finding does not block
the gate. It remains visible for auditability.

## 5. Reporting and dashboard integration

- Terminal output shows New and Baselined counts; reviewed findings can be displayed explicitly.
- HTML includes counters, badges and filtering.
- SARIF writes `baselineState: "new"` or `"unchanged"`.
- DefectDojo uses `risk_accepted`, not `false_p`, and keeps deduplication identity stable.
- The dashboard API/UI provides overview counts, a New-only filter and baseline state in finding details.
- Old JSON without the new field loads with `baselined=False`, preserving backward compatibility.

## 6. Relevant tests

- `tests/test_precommit.py` — staged line/file mapping, rename/binary handling, hook lifecycle, real commit
  blocking and shell behavior.
- `tests/test_baseline.py` — schema, persistence, matching, archived-to-active behavior, CLI and gate logic.
- `tests/test_baseline_reporting.py` — SARIF and DefectDojo semantics/identity.
- `tests/test_baseline_html.py` — counters, filters and output safety.
- `tests/test_baseline_dashboard.py` — API filters, counters and branch-exposure composition.
- `tests/conftest.py::assert_no_leak()` — rejects complete secrets in outputs and reports.

After integration with Rules v2 and Risk Scoring, the branch passed the expanded local suite, Ruff,
full-history self-scan, Python 3.11–3.13 GitHub jobs and Docker smoke scan before merge.

## 7. Demonstration runbook

Use synthetic values only. The complete PowerShell procedure is in [`DEMO.md`](DEMO.md), section 6A.

Thirty-second narrative:

1. A runtime fake is staged and the hook blocks the commit.
2. A reviewed finding is baselined: `New: 0`, policy passes.
3. A second fake is added: `New: 1`, policy fails.
4. The HTML report and dashboard show the same New/Baselined state.

Verified English-captioned dashboard and HTML evidence is stored in
[`evidence/README.md`](evidence/README.md). During the defense, reproduce the blocked commit
and the two policy outcomes live so the examiner can see the exit codes and unchanged `HEAD`.

## 8. Known limitations

- A baseline accepts known risk; it does not rotate a credential or remove it from Git history.
- Baseline identity is file-sensitive; rename-safe identity is future work.
- Staged scanning covers the Git index, not unstaged/untracked content that is not part of the commit.
- A directly installed hook passed, while `pre-commit try-repo` was blocked locally by managed Windows
  Application Control (`WinError 4551`).
- DefectDojo reimport behavior may preserve an existing UI disposition for a previously matched item.
- SARIF upload can emit a non-blocking repository-permission/deprecation annotation that belongs to CI
  maintenance, not the baseline engine.

## 9. Likely examiner questions

**Why scan staged content rather than the working tree?**

The hook must evaluate the exact content of the next commit. Unstaged content is not part of that commit.

**Why reuse the history diff parser?**

It provides consistent semantics, avoids duplicate parsing logic and already has regression coverage.

**Does the baseline store the secret or its masked value?**

No. It stores a fingerprint plus review metadata, and the loader rejects secret/value/snippet-style fields.

**Why is archived-to-active treated as new?**

The credential has returned to deployable code, so exposure risk has increased.

**Why is a baselined DefectDojo item `risk_accepted` rather than `false_p`?**

The finding is real; the team reviewed and accepted the risk. It is not a false detection.

**How is backward compatibility preserved?**

New fields are additive and old JSON defaults to `baselined=False`.

## 10. Team-lead responsibilities

- Keep current ownership and integration order unambiguous.
- Require English repository documentation, acceptance evidence, reviewers and green CI.
- Protect historical contributions without inferring authorship from the shared hackathon account.
- Reject real credentials, unsafe workflow permissions and unsupported performance claims.
- Delay tags, package publication and releases until every P0 feature is integrated and explicitly approved.

Accurate defense statement:

> My assigned capstone milestones are staged scanning, the pre-commit hook, baseline management,
> baseline-aware reporting and the dashboard. I verified their security and integration behavior,
> prepared the evidence and coordinated the team plan. I do not claim personal authorship of
> shared-account hackathon commits, tool-assisted work or other members' capstone work.

## 11. Final acceptance record (2026-12-08)

- Full local test suite on PR #18 revision `b17d94c`, synchronized with `main` through
  benchmark PR #17 and detection follow-up PR #21: 457 passed, 0 skipped after installing
  the documented optional `benchmark` dependency (`psutil`).
- Lala-specific staged/baseline/report/dashboard test set: 90 passed.
- Ruff: passed with no findings.
- GitHub CI on PR #18: Python 3.11-3.13, Action self-test and self-scan passed.
- Disposable synthetic demo: blocked commit exit 1 with unchanged `HEAD`; baseline scan
  `New: 0`, `Baselined: 1`, exit 0; second finding `New: 1`, `Baselined: 1`, exit 1.
- SARIF produced `unchanged` and `new`; DefectDojo JSON produced one `risk_accepted=true`
  and one `false`; full synthetic values were absent from every generated report.
- Dashboard HTTP/API checks returned `New: 1` and `Baselined: 1`. Microsoft Edge rendered
  the dashboard successfully in a headless browser; the stored dashboard and HTML screenshots
  remain the review evidence in this branch.

GitHub CI evidence for this documentation branch must be taken from the PR checks after push;
local results do not replace the remote Python 3.11–3.13 jobs.
