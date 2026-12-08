# Task: Staged Scanning, Pre-commit Hook and Baseline

**Owner:** Lala Maharramli, Team Lead
**Branch:** `feat/precommit-baseline`
**Status:** Merged in PR #4 on 2026-12-03
**Reviewers:** Ali Azimzada for CLI/history; Fizuli Gasimov for reporting

**CLEANUP ONLY — NO SCOPE CHANGE**

This English brief is the distributable task record. Detailed implementation behavior is
documented in the source, tests, [`../DEMO.md`](../DEMO.md) and
[`../LALA_DEFENSE_GUIDE.md`](../LALA_DEFENSE_GUIDE.md).

## Responsibility

Lala owns five engineering milestones:

1. Scan only staged added lines before a commit.
2. Install and remove a safe repository pre-commit hook.
3. Create, update, display and apply a reviewed-finding baseline.
4. Add baseline state to terminal, SARIF, DefectDojo and HTML reports.
5. Add New/Baselined counters, filtering and detail state to the dashboard.

## Implemented behavior

- `leaklens scan --staged` parses `git diff --cached -U0` and scans added staged lines only.
- The shared diff parser is reused by history and staged scanning.
- `install-hook` refuses to overwrite a foreign hook unless `--force` is given and creates numbered backups.
- Baselines store fingerprints and review metadata, never raw or masked secret values.
- A matching reviewed finding remains visible but does not block the policy gate.
- A copied finding in a different file, or an archived finding becoming active again, is treated as new risk.
- SARIF uses `baselineState`; DefectDojo uses `risk_accepted`; report identity remains stable.
- The HTML report and dashboard expose New/Baselined counts and filtering.

## Relevant files

`leaklens/baseline.py`, `leaklens/hooks.py`, `leaklens/git/history.py`, `leaklens/scanner.py`,
`leaklens/models.py`, `leaklens/config.py`, `leaklens/cli.py`, `leaklens/reporting/`,
`leaklens/dashboard/`, `.pre-commit-hooks.yaml`, `examples/hooks/`, and the baseline/pre-commit tests.

## Verification

- Current merged suite and GitHub Python 3.11–3.13 jobs pass.
- GitHub full-history self-scan and Docker smoke scan pass.
- A synthetic secret commit is blocked with exit code 1 and unchanged HEAD.
- A reviewed baseline produces `New: 0` and exit code 0.
- A second synthetic finding produces `New: 1` and exit code 1.
- `pre-commit try-repo` is locally limited by managed Windows Application Control; the directly installed
  hook path has passed.

## Completed team-lead evidence

- Synthetic acceptance run reproduced: blocked commit, baseline pass and new-finding failure.
- English-captioned HTML and dashboard evidence is stored in [`../evidence/README.md`](../evidence/README.md).
- Local full suite, targeted suite, Ruff and self-scan passed on the integrated main candidate.

## Remaining personal preparation

- Rehearse the live 30-second flow in [`../DEMO.md`](../DEMO.md), section 6A.
- Add the two captured images to the final English report/presentation only after the six-member
  implementation is integrated and the team starts the presentation phase.
- Review cross-feature integration and approve a release only after every P0 PR is accepted.

## Individual completion record (2026-12-08)

| Status | Result | Evidence |
|---|---|---|
| IMPLEMENTATION COMPLETE | **COMPLETE** | Staged scan, hook, baseline, report and dashboard code merged in PR #4 |
| DOCUMENTATION COMPLETE | **COMPLETE IN PR #18** | README guidance, demo runbook, defense guide, task acceptance record and evidence captions are prepared in English |
| TESTS VERIFIED | **COMPLETE** | 457 passed, 0 skipped on revision `b17d94c` with the documented benchmark dependency installed; Lala-focused suite 90 passed; Ruff and self-scan passed |
| DEMO VERIFIED | **COMPLETE** | Disposable synthetic run blocked the staged commit with unchanged `HEAD`, passed one baselined finding and failed one new finding; report and dashboard states matched |
| PR REVIEWED | **BLOCKED BY HUMAN REVIEW** | Ali Azimzada is requested on PR #18; no approval or unresolved review thread exists yet |
| MERGED INTO MAIN | **IMPLEMENTATION YES; EVIDENCE PR PENDING** | PR #4 is merged; PR #18 remains open and must not be merged without team-lead approval |
| INTEGRATION VERIFIED | **CURRENT MAIN COMPLETE; FINAL TEAM INTEGRATION PENDING** | The individual features pass after merging current `main` through PR #21 into PR #18; later open PRs are not claimed as integrated |

The final presentation and final product screenshots are deliberately deferred until all six P0
assignments are integrated. That Phase 3 dependency does not add implementation work to this brief.

## Definition of Done

Implementation is merged, CI is green, no credential material is stored in a baseline, English user
documentation is current, evidence screenshots exist, and Lala can demonstrate and explain the five milestones.
