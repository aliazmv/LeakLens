# Task: Staged Scanning, Pre-commit Hook and Baseline

**Owner:** Lala Maharramli, Team Lead
**Branch:** `feat/precommit-baseline`
**Status:** Merged in PR #4 on 2026-12-03
**Reviewers:** Ali Azimzada for CLI/history; Fizuli Gasimov for reporting

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

Detailed technical specification (field and flag names, API endpoints, manual verification steps and
the starter AI prompt): [`az/lala-maharramli.md`](az/lala-maharramli.md), the original Azerbaijani brief. This English brief
defines the scope; where the two differ, this brief wins.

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

## Remaining team-lead evidence

- Capture English-captioned screenshots of the blocked commit, baseline pass, new-finding failure, HTML
  report and dashboard filters.
- Include the evidence in the final English report and presentation.
- Review cross-feature integration and approve releases only after all P0 work is green.

## Definition of Done

Implementation is merged, CI is green, no credential material is stored in a baseline, English user
documentation is current, screenshots exist, and Lala can demonstrate and explain the five milestones.
