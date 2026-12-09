# Capstone Tasks — Team Instructions

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

This directory contains the current task briefs for the six-member LeakLens capstone team. The briefs
separate historical hackathon responsibilities from current capstone ownership. Hackathon commits used a
shared account, so commit identity alone must not be treated as evidence of personal authorship.

The current plan and integration order are maintained in
[`CAPSTONE_FINAL_PLAN.md`](../CAPSTONE_FINAL_PLAN.md). Historical disagreements are recorded in
[`TASK_RECONCILIATION.md`](../TASK_RECONCILIATION.md).

The six English briefs in this directory are the distributable task records. Earlier drafts
remain available through Git history; tracked repository documentation is English-only.

## Team ownership

| Member | Branch | Current responsibility | Verified state on 2026-12-08 |
|---|---|---|---|
| Lala Maharramli | `feat/precommit-baseline` | Staged scanning, pre-commit hook, baseline engine, baseline-aware reports/dashboard | Merged in PR #4; main CI is green |
| Ali Azimzada | `feat/breach-intel` | Breach Intelligence v2, architecture and integration | Corrected implementation merged in PR #16; all six PR checks passed |
| Lala Aliyeva | `feat/rules-v2` | Detection Rules v2 and token validation | Merged in PR #11 |
| Khayyam Sharbatli | `feat/benchmark` | Benchmarking and detection evaluation | Core merged in PR #10; PR #17 rerun is green, but peak memory and public triage remain |
| Heydar Ibrahimov | `feat/risk-score-v2` | Risk scoring and risk-based policy | Merged in PR #13 |
| Fizuli Gasimov | `feat/ci-integrations-v2` | CI/CD Integrations v2, Code Quality/JUnit, GitLab, PR reporting and release engineering | Merged in PR #15; v1.0.0 released by tag; sticky PR comment verified on PR #29; GitLab MR evidence remains |

Only work visible on GitHub with reproducible tests or CI is considered verified. Local, unpushed work is
**NOT VERIFIED**, not assumed absent.

## Required workflow

1. Start from the latest `main`.
2. Read this file, your individual brief, `docs/CODEBASE.md`, `docs/ARCHITECTURE.md`, and
   `CONTRIBUTING.md`.
3. Keep commits small and use English commit messages.
4. Run focused tests after each meaningful change.
5. Before opening a PR, run the full test suite, Ruff and LeakLens self-scan.
6. Open a PR to `main` and request the reviewers named in your brief.
7. Do not rebase, force-push, rewrite published history, delete branches, publish packages or create a
   release without team-lead approval.

For a shared remote branch, prefer a non-destructive merge of current `main`:

```bash
git fetch origin
git switch <your-branch>
git merge origin/main
```

## Security rules

1. Never commit a real credential, including an expired one. Generate test values at runtime through
   `leaklens/fakes.py`.
2. Never print or persist a complete secret. Use `masking.mask_secret()` and
   `masking.fingerprint()` where appropriate.
3. Network features must be opt-in, have timeouts, and degrade to `unknown` without stopping a scan.
4. Do not weaken an existing test merely to make a new implementation pass.
5. Preserve stable report identities and backward compatibility.
6. Treat forked pull requests as untrusted. Do not execute privileged code or expose repository secrets.
7. All tracked repository documentation, code comments, PR descriptions and commit messages must be in
   English. Personal Azerbaijani notes must stay outside the repository.

## Common verification

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -c "from leaklens.cli import app; app()" scan . --fail-on high -q
```

The self-scan must pass. If it reports a test fixture, construct the synthetic value at runtime instead of
adding a broad allowlist.

## Integration order

The baseline, rules, benchmark core, risk, CI/CD and Breach Intelligence milestones are already merged. The remaining functional sequence is:

1. Complete PR #17 peak-memory and public-finding triage evidence without reducing the existing scope.
2. Review and merge PR #18, then retarget the English-only cleanup PR #19 to `main`.
3. Complete the final English report, presentation, external CI evidence and release-readiness review.
4. Create a release only after explicit team-lead approval.

Every member must be able to demonstrate their own feature, explain the relevant files and security choices,
and show the tests that prove acceptance.
