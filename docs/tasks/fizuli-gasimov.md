# Task: CI/CD Integrations v2

**Owner:** Fizuli Gasimov, Reporting and CI/CD Engineer
**Branch:** `feat/ci-integrations` (original), `feat/ci-integrations-v2` (PR #15)
**Status:** Commit `43d5723` rebased onto `main` with risk/baseline support in PR #15 (`feat/ci-integrations-v2`), CI green; environment evidence pending
**Reviewers:** Ali Azimzada and Lala Maharramli

**ENGLISH STANDARDIZATION — NO SCOPE CHANGE**

Detailed technical specification (field and flag names, API endpoints, manual verification steps and
the starter AI prompt): [`az/fizuli-gasimov.md`](az/fizuli-gasimov.md), the original Azerbaijani brief. This English brief
defines the scope; where the two differ, this brief wins.

Fizuli's original hackathon reporting/CI contributions are preserved. This brief describes the capstone v2
work and does not claim that documentation written for Fizuli was implemented by Fizuli until the code is
verified through a PR.

## P0 scope

1. Add GitLab Code Quality and JUnit reporters.
   - Output must never contain a complete secret, masked secret or secret fingerprint/hash.
   - Reuse `reporting/policy.py`; do not duplicate gate logic.
   - Baselined findings must not appear as new Code Quality issues and should be represented consistently in
     JUnit according to the documented policy.
2. Add a reusable GitLab template with typed `spec:inputs`, full Git history and Code Quality/JUnit report
   artifacts. Document local includes for private repositories and remote includes for public repositories.
3. Add a sticky GitHub PR comment controlled by `comment-on-pr`.
   - Update one marker-based comment instead of posting a new comment on every push.
   - Show gate result, counts and at most ten masked findings.
   - Treat forks as untrusted; do not use `pull_request_target` to execute PR code.
4. Add an Action integration test that exercises the planted-finding/exit-code-1 path and verifies baseline
   and risk fields.
5. Add a tag-gated release workflow plus a `workflow_dispatch` dry run.
   - Build wheel and sdist, run `twine check`, install the wheel into a clean environment and run a smoke test.
   - Manual dispatch must never publish.
   - No package or release may be published without explicit team-lead approval.
6. Write English `docs/CI.md` and `docs/RELEASE.md`, and update README/CHANGELOG.

GitLab Secret Detection output remains P1 optional. SBOM/provenance and additional enterprise platforms are
P2 and must not delay P0.

## Existing branch implementation to verify

Commit `43d5723` includes Code Quality/JUnit reporters, PR comment support, GitLab/release material and tests.
It was cherry-picked onto `main` (authorship kept) in PR #15, which also resolves the `cli.py` conflict with
baseline (#4) and risk (#13), adds `risk_score`/`baselined` to the new formats and makes JUnit failures and the
PR comment honour `--fail-on-risk`. Still required from Fizuli: GitLab MR widget screenshot, PR comment
create/update screenshot, `release.yml` dry-run and the TestPyPI Trusted Publisher values.

## Relevant files

`leaklens/reporting/codequality.py`, `junit.py`, `pr_comment.py`, reporting registration, CLI/multi-scan,
`action.yml`, `.github/workflows/`, `ci/gitlab/leaklens.yml`, CI examples, release scripts, tests,
`docs/CI.md` and `docs/RELEASE.md`.

## Required tests

- Parse generated Code Quality JSON and JUnit XML and assert no credential material or forbidden hash.
- Confirm failure/skipped counts match shared policy for severity, confidence, baseline and risk thresholds.
- Mock PR API POST/PATCH, fork 403 and timeout behavior.
- Exercise the local Action with a planted finding and expected exit code.
- Run release dry-run build, metadata check, clean-wheel install and CLI smoke test without publishing.
- Run full pytest, Ruff, self-scan and Docker smoke checks after merging current `main`.

## Individual demonstration

Show GitLab report artifacts, JUnit failure/skipped semantics, one updated sticky PR comment and the release
dry run. Explain fork safety, permissions and why workflow dispatch cannot publish.

## Definition of Done

The branch is synchronized with current `main`, all security and integration tests are green, documentation
is English, real/manual evidence is attached where external accounts are required, reviewers approve, and a
focused PR is ready. Publication is not required and is not authorized by this task.
