# CI/CD integrations

*Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)*

LeakLens ships two CI report formats that turn a scan into something developers see
directly in their merge request, plus a reusable GitHub Action, a GitLab CI/CD include
template, a Jenkins pipeline and a release pipeline.

| Format | File | Read by | Tier |
|---|---|---|---|
| Code Quality | `<repo>.codequality.json` | GitLab MR widget | Free (MR widget); pipeline details view Premium; project quality view Ultimate |
| JUnit XML | `<repo>.junit.xml` | GitLab unit test reports, Jenkins `junit` step, Azure DevOps | Free |

Both are produced with `leaklens scan . --format codequality,junit` (comma-separated,
case-insensitive). Neither file contains a full secret, a masked value or the secret's
SHA-256 fingerprint: the Code Quality `fingerprint` is the stable LeakLens finding id
(`LL-…`), a hash of the secret fingerprint *and* the file path, so the MR widget can
be shown to anyone who can read the merge request.

---

## Report formats

### GitLab Code Quality (`--format codequality`)

Follows the [Code Quality report format](https://docs.gitlab.com/ee/ci/testing/code_quality.html#code-quality-report-format)
(a subset of the CodeClimate spec). One object per finding:

| Field | Value |
|---|---|
| `description` | Rule name, exposure, first commit and 0-100 risk score, e.g. `Anthropic API Key: ACTIVE secret, first committed 2025-01-28 (15d3edcb), risk 74/100`; findings accepted in a baseline end with `, accepted in baseline` |
| `check_name` | `rule_id` |
| `fingerprint` | `Finding.id` (`LL-…`, stable) — **not** the secret's SHA-256 |
| `severity` | critical → `blocker`, high → `critical`, medium → `major`, low → `minor` |
| `location.path` | relative file path (no `./` prefix) |
| `location.lines.begin` | first line |

**Archived findings** (secret no longer in `HEAD`, only in history) are included too;
their `description` starts with `ARCHIVED (history only):`. GitLab renders each finding
as a Code Quality violation with its severity colour and shows the description text in
the MR widget; the pipeline's Code Quality tab (Premium) lists them all. GitLab deduplicates
findings by `fingerprint`, so a secret that moves between active and archived across
commits is tracked as the same violation.

GitLab's parser rejects a UTF-8 byte order mark at the start of the file — LeakLens never
writes one.

### JUnit XML (`--format junit`)

One `<testsuite name="LeakLens">` with a `<testcase>` per finding: `classname` = `rule_id`,
`name` = `<file>:<line> (<id>)`. A finding that violates the policy gate (severity at or
above `--fail-on` **and** confidence at or above `--min-confidence`, or risk score at or
above `--fail-on-risk` when set) becomes a `<failure>`; everything else becomes
`<skipped>`, including findings accepted in a baseline (their message ends with
`accepted in baseline`). Every message carries the finding's `risk N/100`. The scan
records the effective `fail_on` / `fail_on_risk` in the JSON report's `settings`, so
`leaklens report` and `leaklens pr-comment` re-render the same verdict later. With no findings a single passing testcase
(`LeakLens policy gate`) is emitted so a CI server never errors on an empty report. The XML
is built with `xml.etree.ElementTree`, so file names containing `<`, `&` or `"` cannot
break it. GitLab parses `testcase` `classname`/`name`/`file` and the `failure`/`skipped`
element content ([unit test reports](https://docs.gitlab.com/ee/ci/testing/unit_test_reports.html));
Jenkins and Azure DevOps also read the `testsuite` `tests`/`failures`/`errors`/`skipped`
attributes, which are emitted as well.

---

## GitHub Action

`action.yml` installs LeakLens, scans the full history, writes the requested reports,
uploads SARIF to code scanning and the reports as an artifact, writes a Markdown job
summary, and fails the job on policy violations.

```yaml
name: secret-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write        # SARIF upload
  actions: read                 # private repos: upload-sarif reads the workflow run
  pull-requests: write          # only for comment-on-pr: true
jobs:
  leaklens:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0         # REQUIRED: full history
      - uses: aliazmv/LeakLens@v1.0.0
        with:
          fail-on: high
          format: json,html,sarif,codequality,junit
          comment-on-pr: "true"
```

### PR comment (`comment-on-pr`)

When `comment-on-pr: "true"` and the event is `pull_request`, the action runs
`leaklens pr-comment <report.json>`, which posts the gate verdict, counts and the 10 most
important (masked) findings to the pull request. The comment carries a hidden marker
(`<!-- leaklens-report -->`); on every push the previous comment is found and *updated*
instead of appending a new one.

Configuration is read only from environment variables: `GITHUB_TOKEN`, `GITHUB_REPOSITORY`
and `GITHUB_EVENT_PATH` (the PR number is the event's `number`). Requests use
[the issue comments REST API](https://docs.github.com/en/rest/issues/comments)
(`GET`/`POST` `/repos/{owner}/{repo}/issues/{number}/comments`, `PATCH`
`/repos/{owner}/{repo}/issues/comments/{id}`) with a timeout.

**Fork limitation:** on a pull request from a fork, `GITHUB_TOKEN` can read but not
write. A `403` degrades to a `::warning::` and never fails the job. The workflow must
grant `pull-requests: write`; without it the comment step is a no-op warning.

The action is dogfooded in `.github/workflows/leaklens.yml`; the `action-test` job scans a
generated demo repository and asserts the action returns `exit-code == 1` and the expected
`findings` count, and that the `codequality` and `junit` reports were produced.

---

## GitLab CI/CD

`ci/gitlab/leaklens.yml` is an include-able template configured through
[`spec: inputs`](https://docs.gitlab.com/ee/ci/yaml/inputs.html): `stage`, `image`,
`fail-on`, `formats`, `output-dir`. It runs on merge request pipelines and the default
branch (`rules:`), scans the full history (`GIT_DEPTH: "0"`), declares
`artifacts:reports:codequality` and `artifacts:reports:junit` with `when: always`, and
keeps HTML/JSON/SARIF/DefectDojo as ordinary artifacts. The image tag is pinned (never
`latest`).

Because the LeakLens repository is private, `include: remote:` over a raw GitHub link does
not work. Two ways to use it:

1. **`include: local:` (works today)** — copy `ci/gitlab/leaklens.yml` into your repo:

   ```yaml
   include:
     - local: ci/gitlab/leaklens.yml
       inputs:
         image: aliazmv/leaklens:1.0.0
         fail-on: high
         formats: json,html,sarif,codequality,junit
   ```

2. **`include: remote:` (once the repo is public)** — reference the raw file directly.

LeakLens names its reports after the checkout directory (the project path), which can
differ from `$CI_PROJECT_NAME`, so the job copies the Code Quality and JUnit reports to fixed
names (`leaklens.codequality.json`, `leaklens.junit.xml`) for `artifacts:reports`.

The public image has the Code Quality and JUnit formats since `1.0.0`. If the runner cannot
reach Docker Hub, push the image to a registry it can reach (your project's
[Container Registry](https://docs.gitlab.com/ee/user/packages/container_registry/), Nexus, ...)
and point the template's `image` input at it:

```bash
docker pull aliazmv/leaklens:1.0.0
docker tag aliazmv/leaklens:1.0.0 registry.example.com/<namespace>/leaklens:1.0.0
docker push registry.example.com/<namespace>/leaklens:1.0.0
```

Optional DefectDojo upload (`DD_URL` / `DD_API_KEY`) and alert (`ALERT_TO` +
`TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`, or Slack / Discord / webhook variables) use
masked CI/CD variables and are skipped when unset.

---

## Jenkins

`examples/ci/Jenkinsfile` scans with `--format …,junit` and publishes the report with the
[`junit` step](https://www.jenkins.io/doc/pipeline/steps/junit/) in `post { always { … } }`,
so findings appear in the build's test results even when the gate fails the build.

---

## Which format appears where

| Format | GitHub | GitLab | Jenkins | Azure DevOps |
|---|---|---|---|---|
| JSON / HTML / SARIF | artifact / code scanning | artifact | archived artifact | artifact |
| Code Quality | – | MR widget (free) | – | – |
| JUnit | – | MR widget + Tests tab (free) | test results | test results |
| Markdown job summary | Actions job summary | – | – | – |

## Required permissions

| Integration | Permission |
|---|---|
| GitHub SARIF upload | `security-events: write` (+ `actions: read` in private repos) |
| GitHub PR comment | `pull-requests: write` (on a fork PR the token stays read-only) |
| TestPyPI trusted publishing | `id-token: write` (job-level) |
| GitHub Release | `contents: write` |
