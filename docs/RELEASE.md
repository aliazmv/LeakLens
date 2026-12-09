# Releasing

*Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)*

A release is a `v*` tag on green `main`, a GitHub Release, an optional TestPyPI upload and
(by hand) a Docker Hub image. The pipeline is `.github/workflows/release.yml`; run a `workflow_dispatch`
first as a dry-run — it builds, checks and smoke-tests but publishes nothing.

## 1. Prepare

1. Update `CHANGELOG.md`: move everything under `## [Unreleased]` into a new
   `## [X.Y.Z] - YYYY-MM-DD` section (keep the same Added / Changed / Fixed / Security
   headings).
2. Bump the version in `pyproject.toml` (`[project] version = "X.Y.Z"`).
3. Open a PR, wait for CI (lint, tests, demo scan, self-scan) to go green and merge.

## 2. Tag and release

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```

Pushing the tag triggers `release.yml`, which:

1. runs the tests;
2. stops if the tag does not match `pyproject.toml` (`scripts/check_version.py`);
3. builds the sdist and wheel (`python -m build`) and checks them (`twine check`);
4. smoke-tests the wheel in a clean venv (`leaklens --version` and a demo scan that must
   exit 1);
5. creates a **GitHub Release** with the release notes taken from the CHANGELOG section
   and the wheel + sdist attached (job `github-release`);
6. publishes to **TestPyPI** with trusted publishing (OIDC), no API token, only when the
   repository variable `TESTPYPI_PUBLISH` is `true` (job `testpypi`). It is off: the
   `leaklens` name on TestPyPI belongs to another project, so the upload would fail. The
   GitHub Release does not depend on it.

`workflow_dispatch` runs the same build/test steps and publishes nothing (dry-run).

Latest verified dry-run: GitHub Actions run
[`48028500356`](https://github.com/aliazmv/LeakLens/actions/runs/48028500356) on 2026-12-08.
The build, test suite, package build, `twine check`, clean-wheel installation and demo smoke
test passed. The publish job was skipped because the run used `workflow_dispatch` rather
than a version tag. GitHub emitted a non-blocking Node.js action-runtime deprecation annotation;
update the affected action majors during release maintenance after core capstone integration.

## 3. Trusted publishing (one time)

Publishing to TestPyPI uses [trusted publishing](https://docs.pypi.org/trusted-publishers/),
so no token secret is ever stored in CI. Before the first real release the repo admin
(Ali) configures a **pending publisher** on TestPyPI for the project with:

| Setting | Value |
|---|---|
| Project name | `leaklens` |
| Owner | `aliazmv` |
| Repository name | `LeakLens` |
| Workflow name | `release.yml` |
| Environment name | `testpypi` |

`leaklens` is already taken on TestPyPI (checked 2026-12-09), so agree an alternative
distribution name with the team first, configure the pending publisher for it and then set
the repository variable `TESTPYPI_PUBLISH=true`. The first tag push creates the project.

For the `v1.0.0rc1` verification (before `v1.0.0`, with Lala Maharramli), the release
pipeline must show only the dry-run green.

## 4. Docker image (manual)

Docker Hub publishing is **not** part of `release.yml` — the team keeps the Docker Hub
secrets out of CI. Ali pushes the image by hand after the release:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t aliazmv/leaklens:X.Y.Z -t aliazmv/leaklens:latest --push .
```

`docker.yml` only builds and smoke-tests the image on every change.
