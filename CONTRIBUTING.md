# Contributing to LeakLens

Thanks for helping make secret leaks rarer. This guide covers the workflow the team uses.

## Development setup

```bash
git clone <your-fork-url> leaklens && cd leaklens
python -m venv .venv
source .venv/bin/activate          # Windows: see below
pip install -e ".[dev]"
pytest                              # all tests must pass
ruff check .                        # must be clean
```

Windows PowerShell often blocks `Activate.ps1` (execution policy). You do not need it: call
the tools in the venv directly, e.g. `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`,
`.\.venv\Scripts\python.exe -m pytest`, `.\.venv\Scripts\ruff.exe check .`.

Git must be on your `PATH`. The dashboard needs the `dashboard` extra (included in `dev`).

## Workflow

1. Create a branch from `main`: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`.
2. Keep changes inside the modules you own (see the ownership table in the README) or ask
   the owner for review.
3. Write tests first for detection changes. Every new rule needs a positive test and at
   least one negative (placeholder / look-alike) test.
4. Run `pytest` and `ruff check .` locally.
5. Commit with [Conventional Commits](https://www.conventionalcommits.org/):
   `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`.
6. Open a pull request. CI runs lint, tests, a demo scan and a LeakLens self-scan that
   fails on findings of severity `high` or above.

## Golden rules (security)

- **Never commit a real secret, not even an expired one.** Tests and demos generate fake
  secrets at runtime with `leaklens/fakes.py` (split prefixes plus a seeded RNG), so
  GitHub push protection and our own self-scan stay quiet.
- **Never print, log or persist a full secret.** Use `masking.mask_secret()` and
  `masking.fingerprint()`. In tests use `assert_no_leak()` from `tests/conftest.py`;
  a plain `assert secret in text` would echo the value when it fails.
- **Network features are opt-in**, need a timeout, and must degrade to `unknown` offline.
- Every Python module starts with a docstring containing an `Author/Owner:` line.

## Adding a detection rule

See [docs/RULES.md](docs/RULES.md).

## Releasing

See [docs/RELEASE.md](docs/RELEASE.md) for the full release procedure (tag, TestPyPI via
trusted publishing, GitHub Release, manual Docker Hub push). In short: bump
`pyproject.toml`, update `CHANGELOG.md`, tag `vX.Y.Z` on green `main`; `release.yml` builds,
tests and publishes. Consumers of the GitHub Action pin the tag
(`uses: aliazmv/LeakLens@vX.Y.Z`).
