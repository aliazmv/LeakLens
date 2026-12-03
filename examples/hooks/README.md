# Pre-commit hooks for LeakLens

*Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)*

Three ways to block a secret before it reaches Git history. All of them run the same
command - `leaklens scan --staged` - so the policy gate, the allowlist and the masking
behave identically.

| Variant | Install | Needs |
|---|---|---|
| Built-in installer | `leaklens install-hook` (in the repository) | LeakLens installed |
| pre-commit framework | add this repo to `.pre-commit-config.yaml` (see `.pre-commit-hooks.yaml`) | pre-commit |
| Docker | `cp examples/hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit` | Docker only |

## 1. Built-in installer (recommended)

```powershell
cd path\to\your\repo
leaklens install-hook                 # write .git/hooks/pre-commit
leaklens install-hook --force         # replace an existing hook (saved as .bak first)
leaklens uninstall-hook               # remove only the hook LeakLens wrote
```

The hook embeds the interpreter that installed it and calls
`<python> -m leaklens scan --staged`, so it keeps working when the virtual environment is
not active. It holds no configuration: the threshold comes from `fail_on` in
`.leaklens.yml` (default `high`).

An existing hook is never overwritten without `--force`, and `--force` copies it to
`pre-commit.bak` (`pre-commit.bak.1`, `.bak.2`, ... if that name is taken) before writing.
`uninstall-hook` only deletes a file that starts with the `# leaklens-hook` marker, so a
hook from another tool is left alone.

## 2. pre-commit framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/aliazmv/LeakLens
    rev: v0.7.1
    hooks:
      - id: leaklens
```

`pass_filenames: false` is deliberate: the hook scans the Git index itself, so a partly
staged file or a rename is handled the same way as `git commit` would handle it.

## 3. Docker

`examples/hooks/pre-commit` is a self-contained POSIX `sh` script that mounts the
repository and runs the published image; it needs no Python and no `leaklens` on PATH.
It mirrors `bin/leaklens`, including the Git Bash handling (`pwd -W`, `MSYS_NO_PATHCONV`)
and the conditional `-t` for the container TTY.

## What a blocked commit looks like

```text
+--------------------------- LeakLens staged scan ----------------------------+
| payment-service  (staged, 1 file(s), 1 added line(s), 0.12s)                |
| Findings: 1   critical: 1   high: 0   medium: 0   low: 0                    |
+-----------------------------------------------------------------------------+
| CRITICAL | github-pat | billing/client.py:14 | ghp_****Xy #17b177           |
+-----------------------------------------------------------------------------+
Policy gate FAILED: 1 finding(s) at or above 'high'.
```

Only the masked value and a short fingerprint are shown. To keep a known-safe line, add
`# leaklens:ignore` to it (visible in review). `git commit --no-verify` skips every hook
and is not a fix.

## Security notes

- A baseline is triage metadata, not proof that a credential is safe: rotate it anyway.
- The hook runs on the developer machine; CI still needs `leaklens scan . --fail-on high`
  (see `examples/ci/`) because hooks can be skipped with `--no-verify`.
