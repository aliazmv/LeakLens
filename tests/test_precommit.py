"""Tests for the staged (pre-commit) scan and the installable Git hooks.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

Every fake credential comes from ``leaklens.fakes`` at runtime; no literal secret is
stored in this file. The staged scan must look at the Git index only: never at unstaged
work-tree edits, never at history, never at deleted lines. The hook tests go through a
real ``git commit`` because a unit test of the hook text proves nothing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leaklens import fakes, hooks
from leaklens.cli import app
from leaklens.hooks import HookError
from leaklens.scanner import Scanner
from tests.conftest import GIT_ENV, assert_no_leak, commit_file, git, requires_git

runner = CliRunner()


def _find_bash() -> str | None:
    """Return a bash executable (Git Bash on Windows), or None."""
    found = shutil.which("bash")
    if found:
        return found
    program_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    candidate = Path(program_files) / "Git" / "bin" / "bash.exe"
    return str(candidate) if candidate.exists() else None


BASH = _find_bash()
requires_bash = pytest.mark.skipif(BASH is None, reason="bash not available")


def stage(repo: Path, rel: str, content: str | None) -> None:
    """Write (or delete) a file and stage it, without committing."""
    if content is None:
        git(repo, "rm", "-q", rel)
        return
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    git(repo, "add", rel)


def try_commit(repo: Path, message: str = "commit") -> subprocess.CompletedProcess[str]:
    """Run a real ``git commit`` (hooks included) without raising on failure."""
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", message],
        cwd=repo, capture_output=True, encoding="utf-8", errors="replace",
        env={**os.environ, **GIT_ENV},
    )


def staged_scan(repo: Path):
    """Run a staged scan directly through the scanner (no CLI)."""
    return Scanner().scan_staged(str(repo))


@requires_git
def test_staged_secret_is_found_and_marked(make_repo) -> None:
    repo = make_repo("staged")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=31)
    stage(repo, "src/config.py", f'TOKEN = "{gh}"\n')

    result = staged_scan(repo)
    [finding] = result.findings
    assert result.scan_mode == "staged"
    assert finding.commit_sha == "STAGED"
    assert finding.exposure_status.value == "active"
    assert (finding.file, finding.line, finding.rule_id) == ("src/config.py", 1, "github-pat")
    assert finding.severity.value == "critical"  # high base, raised because it is active
    assert finding.head_locations == ["src/config.py:1"]


@requires_git
def test_unstaged_edit_is_not_scanned(make_repo) -> None:
    repo = make_repo("unstaged")
    stage(repo, "app.py", "DEBUG = False\n")
    commit_file(repo, "README.md", "base\n", "base")
    gh = fakes.make("github-pat", seed=32)
    (repo / "app.py").write_text(f'TOKEN = "{gh}"\n', encoding="utf-8")  # not staged

    assert staged_scan(repo).findings == []


@requires_git
def test_deleted_line_is_not_a_new_exposure(make_repo) -> None:
    repo = make_repo("deleted")
    gh = fakes.make("github-pat", seed=33)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "add token")
    stage(repo, "app.py", "TOKEN = None\n")

    result = staged_scan(repo)
    assert result.findings == []
    assert result.lines_scanned == 1  # the replacement line only


@requires_git
def test_staged_deletion_of_a_whole_file_is_ignored(make_repo) -> None:
    repo = make_repo("rmfile")
    gh = fakes.make("github-pat", seed=34)
    commit_file(repo, "leak.py", f'TOKEN = "{gh}"\n', "add token")
    stage(repo, "leak.py", None)

    assert staged_scan(repo).findings == []


@requires_git
def test_staged_scan_does_not_read_history(make_repo) -> None:
    repo = make_repo("history")
    gh = fakes.make("github-pat", seed=35)
    commit_file(repo, "app.py", f'TOKEN = "{gh}"\n', "committed token")
    commit_file(repo, "README.md", "base\n", "base")
    stage(repo, "README.md", "base\nmore docs\n")

    result = staged_scan(repo)  # the committed token is history, not a staged addition
    assert result.findings == []


@requires_git
def test_staged_line_numbers_are_new_file_lines(make_repo) -> None:
    repo = make_repo("lines")
    base = "".join(f"x{i} = {i}\n" for i in range(1, 41))
    commit_file(repo, "app.py", base, "base")
    first = fakes.make("github-pat", seed=36)
    second = fakes.make("slack-webhook", seed=37)
    lines = base.splitlines(keepends=True)
    lines[1] = f'A = "{first}"\n'    # file line 2
    lines[37] = f'B = "{second}"\n'  # file line 38
    stage(repo, "app.py", "".join(lines))

    result = staged_scan(repo)
    assert {f.line for f in result.findings} == {2, 38}


@requires_git
def test_same_secret_staged_in_two_files_is_two_findings(make_repo) -> None:
    repo = make_repo("copies")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=38)
    stage(repo, "a.py", f'TOKEN = "{gh}"\n')
    stage(repo, "b.py", f'TOKEN = "{gh}"\n')

    result = staged_scan(repo)
    assert {f.file for f in result.findings} == {"a.py", "b.py"}
    assert result.summary.unique_secrets == 1


@requires_git
@pytest.mark.parametrize("option", ["diff.mnemonicPrefix", "diff.noprefix"])
def test_reported_paths_ignore_the_users_diff_prefix_config(make_repo, option: str) -> None:
    """With diff.mnemonicPrefix git prints "+++ i/app.py" for a staged diff, and with
    diff.noprefix "+++ b/x.py" for a file in a folder named b/. Paths must not change,
    or baseline entries, allowlists and test paths no longer match."""
    repo = make_repo("prefix")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    git(repo, "config", option, "true")
    gh = fakes.make("github-pat", seed=39)
    stage(repo, "src/config.py", f'TOKEN = "{gh}"\n')
    stage(repo, "b/keys.py", f'TOKEN = "{gh}"\n')

    assert {f.file for f in staged_scan(repo).findings} == {"src/config.py", "b/keys.py"}
    git(repo, "commit", "-q", "-m", "add")
    history = Scanner().scan(str(repo))
    assert {f.file for f in history.findings} == {"src/config.py", "b/keys.py"}


@requires_git
def test_inline_ignore_suppresses_a_staged_finding(make_repo) -> None:
    repo = make_repo("ignore")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=39)
    stage(repo, "app.py", f'TOKEN = "{gh}"  # leaklens:ignore\n')

    assert staged_scan(repo).findings == []


@requires_git
def test_staged_cli_passes_on_an_empty_index(make_repo, tmp_path: Path) -> None:
    repo = make_repo("clean")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    out = tmp_path / "reports"

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "No staged secrets" in res.output
    assert not out.exists()  # a hook must not write reports into the repository


@requires_git
def test_staged_cli_defaults_to_the_current_folder(make_repo, monkeypatch) -> None:
    repo = make_repo("cwd")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=40)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')
    monkeypatch.chdir(repo)

    res = runner.invoke(app, ["scan", "--staged", "--fail-on", "high"])
    assert res.exit_code == 1, res.output
    assert "leak.py:1" in res.output


@requires_git
def test_staged_cli_blocks_under_policy_and_stays_masked(make_repo) -> None:
    repo = make_repo("block")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=41)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--fail-on", "high"])
    assert res.exit_code == 1, res.output
    assert "Policy gate FAILED" in res.output
    assert "leak.py:1" in res.output
    assert "leaklens:ignore" in res.output  # safe remediation guidance is shown
    assert_no_leak(res.output, gh)


@requires_git
def test_staged_cli_honours_fail_on_none(make_repo) -> None:
    repo = make_repo("nopolicy")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    gh = fakes.make("github-pat", seed=42)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    res = runner.invoke(app, ["scan", str(repo), "--staged", "--fail-on", "none"])
    assert res.exit_code == 0, res.output
    assert "Policy gate disabled" in res.output


@requires_git
def test_staged_cli_rejects_history_only_flags(make_repo) -> None:
    repo = make_repo("flags")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")

    for flag in (["--since", "2024-01-01"], ["--max-commits", "5"], ["--no-git"]):
        res = runner.invoke(app, ["scan", str(repo), "--staged", *flag])
        assert res.exit_code == 2, res.output
        assert "--staged" in res.output


@requires_git
def test_staged_scan_requires_a_git_repository(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    res = runner.invoke(app, ["scan", str(plain), "--staged"])
    assert res.exit_code == 2, res.output
    assert "not a git repository" in res.output


@requires_git
def test_staged_scan_refuses_unresolved_conflicts(make_repo) -> None:
    repo = make_repo("conflict")
    commit_file(repo, "app.py", "value = 1\n", "base")
    git(repo, "checkout", "-q", "-b", "other")
    commit_file(repo, "app.py", "value = 2\n", "other side")
    git(repo, "checkout", "-q", "main")
    commit_file(repo, "app.py", "value = 3\n", "main side")
    merge = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "merge", "other"],
        cwd=repo, capture_output=True, check=False,
        env={**os.environ, **GIT_ENV},
    )
    assert merge.returncode != 0  # the merge really conflicted

    res = runner.invoke(app, ["scan", str(repo), "--staged"])
    assert res.exit_code == 2, res.output
    assert "unresolved merge conflicts" in res.output


@requires_git
def test_staged_scan_is_fast_on_a_small_repository(make_repo) -> None:
    repo = make_repo("fast")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    stage(repo, "app.py", "DEBUG = False\nPORT = 8080\n")

    result = staged_scan(repo)
    assert result.findings == []
    assert result.duration_seconds < 2.0  # a pre-commit hook must not feel slow


# --------------------------------------------------------------------------- hooks


def test_hook_path_honours_git(make_repo) -> None:
    repo = make_repo("hookpath")
    path = hooks.hook_path(repo)
    assert path == (repo / ".git" / "hooks" / "pre-commit").resolve()


def test_hook_path_rejects_a_plain_folder(tmp_path: Path) -> None:
    with pytest.raises(HookError, match="not a git repository"):
        hooks.hook_path(tmp_path)


@requires_git
def test_install_creates_an_executable_lf_hook(make_repo) -> None:
    repo = make_repo("hookinstall")
    path, backup = hooks.install(repo)
    assert backup is None
    text = path.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh")
    assert hooks.MARKER in text
    assert "scan --staged" in text
    assert "\r\n" not in text          # Git Bash runs the file through sh
    assert text.endswith("\n")
    assert os.access(path, os.X_OK)


@requires_git
def test_install_is_idempotent_without_a_backup(make_repo) -> None:
    repo = make_repo("hookidem")
    first, _ = hooks.install(repo)
    second, backup = hooks.install(repo)
    assert second == first
    assert backup is None              # our own hook is replaced, not backed up
    assert not (first.parent / "pre-commit.bak").exists()


@requires_git
def test_install_preserves_an_existing_hook(make_repo) -> None:
    repo = make_repo("hookexisting")
    path = hooks.hook_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    user_hook = "#!/bin/sh\necho my own checks\n"
    path.write_text(user_hook, encoding="utf-8")

    with pytest.raises(HookError, match="--force"):
        hooks.install(repo)
    assert path.read_text(encoding="utf-8") == user_hook


@requires_git
def test_force_backs_up_the_existing_hook_first(make_repo) -> None:
    repo = make_repo("hookforce")
    path = hooks.hook_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    user_hook = "#!/bin/sh\necho my own checks\n"
    path.write_text(user_hook, encoding="utf-8")

    installed, backup = hooks.install(repo, force=True)
    assert installed == path
    assert backup is not None and backup.name == "pre-commit.bak"
    assert backup.read_text(encoding="utf-8") == user_hook
    assert hooks.MARKER in path.read_text(encoding="utf-8")


@requires_git
def test_force_never_overwrites_an_older_backup(make_repo) -> None:
    repo = make_repo("hookforce2")
    path = hooks.hook_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    for text in ("#!/bin/sh\necho first\n", "#!/bin/sh\necho second\n"):
        path.write_text(text, encoding="utf-8")
        _, backup = hooks.install(repo, force=True)
        assert backup is not None
    first_backup = path.with_name("pre-commit.bak")
    second_backup = path.with_name("pre-commit.bak.1")
    assert first_backup.read_text(encoding="utf-8") == "#!/bin/sh\necho first\n"
    assert second_backup.read_text(encoding="utf-8") == "#!/bin/sh\necho second\n"


@requires_git
def test_uninstall_removes_only_the_leaklens_hook(make_repo) -> None:
    repo = make_repo("hookuninstall")
    path, _ = hooks.install(repo)
    assert hooks.uninstall(repo) == path
    assert not path.exists()
    assert hooks.uninstall(repo) is None   # idempotent


@requires_git
def test_uninstall_preserves_a_user_hook(make_repo) -> None:
    repo = make_repo("hookuninstallsafe")
    path = hooks.hook_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    user_hook = "#!/bin/sh\necho my own checks\n"
    path.write_text(user_hook, encoding="utf-8")

    with pytest.raises(HookError, match="not installed by LeakLens"):
        hooks.uninstall(repo)
    assert path.read_text(encoding="utf-8") == user_hook


@requires_git
def test_hook_cli_install_and_uninstall(make_repo) -> None:
    repo = make_repo("hookcli")
    res = runner.invoke(app, ["install-hook", str(repo)])
    assert res.exit_code == 0, res.output
    assert "hook installed" in res.output
    assert hooks.is_leaklens_hook(hooks.hook_path(repo))

    res = runner.invoke(app, ["uninstall-hook", str(repo)])
    assert res.exit_code == 0, res.output
    assert "hook removed" in res.output
    assert not hooks.hook_path(repo).exists()

    res = runner.invoke(app, ["uninstall-hook", str(repo)])
    assert res.exit_code == 0 and "No pre-commit hook" in res.output


def test_hook_cli_reports_a_plain_folder(tmp_path: Path) -> None:
    res = runner.invoke(app, ["install-hook", str(tmp_path)])
    assert res.exit_code == 2, res.output
    assert "not a git repository" in res.output


@requires_git
def test_hook_script_has_no_secret_and_no_configuration(make_repo) -> None:
    repo = make_repo("hookcontent")
    path, _ = hooks.install(repo)
    text = path.read_text(encoding="utf-8")
    assert "fail-on" not in text and "DD_API_KEY" not in text
    for marker in ("TOKEN", "ghp_", "sk_live_", "password"):
        assert marker not in text


@requires_git
@requires_bash
def test_hook_is_valid_posix_shell(make_repo) -> None:
    repo = make_repo("hooksyntax")
    path, _ = hooks.install(repo)
    checked = subprocess.run(
        [BASH, "-n", str(path)], capture_output=True, encoding="utf-8", errors="replace"
    )
    assert checked.returncode == 0, checked.stderr


@requires_git
@requires_bash
def test_git_bash_execution_blocks_a_staged_secret(make_repo) -> None:
    """Run the hook the way Git Bash does (``sh <hook>``), not just inspect its text."""
    repo = make_repo("hookbash")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    path, _ = hooks.install(repo)
    gh = fakes.make("github-pat", seed=52)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    ran = subprocess.run(
        [BASH, str(path)], cwd=repo, capture_output=True, encoding="utf-8", errors="replace"
    )
    assert ran.returncode == 1
    assert "github-pat" in ran.stdout + ran.stderr
    assert_no_leak(ran.stdout + ran.stderr, gh)


@requires_git
def test_a_real_commit_with_a_fake_secret_is_blocked(make_repo) -> None:
    """The acceptance test: a real ``git commit`` must fail and create no commit."""
    repo = make_repo("blockcommit")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    hooks.install(repo)
    before = git(repo, "rev-parse", "HEAD").strip()

    gh = fakes.make("github-pat", seed=53)
    stage(repo, "billing/client.py", f'TOKEN = "{gh}"\n')
    attempted = try_commit(repo, "add billing client")

    assert attempted.returncode != 0
    output = attempted.stdout + attempted.stderr
    assert "github-pat" in output and "billing/client.py:1" in output
    assert_no_leak(output, gh)
    assert git(repo, "rev-parse", "HEAD").strip() == before
    assert "billing/client.py" in git(repo, "diff", "--cached", "--name-only")


@requires_git
def test_a_clean_commit_succeeds_with_the_hook(make_repo) -> None:
    repo = make_repo("cleancommit")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    hooks.install(repo)
    stage(repo, "app.py", "DEBUG = False\nPORT = 8080\n")

    committed = try_commit(repo, "add port")
    assert committed.returncode == 0, committed.stdout + committed.stderr
    assert git(repo, "log", "-1", "--format=%s").strip() == "add port"


@requires_git
def test_a_commit_after_uninstall_succeeds(make_repo) -> None:
    repo = make_repo("uninstalledcommit")
    commit_file(repo, "app.py", "DEBUG = False\n", "base")
    hooks.install(repo)
    hooks.uninstall(repo)
    gh = fakes.make("github-pat", seed=54)
    stage(repo, "leak.py", f'TOKEN = "{gh}"\n')

    committed = try_commit(repo, "without the hook")
    assert committed.returncode == 0, committed.stdout + committed.stderr
