"""Installation and removal of the LeakLens ``pre-commit`` Git hook.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

The hook is a short POSIX ``sh`` script. Git Bash on Windows runs hooks through
``sh``, so the file is written with LF line endings and an executable bit. It
runs ``<python> -m leaklens scan --staged``, which means the commit is blocked
by the ordinary policy gate (exit 1) and never by a second, separate rule set.

Safety rules implemented here:

* an existing hook is **never** overwritten unless ``--force`` is given, and
  then it is copied first to ``pre-commit.bak`` (``.bak.1``, ``.bak.2`` ... when
  that name is already taken, so no older backup is ever destroyed);
* ``uninstall`` deletes only a file that carries the marker written by this
  module, so a hook from the user or from another tool is left untouched;
* the script contains no secret and no path to a secret - only the interpreter
  path, so it also works when the virtual environment is not active.
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path

from leaklens.git.history import is_git_repo, run_git

HOOK_NAME = "pre-commit"
#: must stay in the first line of the script: it is how uninstall recognises its own hook
MARKER = "# leaklens-hook"
BACKUP_SUFFIX = ".bak"


class HookError(RuntimeError):
    """The hook could not be installed or removed safely."""


def hook_path(repo: Path | str = ".") -> Path:
    """Absolute path of the hook Git will run for ``repo``.

    ``git rev-parse --git-path hooks`` is used instead of hard-coding
    ``.git/hooks`` because it honours ``core.hooksPath``, linked worktrees and
    submodules.
    """
    repo_path = Path(repo)
    if not is_git_repo(repo_path):
        raise HookError(f"not a git repository: {repo_path}")
    reported = run_git(repo_path, "rev-parse", "--git-path", "hooks").strip()
    if not reported:
        raise HookError(f"git could not report the hooks directory of {repo_path}")
    return Path(repo_path, reported).resolve() / HOOK_NAME


def script(executable: str | None = None) -> str:
    """Return the hook script text (LF endings, no credentials, no configuration).

    ``executable`` is the interpreter that installed the hook. Embedding it keeps
    the hook working in a shell where the virtual environment is not active; if it
    disappears, the script falls back to ``leaklens`` on PATH and otherwise fails
    closed with a message that says how to recover.
    """
    python = (executable or sys.executable).replace("\\", "/").replace('"', "")
    return f"""#!/bin/sh
{MARKER}: installed by `leaklens install-hook`; remove it with `leaklens uninstall-hook`.
#
# Blocks the commit when a staged line contains a secret. It holds no secret and
# no configuration: the gate threshold comes from .leaklens.yml.
PYTHON="{python}"
if [ -x "$PYTHON" ]; then
    exec "$PYTHON" -m leaklens scan --staged
fi
if command -v leaklens >/dev/null 2>&1; then
    exec leaklens scan --staged
fi
echo "LeakLens pre-commit hook: cannot find LeakLens (neither the interpreter it was" >&2
echo "installed with nor 'leaklens' on PATH). Reinstall it with" >&2
echo "'leaklens install-hook --force', or delete this file to commit without the check." >&2
exit 1
"""


def is_leaklens_hook(path: Path) -> bool:
    """True if ``path`` carries the marker this module writes (bounded 8 KiB read)."""
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
            return MARKER in handle.read(8192)
    except OSError:
        return False


def _backup(path: Path) -> Path:
    """Copy ``path`` to ``pre-commit.bak`` (or ``.bak.N``) and return the copy."""
    candidate = path.with_name(path.name + BACKUP_SUFFIX)
    counter = 0
    while candidate.exists():
        counter += 1
        candidate = path.with_name(f"{path.name}{BACKUP_SUFFIX}.{counter}")
    try:
        candidate.write_bytes(path.read_bytes())
    except OSError as exc:
        raise HookError(f"could not back up {path}: {exc}") from exc
    return candidate


def install(
    repo: Path | str = ".", force: bool = False, executable: str | None = None
) -> tuple[Path, Path | None]:
    """Install the hook and return ``(hook_path, backup_path_or_None)``.

    An existing LeakLens hook is replaced in place (idempotent, no backup), an
    existing foreign hook raises :class:`HookError` unless ``force`` is set.
    """
    path = hook_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    backup: Path | None = None
    if path.exists() and not is_leaklens_hook(path):
        if not force:
            raise HookError(
                f"{path} already exists and was not written by LeakLens; it was left "
                "untouched. Re-run with --force to save it as pre-commit.bak and replace it."
            )
        backup = _backup(path)
    path.write_text(script(executable), encoding="utf-8", newline="\n")
    with contextlib.suppress(OSError):
        path.chmod(0o755)  # Windows: the executable bit is emulated by Git Bash
    return path, backup


def uninstall(repo: Path | str = ".") -> Path | None:
    """Remove the hook if LeakLens installed it; return the path, or None if absent.

    A hook written by someone else raises :class:`HookError` and is preserved.
    """
    path = hook_path(repo)
    if not path.exists():
        return None
    if not is_leaklens_hook(path):
        raise HookError(f"{path} was not installed by LeakLens; leaving it in place.")
    path.unlink()
    return path


__all__ = [
    "BACKUP_SUFFIX",
    "HOOK_NAME",
    "MARKER",
    "HookError",
    "hook_path",
    "install",
    "is_leaklens_hook",
    "script",
    "uninstall",
]
