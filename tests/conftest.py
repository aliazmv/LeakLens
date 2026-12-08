"""Shared pytest fixtures: throwaway git repositories and leak assertions.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

requires_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test Dev",
    "GIT_AUTHOR_EMAIL": "dev@example.invalid",
    "GIT_COMMITTER_NAME": "Test Dev",
    "GIT_COMMITTER_EMAIL": "dev@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: Path, *args: str, date: str | None = None) -> str:
    """Run git in ``repo`` with a hermetic identity."""
    env = {**os.environ, **GIT_ENV}
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    out = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        cwd=repo, env=env, capture_output=True, check=True,
    )
    return out.stdout.decode()


def assert_no_leak(text: str, secret: str) -> None:
    """Fail WITHOUT echoing the secret if ``secret`` appears in ``text``."""
    if secret and secret in text:
        pytest.fail("a full secret value leaked into output (value withheld)")


@pytest.fixture
def make_repo(tmp_path: Path) -> Callable[..., Path]:
    """Factory creating an empty git repo; returns its path."""

    def _make(name: str = "repo") -> Path:
        repo = tmp_path / name
        repo.mkdir(parents=True)
        git(repo, "init", "-q", "-b", "main")
        return repo

    return _make


def commit_file(
    repo: Path, rel: str, content: str | None, msg: str, date: str | None = None
) -> str:
    """Write (or delete when ``content`` is None) a file and commit it; returns the SHA."""
    path = repo / rel
    if content is None:
        git(repo, "rm", "-q", rel)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        git(repo, "add", rel)
    git(repo, "commit", "-q", "-m", msg, date=date)
    return git(repo, "rev-parse", "HEAD").strip()


@pytest.fixture(autouse=True)
def _isolated_breach_cache(tmp_path_factory, monkeypatch):
    """Never read or write the user's real Pwned Passwords cache during tests."""
    monkeypatch.setenv("LEAKLENS_CACHE_DIR", str(tmp_path_factory.mktemp("leaklens-cache")))
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
