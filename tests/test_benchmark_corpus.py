"""Tests for benchmark corpus validation and deterministic public checkouts."""

from __future__ import annotations

import copy
import json
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

import benchmark.run as run_module
from benchmark.corpus import PublicRepo, load_corpus

CORPUS_PATH = Path(__file__).resolve().parents[1] / "benchmark" / "corpus.yaml"
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_PUBLIC = {
    "leaky-repo",
    "test_keys",
    "sample_secrets",
    "NodeGoat",
    "railsgoat",
}
ADDITIONAL_PUBLIC = {
    "flask",
    "gson",
    "gin",
    "express",
    "symfony-console",
}


def test_real_corpus_has_pinned_tools_synthetic_seeds_and_ten_public_repos() -> None:
    corpus = load_corpus(CORPUS_PATH)
    public_names = {repo.name for repo in corpus.public}

    assert public_names == REQUIRED_PUBLIC | ADDITIONAL_PUBLIC
    assert len(corpus.public) == 10
    assert {repo.name for repo in corpus.synthetic} == {
        "demo",
        "noisy",
        "history",
        "providers",
    }
    assert all(isinstance(repo.seed, int) for repo in corpus.synthetic)
    assert all(SHA_PATTERN.fullmatch(repo.sha) for repo in corpus.public)
    assert corpus.tools["gitleaks"].image == "zricethezav/gitleaks:v8.30.1"
    assert corpus.tools["trufflehog"].image == "trufflesecurity/trufflehog:3.100.1"
    assert all(
        tool.repo_digest.rpartition("@")[2].startswith("sha256:")
        for tool in corpus.tools.values()
    )


def _copy_corpus() -> dict[str, Any]:
    document = yaml.safe_load(CORPUS_PATH.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return copy.deepcopy(document)


def _write_corpus(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "corpus.yaml"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def test_loader_rejects_invalid_public_sha(tmp_path: Path) -> None:
    document = _copy_corpus()
    document["public"][0]["sha"] = "not-a-commit"

    with pytest.raises(ValueError, match="40 lowercase hexadecimal"):
        load_corpus(_write_corpus(tmp_path, document))


def test_loader_rejects_latest_image_tag(tmp_path: Path) -> None:
    document = _copy_corpus()
    document["tools"]["gitleaks"]["image"] = "zricethezav/gitleaks:latest"

    with pytest.raises(ValueError, match="latest"):
        load_corpus(_write_corpus(tmp_path, document))


def test_loader_rejects_duplicate_repository_names(tmp_path: Path) -> None:
    document = _copy_corpus()
    document["public"][1]["name"] = document["public"][0]["name"]

    with pytest.raises(ValueError, match="names must be unique"):
        load_corpus(_write_corpus(tmp_path, document))


@pytest.mark.parametrize("bad_name", ["", "../repo", "repo/name", r"repo\name", "two..dots"])
def test_loader_rejects_unsafe_public_names(tmp_path: Path, bad_name: str) -> None:
    document = _copy_corpus()
    document["public"][0]["name"] = bad_name

    with pytest.raises(ValueError):
        load_corpus(_write_corpus(tmp_path, document))


def test_loader_rejects_invalid_repo_digest(tmp_path: Path) -> None:
    document = _copy_corpus()
    document["tools"]["trufflehog"]["repo_digest"] = "trufflesecurity/trufflehog@sha512:abcd"

    with pytest.raises(ValueError, match="repo_digest"):
        load_corpus(_write_corpus(tmp_path, document))


def test_public_findings_and_metrics_use_separate_outputs(tmp_path: Path) -> None:
    finding = run_module.NormalizedFinding(
        tool="gitleaks",
        repo="flask",
        file="src/app.py",
        line=8,
        rule="test-rule",
        fingerprint="0" * 64,
    )
    run = run_module.ToolRun(
        tool="gitleaks",
        findings=[finding],
        seconds=1.25,
        peak_memory_bytes=None,
        peak_memory_reason="psutil could not sample the LeakLens process tree (AccessDenied)",
        peak_memory_method="psutil_process_tree_rss",
        peak_memory_samples=7,
        commit_count=5,
        seconds_excluding_startup=0.75,
        container_startup_baseline_seconds=0.5,
        container_startup_baseline_samples=(0.4, 0.5, 0.6),
    )

    findings_path, summary_path = run_module._write_public_run(tmp_path / "flask", run)
    finding_json = json.loads(findings_path.read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))

    assert set(finding_json[0]) == {
        "tool",
        "repo",
        "file",
        "line",
        "rule",
        "fingerprint",
    }
    assert summary["finding_count"] == 1
    assert summary["run_id"]
    assert summary["timestamp"]
    assert summary["seconds"] == 1.25
    assert summary["seconds_excluding_startup"] == 0.75
    assert summary["peak_memory_bytes"] is None
    assert summary["peak_memory_reason"] == (
        "psutil could not sample the LeakLens process tree (AccessDenied)"
    )
    assert summary["peak_memory_method"] == "psutil_process_tree_rss"
    assert summary["peak_memory_samples"] == 7
    assert summary["commit_count"] == 5
    assert summary["performance"] == {
        "findings_per_1k_commits": 200.0,
        "seconds_per_1k_commits": 250.0,
    }
    assert summary["container_startup_baseline_seconds"] == 0.5
    assert summary["container_startup_baseline_samples_seconds"] == [0.4, 0.5, 0.6]


def _make_local_remote(tmp_path: Path) -> tuple[Path, str]:
    source = tmp_path / "source"
    source.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(source)], check=True)
    for key, value in (("user.name", "Benchmark Test"), ("user.email", "test@example.invalid")):
        subprocess.run(["git", "-C", str(source), "config", key, value], check=True)
    (source / "history.txt").write_text("first\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(source), "add", "history.txt"], check=True)
    subprocess.run(["git", "-C", str(source), "commit", "-qm", "first"], check=True)
    (source / "history.txt").write_text("first\nsecond\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(source), "commit", "-qam", "second"], check=True)
    sha = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "HEAD"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    remote = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(source), str(remote)], check=True)
    return remote, sha


@pytest.mark.parametrize("refuse_sha_fetch", [False, True])
def test_fetch_public_repo_checks_out_full_history_on_bench(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    refuse_sha_fetch: bool,
) -> None:
    remote, sha = _make_local_remote(tmp_path)
    repo_root = tmp_path / "repos"
    destination = repo_root / "checkout"
    monkeypatch.setattr(run_module, "_PUBLIC_REPOS_DIR", repo_root)
    entry = PublicRepo("local-fixture", str(remote), "text", sha, "local test remote")
    original_run = subprocess.run

    if refuse_sha_fetch:
        def refusing_fetch(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if args[:5] == ["git", "-C", str(destination), "fetch", "origin"]:
                return subprocess.CompletedProcess(args, 128, "", "refusing raw SHA")
            return original_run(args, **kwargs)

        monkeypatch.setattr(run_module.subprocess, "run", refusing_fetch)

    checkout = run_module.fetch_public_repo(entry, destination)
    head = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    commits = subprocess.run(
        ["git", "-C", str(checkout), "rev-list", "--all", "--count"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    refs = subprocess.run(
        ["git", "-C", str(checkout), "for-each-ref", "--format=%(refname)"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.splitlines()

    assert head == sha
    assert commits == "2"
    assert refs == ["refs/heads/bench"]
    assert (
        subprocess.run(
            ["git", "-C", str(checkout), "config", "--get", "core.longpaths"],
            capture_output=True,
            check=True,
            text=True,
        ).stdout.strip()
        == "true"
    )
    if refuse_sha_fetch:
        assert "fetch-by-SHA was refused" in capsys.readouterr().out


def test_safe_rmtree_refuses_paths_outside_public_repo_root(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside-repos"
    outside.mkdir()
    marker = outside / "keep.txt"
    marker.write_text("preserve\n", encoding="utf-8")
    marker.chmod(stat.S_IREAD)

    with pytest.raises(ValueError, match="outside benchmark/out/repos"):
        run_module._safe_rmtree(outside)

    assert outside.is_dir()
    assert marker.read_text(encoding="utf-8") == "preserve\n"
    assert marker.stat().st_mode & stat.S_IWRITE == 0
    marker.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_safe_rmtree_refuses_public_repo_root_itself(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "keep.txt"
    marker.write_text("preserve\n", encoding="utf-8")
    monkeypatch.setattr(run_module, "_PUBLIC_REPOS_DIR", tmp_path)

    with pytest.raises(ValueError, match="itself"):
        run_module._safe_rmtree(tmp_path)

    assert marker.read_text(encoding="utf-8") == "preserve\n"


def test_safe_rmtree_clears_read_only_files_inside_allowed_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed_root = tmp_path / "repos"
    checkout = allowed_root / "checkout"
    checkout.mkdir(parents=True)
    marker = checkout / "readonly.txt"
    marker.write_text("remove\n", encoding="utf-8")
    marker.chmod(stat.S_IREAD)
    monkeypatch.setattr(run_module, "_PUBLIC_REPOS_DIR", allowed_root)

    run_module._safe_rmtree(checkout)

    assert not checkout.exists()
