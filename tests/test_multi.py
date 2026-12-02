"""Tests for multi-repository scanning and the Markdown job summary.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leaklens import fakes
from leaklens.cli import app
from leaklens.multi import SUMMARY_FILENAME, discover_targets, scan_many
from leaklens.reporting.markdown import render_markdown
from leaklens.reporting.policy import evaluate_gate
from tests.conftest import assert_no_leak, commit_file, requires_git

pytestmark = requires_git


@pytest.fixture
def fleet(make_repo, tmp_path: Path) -> tuple[Path, str]:
    gh = fakes.make("github-pat", seed=31)
    a = make_repo("fleet/svc-a")
    commit_file(a, "app.py", f'TOKEN = "{gh}"\n', "token")
    b = make_repo("fleet/svc-b")
    commit_file(b, "README.md", "clean\n", "docs")
    (tmp_path / "fleet" / "not-a-repo").mkdir()
    return tmp_path / "fleet", gh


def test_discover_dir_and_file(fleet, tmp_path: Path) -> None:
    root, _ = fleet
    targets = discover_targets(root)
    assert [Path(t).name for t in targets] == ["svc-a", "svc-b"]
    listing = tmp_path / "repos.txt"
    listing.write_text("# comment\nfleet/svc-b\n\nhttps://example.invalid/x.git\n", "utf-8")
    assert discover_targets(listing)[0].endswith("svc-b")
    assert discover_targets(listing)[1] == "https://example.invalid/x.git"


def test_scan_many_writes_summary(fleet, tmp_path: Path) -> None:
    root, gh = fleet
    out = tmp_path / "out"
    targets = [*discover_targets(root), str(tmp_path / "missing")]
    summary, results = scan_many(targets, out, ["json"], workers=2)
    assert summary.total_findings == 1 and summary.failed == 1
    assert {r.repo for r in results} == {"svc-a", "svc-b"}
    data = json.loads((out / SUMMARY_FILENAME).read_text("utf-8"))
    assert len(data["repos"]) == 3
    md = render_markdown(results, evaluate_gate(results, "high"))
    assert "FAILED" in md and "svc-a" in md
    assert_no_leak(md, gh)


def test_cli_scan_multi(fleet, tmp_path: Path) -> None:
    root, gh = fleet
    out = tmp_path / "o"
    summary_md = tmp_path / "step.md"
    res = CliRunner().invoke(
        app,
        ["scan-multi", str(root), "--out", str(out), "--workers", "2"],
        env={"GITHUB_STEP_SUMMARY": str(summary_md)},
    )
    assert res.exit_code == 1, res.output
    assert (out / "svc-a.json").exists() and (out / "svc-b.html").exists()
    assert "LeakLens secret scan" in summary_md.read_text("utf-8")
    assert_no_leak(res.output, gh)
    ok = CliRunner().invoke(app, ["scan-multi", str(root), "--out", str(out), "--fail-on", "none"])
    assert ok.exit_code == 0


def test_action_yml_is_valid() -> None:
    import yaml

    action = yaml.safe_load(Path(__file__).parents[1].joinpath("action.yml").read_text("utf-8"))
    assert action["runs"]["using"] == "composite"
    assert {"fail-on", "path", "format"} <= set(action["inputs"])
    # inputs must never be interpolated directly into shell scripts (injection)
    for step in action["runs"]["steps"]:
        assert "${{ inputs." not in step.get("run", "")
