"""End-to-end test on the demo repository.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)

Proves the MVP acceptance criteria:
  * every planted secret is found, with the expected rule
  * placeholders and ``leaklens:ignore`` lines are NOT reported
  * active vs archived exposure is labeled correctly
  * no report or terminal output contains a full secret
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leaklens.cli import app
from leaklens.demo import PLACEHOLDER_FILES, build_demo_repo, demo_secrets
from leaklens.models import ExposureStatus, Severity
from tests.conftest import assert_no_leak, requires_git

pytestmark = requires_git


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list, dict]:
    root = tmp_path_factory.mktemp("e2e")
    repo = root / "demo-repo"
    planted = build_demo_repo(repo)
    out = root / "reports"
    res = CliRunner().invoke(
        app, ["scan", str(repo), "--format", "json,html,sarif", "--out", str(out)]
    )
    assert res.exit_code == 1, res.output  # high/critical findings -> policy violation
    data = json.loads((out / "demo-repo.json").read_text(encoding="utf-8"))
    return out, planted, {"cli_output": res.output, "report": data}


def test_every_planted_secret_found_with_correct_exposure(demo) -> None:
    _, planted, ctx = demo
    findings = ctx["report"]["findings"]
    got = Counter((f["rule_id"], f["file"], f["exposure_status"]) for f in findings)
    expected = Counter((p.rule_id, p.file, p.exposure) for p in planted)
    missing = expected - got
    unexpected = got - expected
    assert not missing, f"missed: {sorted(missing)}"
    assert not unexpected, f"false positives: {sorted(unexpected)}"


def test_placeholders_and_ignored_lines_not_flagged(demo) -> None:
    _, _, ctx = demo
    files = {f["file"] for f in ctx["report"]["findings"]}
    for placeholder_file in PLACEHOLDER_FILES:
        assert placeholder_file not in files
    ai = [f for f in ctx["report"]["findings"] if f["file"] == "app/ai.py"]
    assert [f["rule_id"] for f in ai] == ["anthropic-api-key"]  # OpenAI line suppressed
    assert ctx["report"]["settings"]["filtered"].get("placeholder", 0) >= 5
    assert ctx["report"]["settings"]["filtered"].get("inline-ignore", 0) >= 1


def test_severity_and_metadata(demo) -> None:
    _, _, ctx = demo
    by = {(f["rule_id"], f["file"]): f for f in ctx["report"]["findings"]}
    aws = by[("aws-secret-access-key", "app/settings.py")]
    assert aws["severity"] == Severity.CRITICAL.value
    assert aws["author"] == "Alice Aliyeva" and aws["head_locations"] == ["app/settings.py:2"]
    gh = by[("github-pat", ".env")]
    assert gh["exposure_status"] == ExposureStatus.ARCHIVED.value
    assert gh["severity"] == Severity.HIGH.value  # archived keeps base (high)
    assert any("filter-repo" in step for step in gh["remediation"])
    assert "checksum-valid" in gh["tags"]
    jwt = by[("jwt", "tests/fixtures/auth.json")]
    assert "test-path" in jwt["tags"]
    assert jwt["confidence"] < 0.8
    pem = by[("private-key", "deploy/id_ed25519")]
    assert pem["snippet"].endswith("[body redacted]")
    branch = by[("stripe-live-secret-key", "app/payments.py")]
    assert branch["author"] == "Bob Babayev"
    for f in ctx["report"]["findings"]:
        assert f["fingerprint"] and len(f["fingerprint"]) == 64
        assert "****" in f["secret_masked"]
        assert f["impact"] and f["remediation"]
    assert ctx["report"]["commits_scanned"] == 16


def test_no_full_secret_in_any_output(demo) -> None:
    out, _, ctx = demo
    secrets = list(demo_secrets().values())
    assert len(secrets) == 15
    texts = [ctx["cli_output"]] + [p.read_text(encoding="utf-8") for p in out.iterdir()]
    for text in texts:
        for s in secrets:
            assert_no_leak(text, s)


def test_reports_exist(demo) -> None:
    out, _, _ = demo
    assert {p.name for p in out.iterdir()} == {
        "demo-repo.json", "demo-repo.html", "demo-repo.sarif"
    }


def test_rebuild_requires_force_and_marker(tmp_path: Path) -> None:
    repo = tmp_path / "d"
    build_demo_repo(repo)
    with pytest.raises(FileExistsError):
        build_demo_repo(repo)
    build_demo_repo(repo, force=True)
    other = tmp_path / "not-demo"
    other.mkdir()
    with pytest.raises(FileExistsError, match="refusing"):
        build_demo_repo(other, force=True)
