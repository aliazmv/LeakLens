"""Tests for baseline mode: create, update, matching and the policy gate.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

The security contract under test:

* a baseline stores metadata only - never the secret, never even the masked preview;
* identity is ``fingerprint + file``, so copying a secret to another file is new;
* an entry accepted as ``archived`` does not cover the secret once it is ``active``;
* nothing is accepted without ``--accept-new``, at any severity, and everything that is
  not accepted still fails the gate.

Fake credentials come from ``leaklens.fakes`` at runtime; this file holds no literal
secret.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from leaklens import baseline as bl
from leaklens import fakes
from leaklens.baseline import Baseline, BaselineEntry, BaselineError
from leaklens.cli import app
from leaklens.models import ExposureStatus, Finding, ScanResult
from leaklens.reporting.policy import evaluate_gate
from leaklens.scanner import Scanner, ScanOptions
from tests.conftest import assert_no_leak, commit_file, requires_git

runner = CliRunner()

FP = "a" * 64


def finding(
    fingerprint: str = FP,
    file: str = "app.py",
    exposure: ExposureStatus = ExposureStatus.ACTIVE,
    **kwargs: object,
) -> Finding:
    """Minimal synthetic finding for pure matching / gate tests."""
    data: dict[str, object] = {
        "id": bl.entry_id(fingerprint, file),
        "rule_id": "github-pat",
        "rule_name": "GitHub Personal Access Token (classic)",
        "category": "vcs-token",
        "secret_masked": "ghp_****ab",
        "fingerprint": fingerprint,
        "repo": "repo",
        "file": file,
        "line": 1,
        "commit_sha": "abc1234",
        "author": "dev",
        "exposure_status": exposure,
        "severity": "critical",
    }
    data.update(kwargs)
    return Finding.model_validate(data)


def entry(
    fingerprint: str = FP,
    file: str = "app.py",
    exposure: str = "active",
    **kwargs: object,
) -> BaselineEntry:
    data: dict[str, object] = {
        "id": bl.entry_id(fingerprint, file),
        "fingerprint": fingerprint,
        "rule_id": "github-pat",
        "file": file,
        "exposure_status": exposure,
        "created_at": "2026-01-01T00:00:00+00:00",
    }
    data.update(kwargs)
    return BaselineEntry(**data)  # type: ignore[arg-type]


def write_baseline(path: Path, entries: list[BaselineEntry], **extra: object) -> Path:
    document = {
        "schema": bl.SCHEMA,
        "tool": "LeakLens",
        "version": "0.7.1",
        "repo": "repo",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
        "entries": [e.to_dict() for e in entries],
        **extra,
    }
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


@pytest.fixture
def leaky_repo(make_repo) -> tuple[Path, str]:
    """A repository whose only secret is an active fake GitHub PAT in app.py."""
    repo = make_repo("leaky")
    token = fakes.make("github-pat", seed=61)
    commit_file(repo, "app.py", f'TOKEN = "{token}"\n', "add token")
    return repo, token


def scan(repo: Path, baseline: Baseline | None = None) -> ScanResult:
    return Scanner(options=ScanOptions(baseline=baseline)).scan(str(repo))


# --------------------------------------------------------------- file contents


@requires_git
def test_create_records_metadata_only(leaky_repo, tmp_path: Path) -> None:
    repo, token = leaky_repo
    out = tmp_path / "base.json"
    res = runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out), "--reason", "old"])
    assert res.exit_code == 0, res.output

    text = out.read_text(encoding="utf-8")
    assert_no_leak(text, token)
    document = json.loads(text)
    assert document["schema"] == bl.SCHEMA
    [item] = document["entries"]
    assert set(item) == set(bl.ENTRY_FIELDS)
    assert item["file"] == "app.py" and item["rule_id"] == "github-pat"
    assert item["exposure_status"] == "active" and item["reason"] == "old"
    assert len(item["fingerprint"]) == 64
    assert "secret" not in text and "snippet" not in text and "****" not in text


@requires_git
def test_create_never_copies_the_masked_preview(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    result = scan(repo)
    [found] = result.findings
    text = out.read_text(encoding="utf-8")
    assert found.secret_masked not in text
    assert found.snippet not in text
    assert f"#{found.fingerprint[:6]}" not in text


@requires_git
def test_round_trip_preserves_the_document(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    first = bl.load(out)
    assert len(first.entries) == 1
    bl.save(first, out)
    second = bl.load(out)
    assert [e.to_dict() for e in second.entries] == [e.to_dict() for e in first.entries]
    assert second.created_at == first.created_at


def test_unknown_metadata_survives_an_update(tmp_path: Path) -> None:
    path = write_baseline(
        tmp_path / "base.json",
        [entry(extra={"ticket": "SEC-42"})],
        comment="owned by the security team",
    )
    loaded = bl.load(path)
    assert loaded.extra["comment"] == "owned by the security team"
    assert loaded.entries[0].extra["ticket"] == "SEC-42"

    bl.update(loaded, [], accept_new=False)
    bl.save(loaded, path)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["comment"] == "owned by the security team"
    assert saved["entries"] == []          # the only entry was stale and was pruned


def test_duplicate_identities_are_collapsed_on_load(tmp_path: Path) -> None:
    path = write_baseline(tmp_path / "base.json", [entry(), entry()])
    assert len(bl.load(path).entries) == 1


# -------------------------------------------------------------------- matching


def test_identity_is_fingerprint_plus_file() -> None:
    accepted = entry()
    assert bl.matches(accepted, finding())
    assert not bl.matches(accepted, finding(file="other.py"))
    assert not bl.matches(accepted, finding(fingerprint="b" * 64))


def test_an_archived_acceptance_does_not_cover_an_active_finding() -> None:
    archived = entry(exposure="archived")
    assert bl.matches(archived, finding(exposure=ExposureStatus.ARCHIVED))
    assert not bl.matches(archived, finding(exposure=ExposureStatus.ACTIVE))
    # the other direction is a reduction in risk and stays accepted
    assert bl.matches(entry(exposure="active"), finding(exposure=ExposureStatus.ARCHIVED))


def test_apply_baseline_marks_only_matching_findings() -> None:
    findings = [finding(), finding(file="b.py"), finding(fingerprint="c" * 64)]
    marked = bl.apply_baseline(Baseline(entries=[entry()]), findings)
    assert marked == 1
    assert [f.baselined for f in findings] == [True, False, False]


# ------------------------------------------------------------------------ gate


def test_gate_ignores_baselined_findings() -> None:
    result = ScanResult(repo="r", findings=[finding(baselined=True)])
    assert not evaluate_gate(result, "high").violated
    result.findings[0].baselined = False
    assert evaluate_gate(result, "high").violated


def test_gate_keeps_confidence_and_none_semantics() -> None:
    result = ScanResult(repo="r", findings=[finding(baselined=True, severity="critical")])
    assert not evaluate_gate(result, "low").violated
    result.findings.append(finding(file="b.py", severity="critical", confidence=0.1))
    assert not evaluate_gate(result, "high", min_confidence=0.5).violated
    assert evaluate_gate(result, "high", min_confidence=0.05).violated
    assert not evaluate_gate(result, "none").violated


def test_summary_splits_new_and_baselined() -> None:
    result = ScanResult(repo="r", findings=[finding(baselined=True), finding(file="b.py")])
    assert (result.summary.total, result.summary.new, result.summary.baselined) == (2, 1, 1)


# -------------------------------------------------------------- CLI lifecycle


@requires_git
def test_create_then_scan_passes_the_gate(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    assert runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)]).exit_code == 0

    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(out)])
    assert res.exit_code == 0, res.output
    assert "New: 0" in res.output and "Baselined: 1" in res.output
    assert "Policy gate PASSED" in res.output
    assert "active (baselined)" not in res.output   # hidden by default
    assert "accepted in the baseline" in res.output  # the security note is printed


@requires_git
def test_show_baselined_lists_the_hidden_finding(leaky_repo, tmp_path: Path) -> None:
    repo, token = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])

    hidden = runner.invoke(app, ["scan", str(repo), "--baseline", str(out)])
    assert "active (baselined)" not in hidden.output
    assert "--show-baselined" in hidden.output

    shown = runner.invoke(
        app, ["scan", str(repo), "--baseline", str(out), "--show-baselined"]
    )
    assert shown.exit_code == 0, shown.output
    assert "active (baselined)" in shown.output
    assert_no_leak(shown.output, token)


@requires_git
def test_a_new_secret_still_fails_the_gate(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    commit_file(repo, "new.py", f'TOKEN = "{fakes.make("github-pat", seed=62)}"\n', "new leak")

    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(out)])
    assert res.exit_code == 1, res.output
    assert "New: 1" in res.output and "Baselined: 1" in res.output
    assert "Policy gate FAILED" in res.output


@requires_git
def test_a_secret_copied_to_another_file_is_new(leaky_repo, tmp_path: Path) -> None:
    repo, token = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    commit_file(repo, "copy.py", f'TOKEN = "{token}"\n', "copy")

    result = scan(repo, bl.load(out))
    assert result.summary.total == 2 and result.summary.unique_secrets == 1
    assert {f.file for f in result.findings if f.baselined} == {"app.py"}
    assert {f.file for f in result.findings if not f.baselined} == {"copy.py"}
    assert evaluate_gate(result, "high").violated


@requires_git
def test_archived_finding_that_becomes_active_is_new_risk(leaky_repo, tmp_path: Path) -> None:
    repo, token = leaky_repo
    commit_file(repo, "app.py", "TOKEN = None\n", "remove token")   # now archived
    result = scan(repo)
    [archived] = result.findings
    assert archived.exposure_status == ExposureStatus.ARCHIVED

    out = tmp_path / "base.json"
    assert runner.invoke(
        app, ["baseline", "create", str(repo), "-o", str(out)]
    ).exit_code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["entries"][0]["exposure_status"] == (
        "archived"
    )

    commit_file(repo, "app.py", f'TOKEN = "{token}"\n', "put it back")  # active again
    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(out)])
    assert res.exit_code == 1, res.output
    assert "New: 1" in res.output and "Policy gate FAILED" in res.output


# -------------------------------------------------------------------- updates


@requires_git
def test_update_prunes_stale_entries_and_prints_them(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])

    loaded = bl.load(out)
    loaded.entries.append(entry(fingerprint="0" * 64, file="purged.py"))
    bl.save(loaded, out)

    res = runner.invoke(app, ["baseline", "update", str(repo), "-b", str(out)])
    assert res.exit_code == 0, res.output
    assert "removed:" in res.output and "purged.py" in res.output
    assert len(bl.load(out).entries) == 1


@requires_git
def test_update_without_accept_new_never_adds(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    before = out.read_text(encoding="utf-8")
    commit_file(repo, "new.py", f'TOKEN = "{fakes.make("github-pat", seed=63)}"\n', "new leak")

    res = runner.invoke(app, ["baseline", "update", str(repo), "-b", str(out)])
    assert res.exit_code == 0, res.output
    assert "need review" in res.output and "--accept-new" in res.output
    assert "new.py" in res.output
    assert out.read_text(encoding="utf-8") == before      # nothing accepted, file untouched
    assert len(bl.load(out).entries) == 1


@requires_git
def test_update_with_accept_new_records_the_finding_and_reason(
    leaky_repo, tmp_path: Path
) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    commit_file(repo, "new.py", f'TOKEN = "{fakes.make("github-pat", seed=64)}"\n', "new leak")

    res = runner.invoke(
        app,
        ["baseline", "update", str(repo), "-b", str(out), "--accept-new", "--reason", "known"],
    )
    assert res.exit_code == 0, res.output
    assert "accepted:" in res.output and "new.py" in res.output
    entries = bl.load(out).entries
    assert len(entries) == 2
    assert {e.file for e in entries} == {"app.py", "new.py"}
    assert {e.reason for e in entries if e.file == "new.py"} == {"known"}

    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(out)])
    assert res.exit_code == 0, res.output
    assert "New: 0" in res.output


@requires_git
def test_update_escalation_needs_accept_new(leaky_repo, tmp_path: Path) -> None:
    repo, token = leaky_repo
    commit_file(repo, "app.py", "TOKEN = None\n", "remove")
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    commit_file(repo, "app.py", f'TOKEN = "{token}"\n', "restore")

    res = runner.invoke(app, ["baseline", "update", str(repo), "-b", str(out)])
    assert res.exit_code == 0, res.output
    assert "escalated" in res.output
    assert bl.load(out).entries[0].exposure_status == "archived"   # untouched

    res = runner.invoke(
        app, ["baseline", "update", str(repo), "-b", str(out), "--accept-new"]
    )
    assert res.exit_code == 0, res.output
    assert "re-accepted:" in res.output
    [upgraded] = bl.load(out).entries
    assert upgraded.exposure_status == "active"
    assert upgraded.created_at == "2026-01-01T00:00:00+00:00" or upgraded.created_at
    assert runner.invoke(app, ["scan", str(repo), "--baseline", str(out)]).exit_code == 0


@requires_git
def test_update_dry_run_writes_nothing(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    before = out.read_text(encoding="utf-8")
    commit_file(repo, "new.py", f'TOKEN = "{fakes.make("github-pat", seed=65)}"\n', "new")

    res = runner.invoke(
        app,
        ["baseline", "update", str(repo), "-b", str(out), "--accept-new", "--dry-run"],
    )
    assert res.exit_code == 0, res.output
    assert "dry run" in res.output
    assert out.read_text(encoding="utf-8") == before


@requires_git
def test_update_without_a_baseline_is_an_error(make_repo, tmp_path: Path) -> None:
    repo = make_repo("nobase")
    commit_file(repo, "app.py", "X = 1\n", "base")
    res = runner.invoke(app, ["baseline", "update", str(repo)])
    assert res.exit_code == 2, res.output
    assert "baseline create" in res.output


# -------------------------------------------------------------- broken files


@requires_git
def test_invalid_json_is_reported_clearly(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    broken = tmp_path / "broken.json"
    broken.write_text('{"schema": "leaklens-baseline/1", "entries": [', encoding="utf-8")

    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(broken)])
    assert res.exit_code == 2, res.output
    assert "not valid JSON" in res.output
    with pytest.raises(BaselineError, match="not valid JSON"):
        bl.load(broken)


def test_an_unsupported_schema_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_text(json.dumps({"schema": "leaklens-baseline/99", "entries": []}), "utf-8")
    with pytest.raises(BaselineError, match="unsupported baseline schema"):
        bl.load(path)


def test_an_entry_with_a_secret_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    item = entry().to_dict() | {"secret_masked": "ghp_****ab"}
    path.write_text(
        json.dumps({"schema": bl.SCHEMA, "entries": [item]}), encoding="utf-8"
    )
    with pytest.raises(BaselineError, match="must never store a secret"):
        bl.load(path)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ({"fingerprint": "not-a-digest"}, "SHA-256 hex digest"),
        ({"exposure_status": "maybe"}, "exposure_status"),
        ({"file": ""}, "missing"),
        ({"rule_id": ""}, "missing"),
    ],
)
def test_malformed_entries_name_the_problem(tmp_path: Path, mutation, message) -> None:
    path = tmp_path / "b.json"
    path.write_text(
        json.dumps({"schema": bl.SCHEMA, "entries": [entry().to_dict() | mutation]}),
        encoding="utf-8",
    )
    with pytest.raises(BaselineError, match=message):
        bl.load(path)


def test_entries_must_be_objects(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_text(json.dumps({"schema": bl.SCHEMA, "entries": ["nope"]}), "utf-8")
    with pytest.raises(BaselineError, match="must be a JSON object"):
        bl.load(path)


@requires_git
def test_a_missing_baseline_file_is_an_error(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    res = runner.invoke(app, ["scan", str(repo), "--baseline", str(tmp_path / "nope.json")])
    assert res.exit_code == 2, res.output
    assert "baseline file not found" in res.output


# -------------------------------------------------------- discovery & config


@requires_git
def test_baseline_is_discovered_at_the_repository_root(leaky_repo) -> None:
    repo, _ = leaky_repo
    assert runner.invoke(app, ["baseline", "create", str(repo)]).exit_code == 0
    assert (repo / bl.DEFAULT_FILENAME).is_file()

    res = runner.invoke(app, ["scan", str(repo)])
    assert res.exit_code == 0, res.output
    assert "New: 0" in res.output


@requires_git
def test_baseline_can_be_configured_in_leaklens_yml(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    (repo / ".leaklens.yml").write_text(
        f"baseline: {out.as_posix()}\n", encoding="utf-8"
    )
    res = runner.invoke(app, ["scan", str(repo)])
    assert res.exit_code == 0, res.output
    assert "New: 0" in res.output


@requires_git
def test_a_configured_but_missing_baseline_is_not_silently_ignored(leaky_repo) -> None:
    repo, _ = leaky_repo
    (repo / ".leaklens.yml").write_text(
        "baseline: .leaklens-baseline.json\n", encoding="utf-8"
    )
    res = runner.invoke(app, ["scan", str(repo)])
    assert res.exit_code == 2, res.output
    assert "does not exist" in res.output


def test_baseline_rejects_an_empty_config_value() -> None:
    from leaklens.config import LeakLensConfig

    assert LeakLensConfig(baseline="   ").baseline is None
    assert LeakLensConfig(baseline=" .leaklens-baseline.json ").baseline == (
        ".leaklens-baseline.json"
    )


# ------------------------------------------------------------------ edge cases


@requires_git
def test_an_empty_repository_baselines_zero_findings(make_repo) -> None:
    repo = make_repo("empty")
    assert runner.invoke(app, ["baseline", "create", str(repo)]).exit_code == 0
    [entry_] = [bl.load(repo / bl.DEFAULT_FILENAME).entries]
    assert entry_ == []

    res = runner.invoke(app, ["scan", str(repo)])
    assert res.exit_code == 0, res.output
    assert "No secrets found" in res.output


def test_an_empty_baseline_accepts_nothing(tmp_path: Path) -> None:
    path = write_baseline(tmp_path / "b.json", [])
    loaded = bl.load(path)
    assert loaded.entries == []
    assert bl.apply_baseline(loaded, [finding()]) == 0


@requires_git
def test_baseline_is_refused_for_a_staged_scan(leaky_repo, tmp_path: Path) -> None:
    repo, _ = leaky_repo
    out = tmp_path / "base.json"
    runner.invoke(app, ["baseline", "create", str(repo), "-o", str(out)])
    res = runner.invoke(app, ["scan", str(repo), "--staged", "--baseline", str(out)])
    assert res.exit_code == 2, res.output
    assert "--baseline" in res.output


@requires_git
def test_reports_still_load_without_the_new_field(leaky_repo, tmp_path: Path) -> None:
    """A report written before baseline mode must stay readable (field defaults to False)."""
    from leaklens.reporting.json_report import load_json, write_json

    repo, _ = leaky_repo
    written = write_json(scan(repo), tmp_path / "old.json")
    document = json.loads(written.read_text(encoding="utf-8"))
    for item in document["findings"]:
        item.pop("baselined", None)
    written.write_text(json.dumps(document), encoding="utf-8")

    loaded = load_json(written)
    assert loaded.findings and all(f.baselined is False for f in loaded.findings)
