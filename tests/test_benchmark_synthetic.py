"""Tests for deterministic benchmark repositories and ground truth.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest

from benchmark import synthetic
from benchmark.metrics import GroundTruthItem, NormalizedFinding, match_findings
from leaklens import fakes
from leaklens.detectors.regex import default_rules
from leaklens.masking import fingerprint
from leaklens.scanner import scan_target
from tests.conftest import assert_no_leak, requires_git

pytestmark = requires_git

GENERATORS = (
    ("noisy", synthetic.generate_noisy),
    ("history", synthetic.generate_history),
    ("providers", synthetic.generate_providers),
)
Generator = Callable[[Path, int], list[GroundTruthItem]]


def _layout(repo: Path) -> list[str]:
    return sorted(
        path.relative_to(repo).as_posix()
        for path in repo.rglob("*")
        if path.is_file() and ".git" not in path.relative_to(repo).parts
    )


def _findings(repo: Path) -> list[NormalizedFinding]:
    result = scan_target(str(repo))
    return [
        NormalizedFinding(
            tool="leaklens",
            repo=finding.repo,
            file=finding.file,
            line=finding.line,
            rule=finding.rule_id,
            fingerprint=finding.fingerprint,
        )
        for finding in result.findings
    ]


@pytest.mark.parametrize(("name", "generator"), GENERATORS)
def test_generator_truth_count(name: str, generator: Generator, tmp_path: Path) -> None:
    items = generator(tmp_path / name, seed=41)
    if name == "noisy":
        assert len(items) == 5
    elif name == "history":
        assert len(items) == 15
        assert Counter(item.exposure for item in items) == {
            "active": 5,
            "archived": 5,
            "branch_only": 5,
        }
    else:
        assert len(items) + len(synthetic.SKIPPED_PROVIDER_RULES) == len(default_rules())
        assert len({item.rule for item in items}) == len(items)
        assert {
            path.suffix for path in (tmp_path / name / "providers").iterdir()
        } >= {".yaml", ".json", ".env", ".py", ".js", ".xml", ".ipynb"}


@pytest.mark.parametrize(("name", "generator"), GENERATORS)
def test_seed_determinism_and_sensitivity(
    name: str, generator: Generator, tmp_path: Path
) -> None:
    first_repo = tmp_path / f"{name}-first"
    second_repo = tmp_path / f"{name}-second"
    other_seed_repo = tmp_path / f"{name}-other-seed"
    first = generator(first_repo, seed=73)
    second = generator(second_repo, seed=73)
    other_seed = generator(other_seed_repo, seed=74)

    assert _layout(first_repo) == _layout(second_repo)
    assert [item.fingerprint for item in first] == [item.fingerprint for item in second]
    assert {item.fingerprint for item in first}.isdisjoint(
        item.fingerprint for item in other_seed
    )


def test_ground_truth_json_round_trip_contains_no_fake_secret(tmp_path: Path) -> None:
    seed = 91
    items = synthetic.generate_noisy(tmp_path / "noisy", seed=seed)
    path = tmp_path / "ground-truth.json"
    synthetic.write_ground_truth(items, path, seed=seed)
    text = path.read_text(encoding="utf-8")
    payload = json.loads(text)

    assert synthetic.load_ground_truth(path) == items
    assert payload["schema_version"] == 1
    assert payload["repo"] == "noisy"
    assert payload["seed"] == seed
    assert set(payload["expected_findings"][0]) == {
        "repo",
        "file",
        "line",
        "rule",
        "fingerprint",
        "exposure",
    }
    for kind in (
        "aws-access-key-id",
        "github-pat",
        "stripe-live-secret-key",
        "slack-webhook",
        "sendgrid-api-key",
    ):
        assert_no_leak(text, fakes.make(kind, seed))
    assert all(item.fingerprint == fingerprint(fakes.make(kind, seed)) for item, kind in zip(
        items,
        (
            "aws-access-key-id",
            "github-pat",
            "stripe-live-secret-key",
            "slack-webhook",
            "sendgrid-api-key",
        ),
        strict=True,
    ))


def test_history_ground_truth_covers_exposure_types(tmp_path: Path) -> None:
    items = synthetic.generate_history(tmp_path / "history", seed=8)
    assert Counter(item.exposure for item in items) == {
        "active": 5,
        "archived": 5,
        "branch_only": 5,
    }


@pytest.mark.parametrize(("name", "generator"), GENERATORS)
def test_leaklens_finds_synthetic_truth(
    name: str, generator: Generator, tmp_path: Path
) -> None:
    repo = tmp_path / name
    truth = generator(repo, seed=113)
    matches = match_findings(truth, _findings(repo))
    recall = matches.tp / len(truth)
    print(f"{name} LeakLens recall: {recall:.1%} ({matches.tp}/{len(truth)})")
    assert matches.tp >= 1


def test_demo_ground_truth_has_fourteen_planted_items(tmp_path: Path) -> None:
    repo = tmp_path / "demo"
    items = synthetic.demo_ground_truth(repo)
    assert len(items) == 14
    assert "branch_only" in {item.exposure for item in items}
    assert match_findings(items, _findings(repo)).tp == 14


def test_provider_generation_reports_unsupported_rules(tmp_path: Path) -> None:
    items = synthetic.generate_providers(tmp_path / "providers", seed=5)
    assert synthetic.SKIPPED_PROVIDER_RULES
    assert (
        synthetic.provider_rules_without_fake_generators()
        == synthetic.SKIPPED_PROVIDER_RULES
    )
    assert set(synthetic.SKIPPED_PROVIDER_RULES).isdisjoint(item.rule for item in items)
    assert set(synthetic.SKIPPED_PROVIDER_RULES) | {item.rule for item in items} == {
        rule.id for rule in default_rules()
    }
