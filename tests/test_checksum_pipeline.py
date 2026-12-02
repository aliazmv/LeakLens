"""Pipeline-level tests for GitHub-style checksum metadata.

Author/Owner: Lala Aliyeva (Detection Rules Engineer)
"""

from __future__ import annotations

import random
import re
import string

from leaklens.config import LeakLensConfig
from leaklens.detectors.checksums import github_crc32_base62
from leaklens.detectors.pipeline import DetectionPipeline
from leaklens.detectors.regex import Rule
from leaklens import fakes
from leaklens.models import Severity


ALNUM = string.ascii_letters + string.digits


def _github_rule(regex_suffix: str = "36", compiled_suffix: str = "36") -> Rule:
    return Rule(
        id="github-pat",
        name="GitHub Personal Access Token",
        category="vcs-token",
        base_severity=Severity.HIGH,
        regex=rf"\b(?P<secret>ghp_[A-Za-z0-9]{{{regex_suffix}}})\b",
        keywords=("ghp_",),
        checksum="github",
        confidence=0.95,
        priority=100,
        compiled=re.compile(rf"\b(?P<secret>ghp_[A-Za-z0-9]{{{compiled_suffix}}})\b"),
    )


def _valid_github_token(rng: random.Random) -> str:
    entropy = "".join(rng.choice(ALNUM) for _ in range(30))
    return "gh" + "p_" + entropy + github_crc32_base62(entropy)


def test_valid_github_checksum_sets_confidence_and_tag() -> None:
    token = _valid_github_token(random.Random(11))
    candidates = DetectionPipeline(rules=[_github_rule()]).scan(
        "src/app.py", [(1, f'TOKEN = "{token}"')]
    )
    assert len(candidates) == 1
    assert candidates[0].confidence == 0.99
    assert "checksum-valid" in candidates[0].tags


def test_invalid_github_checksum_survives_default_min_confidence() -> None:
    token = _valid_github_token(random.Random(12))
    checksum = token[-6:-1] + ("0" if token[-1] != "0" else "1")
    invalid = token[:-6] + checksum
    candidates = DetectionPipeline(LeakLensConfig()).scan(
        "src/app.py", [(1, f'TOKEN = "{invalid}"')]
    )
    assert len(candidates) == 1
    assert candidates[0].confidence == 0.3
    assert "checksum-invalid" in candidates[0].tags


def test_wrong_suffix_length_leaves_checksum_metadata_untouched() -> None:
    entropy = "".join(random.Random(13).choice(ALNUM) for _ in range(29))
    short = "gh" + "p_" + entropy
    rule = _github_rule(regex_suffix="29", compiled_suffix="29")
    candidates = DetectionPipeline(rules=[rule]).scan(
        "src/app.py", [(1, f'TOKEN = "{short}"')]
    )
    assert len(candidates) == 1
    assert candidates[0].confidence == 0.95
    assert "checksum-valid" not in candidates[0].tags
    assert "checksum-invalid" not in candidates[0].tags


def test_checksum_tag_preserves_existing_test_path_tag() -> None:
    token = _valid_github_token(random.Random(14))
    candidates = DetectionPipeline().scan(
        "tests/fixtures/app.py", [(1, f'TOKEN = "{token}"')]
    )
    assert len(candidates) == 1
    assert "checksum-valid" in candidates[0].tags
    assert "test-path" in candidates[0].tags


def test_fake_generators_include_valid_or_invalid_checksum() -> None:
    valid = fakes.make("github-pat", seed=15)
    invalid = fakes.github_pat_invalid_checksum(random.Random(16))
    assert len(valid) == 40
    assert len(invalid) == 40
