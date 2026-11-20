"""Tests for entropy analysis, false-positive filters and the detection pipeline.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import random

import pytest

from leaklens import fakes
from leaklens.config import AllowlistSettings, EntropySettings, LeakLensConfig
from leaklens.detectors.entropy import charset_of, is_high_entropy, shannon_entropy
from leaklens.detectors.filters import (
    glob_match,
    has_inline_ignore,
    is_placeholder,
    looks_like_code_reference,
)
from leaklens.detectors.pipeline import DetectionPipeline
from leaklens.masking import fingerprint, mask_secret, redact_line
from tests.conftest import assert_no_leak


def test_shannon_entropy_basics() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0)


def test_charset_classification() -> None:
    assert charset_of("deadbeef0123") == "hex"
    assert charset_of("Zm9vYmFy+/==") == "base64"
    assert charset_of("hello world") is None


def test_high_entropy_detection() -> None:
    s = EntropySettings()
    assert is_high_entropy(fakes.high_entropy(random.Random(1)), s)[0]
    assert not is_high_entropy("ThisIsJustACamelCaseIdentifier", s)[0]
    assert not is_high_entropy("SECRET_KEY_SETTING_NAME_FOR_PROD", s)[0]
    assert not is_high_entropy("/usr/local/share/applications/x", s)[0]
    assert not is_high_entropy("short1A", s)[0]


@pytest.mark.parametrize(
    "value",
    ["changeme", "AKIAIOSFODNN7EXAMPLE", "your-api-key-here", "xxxxxxxxxxxxxxxx", "<TOKEN>",
     "${DB_PASSWORD}", "{{ secret }}", "password", "sk_live_" + "0" * 24, "********",
     "{secret}", "{config.api_key}", "$DB_PASS", "%API_TOKEN%"],
)
def test_placeholders(value: str) -> None:
    assert is_placeholder(value)


def test_real_looking_values_are_not_placeholders() -> None:
    assert not is_placeholder(fakes.make("github-pat"))
    assert not is_placeholder(fakes.password(random.Random(9)))


def test_code_reference_and_helpers() -> None:
    assert looks_like_code_reference("os.environ['X']")
    assert looks_like_code_reference("self.password")
    assert looks_like_code_reference("getpass()")
    assert not looks_like_code_reference("Wint3r2024")
    assert has_inline_ignore('token = "abc"  # leaklens:ignore')
    assert glob_match("tests/unit/test_a.py", ["**/tests/**"])
    assert glob_match("src/app.min.js", ["**/*.min.js"])
    assert glob_match("docs/a.md", ["docs/**"])
    assert not glob_match("src/app.py", ["**/tests/**"])


def test_masking_never_reveals_full_secret() -> None:
    secret = fakes.make("github-pat")
    masked = mask_secret(secret)
    assert masked.startswith(secret[:4]) and masked.endswith(secret[-2:]) and "****" in masked
    assert_no_leak(masked, secret)
    assert mask_secret("abc") == "****"
    assert len(fingerprint(secret)) == 64
    line = f'TOKEN = "{secret}"'
    start = line.index(secret)
    assert_no_leak(redact_line(line, [(start, start + len(secret))]), secret)


def _scan(lines: list[str], path: str = "app/settings.py", cfg: LeakLensConfig | None = None):
    return DetectionPipeline(cfg).scan(path, list(enumerate(lines, start=1)))


def test_pipeline_finds_and_filters() -> None:
    gh = fakes.make("github-pat")
    pw = fakes.password(random.Random(3))
    ent = fakes.high_entropy(random.Random(4))
    lines = [
        f'GITHUB_TOKEN = "{gh}"',
        'API_KEY = "your-api-key-here"',
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        f'DB_PASSWORD = "{pw}"',
        "password = get_password()",
        "password = self.settings.password",
        f'signing_key = "{ent}"',
        f'ignored = "{fakes.make("stripe-live-secret-key")}"  # leaklens:ignore',
    ]
    found = _scan(lines)
    rule_ids = [c.rule.id for c in found]
    assert rule_ids == ["github-pat", "generic-password", "generic-high-entropy"]
    for c in found:
        assert_no_leak(c.snippet, c.secret)
        assert "****" in c.snippet


def test_unquoted_identifier_only_kept_in_config_files() -> None:
    assert _scan(["password = hunter2abc"], path="app.py") == []
    assert [c.rule.id for c in _scan(["password = hunter2abc"], path=".env")] == [
        "generic-password"
    ]


def test_self_scan_regressions() -> None:
    # prose in Markdown tables is not a config assignment
    prose = "| Base | e.g. AWS secret = critical, Google key = medium |"
    assert _scan([prose], path="README.md") == []
    # code inside a Python string literal with a trailing \n escape
    assert _scan([r'    "api_secret = settings.API_SECRET\n"'], path="leaklens/demo.py") == []
    assert _scan([r'    "password = new_password\n"'], path="gen.py") == []
    # a real literal password in a config file is still reported
    assert [c.rule.id for c in _scan(["password: Wint3r2024xyz"], path="db.yml")] == [
        "generic-password"
    ]


def test_test_paths_lower_confidence() -> None:
    gh = fakes.make("github-pat")
    normal = _scan([f'T = "{gh}"'], path="src/a.py")[0]
    test = _scan([f'T = "{gh}"'], path="tests/fixtures/a.py")[0]
    assert test.confidence < normal.confidence
    assert "test-path" in test.tags


def test_allowlist_and_excludes() -> None:
    gh = fakes.make("github-pat")
    cfg = LeakLensConfig(allowlist=AllowlistSettings(fingerprints=[fingerprint(gh)]))
    assert _scan([f'T = "{gh}"'], cfg=cfg) == []
    cfg2 = LeakLensConfig(allowlist=AllowlistSettings(rules=["github-pat"]))
    assert _scan([f'T = "{gh}"'], cfg=cfg2) == []
    assert _scan([f'T = "{gh}"'], path="node_modules/x/index.js") == []
    cfg3 = LeakLensConfig(min_confidence=0.99)
    assert _scan([f'T = "{gh}"'], cfg=cfg3) == []
