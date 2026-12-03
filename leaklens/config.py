"""Loading of ``.leaklens.yml`` (thresholds, allowlist, excluded paths).

Author/Owner: Lala Maharramli (Team Lead / Core Architect)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

from leaklens.models import Severity

CONFIG_FILENAMES: tuple[str, ...] = (".leaklens.yml", ".leaklens.yaml")

DEFAULT_EXCLUDES: list[str] = [
    "**/node_modules/**",
    "**/vendor/**",
    "**/.venv/**",
    "**/dist/**",
    "**/*.min.js",
    "**/*.map",
    "**/package-lock.json",
    "**/yarn.lock",
    "**/pnpm-lock.yaml",
    "**/poetry.lock",
    "**/Pipfile.lock",
    "**/go.sum",
    "**/Cargo.lock",
    "**/*.lock",  # uv, Gemfile, composer, Podfile, flake ... : integrity hashes, not secrets
    "**/*.png",
    "**/*.jpg",
    "**/*.jpeg",
    "**/*.gif",
    "**/*.ico",
    "**/*.pdf",
    "**/*.zip",
    "**/*.woff",
    "**/*.woff2",
    "**/*.svg",
    "**/*.webp",
    "**/*.bmp",
    "**/*.tif",
    "**/*.tiff",
    "**/*.ai",
    "**/*.psd",
    "**/*.eps",
    "**/*.sketch",
    "**/*.ttf",
    "**/*.otf",
    "**/*.eot",
    "**/*.mp3",
    "**/*.mp4",
    "**/*.mov",
    "**/*.gz",
    "**/*.tgz",
    "**/*.7z",
    "**/*.jar",
    "**/*.whl",
    "**/*.exe",
    "**/*.dll",
    "**/*.so",
    "**/*.dylib",
]


class EntropySettings(BaseModel):
    """Thresholds for the generic high-entropy detector."""

    enabled: bool = True
    base64_min: float = 4.0
    hex_min: float = 3.0
    min_length: int = 20
    max_length: int = 256


class AllowlistSettings(BaseModel):
    """Things that must never be reported."""

    fingerprints: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    regexes: list[str] = Field(default_factory=list)
    commits: list[str] = Field(default_factory=list)


class LeakLensConfig(BaseModel):
    """Effective configuration for a scan (defaults overridden by ``.leaklens.yml``)."""

    fail_on: Severity = Severity.HIGH
    #: also fail the gate when any finding's 0-100 risk score is >= this (None = off)
    fail_on_risk: int | None = Field(default=None, ge=0, le=101, strict=True)
    min_confidence: float = 0.0
    entropy: EntropySettings = Field(default_factory=EntropySettings)
    allowlist: AllowlistSettings = Field(default_factory=AllowlistSettings)
    exclude_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    extra_exclude_paths: list[str] = Field(default_factory=list)
    test_path_patterns: list[str] = Field(
        default_factory=lambda: [
            "**/test/**",
            "**/tests/**",
            "**/__tests__/**",
            "**/spec/**",
            "**/fixtures/**",
            "**/testdata/**",
            "**/mocks/**",
            "**/test_*.py",
            "**/*_test.py",
            "**/*_test.go",
            "**/*.test.js",
            "**/*.test.ts",
            "**/*.spec.js",
            "**/*.spec.ts",
        ]
    )
    disabled_rules: list[str] = Field(default_factory=list)
    max_line_length: int = 4000
    max_file_bytes: int = 2_000_000
    network_timeout: float = 5.0
    #: which tips decide "active": head | branches (HEAD + all branches) | all (+ tags)
    exposure_refs: str = "branches"
    #: baseline file of reviewed findings, relative to the scanned repository root;
    #: ``.leaklens-baseline.json`` at the root is auto-discovered when this is not set
    baseline: str | None = None

    @field_validator("fail_on", mode="before")
    @classmethod
    def _parse_fail_on(cls, v: Any) -> Any:
        return Severity.parse(v) if isinstance(v, str) else v

    @field_validator("baseline", mode="before")
    @classmethod
    def _parse_baseline(cls, v: Any) -> Any:
        if v is None:
            return None
        text = str(v).strip()
        if not text:
            return None
        if "\x00" in text:
            raise ValueError("baseline must be a file path")
        return text

    @field_validator("exposure_refs", mode="before")
    @classmethod
    def _parse_exposure_refs(cls, v: Any) -> Any:
        value = str(v).strip().lower()
        if value not in ("head", "branches", "all"):
            raise ValueError("exposure_refs must be one of: head, branches, all")
        return value

    @property
    def all_excludes(self) -> list[str]:
        """Default excludes plus user supplied extra excludes."""
        return [*self.exclude_paths, *self.extra_exclude_paths]


def find_config(repo_path: Path) -> Path | None:
    """Return the first ``.leaklens.yml`` found at the repository root, if any."""
    for name in CONFIG_FILENAMES:
        candidate = repo_path / name
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path | None = None, repo_path: Path | None = None) -> LeakLensConfig:
    """Load configuration from an explicit file, or from the repository root.

    Unknown keys are rejected loudly so typos in policy files do not silently
    weaken a CI gate.
    """
    cfg_file = path
    if cfg_file is None and repo_path is not None:
        cfg_file = find_config(repo_path)
    if cfg_file is None:
        return LeakLensConfig()
    raw = yaml.safe_load(Path(cfg_file).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{cfg_file}: top-level YAML must be a mapping")
    known = set(LeakLensConfig.model_fields)
    unknown = sorted(set(raw) - known)
    if unknown:
        raise ValueError(f"{cfg_file}: unknown config key(s): {', '.join(unknown)}")
    return LeakLensConfig.model_validate(raw)
