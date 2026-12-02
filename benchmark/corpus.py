"""Typed corpus configuration loading and validation.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_DEFAULT_CORPUS_PATH = Path(__file__).with_name("corpus.yaml")


@dataclass(frozen=True)
class ToolImage:
    image: str
    version: str
    repo_digest: str


@dataclass(frozen=True)
class SyntheticRepo:
    name: str
    seed: int


@dataclass(frozen=True)
class PublicRepo:
    name: str
    url: str
    language: str
    sha: str
    note: str


@dataclass(frozen=True)
class Corpus:
    tools: dict[str, ToolImage]
    synthetic: tuple[SyntheticRepo, ...]
    public: tuple[PublicRepo, ...]


def _as_mapping(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{context} must be a mapping")
    return value


def _required_string(record: Mapping[str, Any], key: str, context: str) -> str:
    value = record.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{context}.{key} must be a non-empty string")
    return value


def _records(value: Any, context: str) -> Sequence[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{context} must be a list")
    return value


def _parse_tools(value: Any) -> dict[str, ToolImage]:
    tools = _as_mapping(value, "tools")
    parsed: dict[str, ToolImage] = {}
    for name, raw_config in tools.items():
        if not isinstance(name, str) or not name:
            raise ValueError("tool names must be non-empty strings")
        context = f"tools.{name}"
        config = _as_mapping(raw_config, context)
        image = _required_string(config, "image", context)
        version = _required_string(config, "version", context)
        repo_digest = _required_string(config, "repo_digest", context)
        image_reference = image.partition("@")[0]
        image_name = image_reference.rsplit("/", 1)[-1]
        image_tag = image_name.rsplit(":", 1)[-1] if ":" in image_name else ""
        if not image_tag and "@" not in image:
            raise ValueError(f"{context}.image must use a pinned tag or digest")
        if image_tag.casefold() == "latest":
            raise ValueError(f"{context}.image must not use the latest tag")
        if "@" not in repo_digest or not repo_digest.rsplit("@", 1)[1].startswith("sha256:"):
            raise ValueError(f"{context}.repo_digest must contain @sha256:<digest>")
        parsed[name] = ToolImage(
            image=image,
            version=version,
            repo_digest=repo_digest,
        )
    for required_name in ("gitleaks", "trufflehog"):
        if required_name not in parsed:
            raise ValueError(f"tools.{required_name} is required")
    return parsed


def _parse_synthetic(value: Any) -> tuple[SyntheticRepo, ...]:
    parsed: list[SyntheticRepo] = []
    for index, raw_entry in enumerate(_records(value, "synthetic")):
        context = f"synthetic[{index}]"
        entry = _as_mapping(raw_entry, context)
        name = _required_string(entry, "name", context)
        if _NAME_PATTERN.fullmatch(name) is None:
            raise ValueError(f"{context}.name must be a filesystem-safe name")
        seed = entry.get("seed")
        if not isinstance(seed, int) or isinstance(seed, bool):
            raise ValueError(f"{context}.seed must be an integer")
        parsed.append(SyntheticRepo(name=name, seed=seed))
    return tuple(parsed)


def _parse_public(value: Any) -> tuple[PublicRepo, ...]:
    parsed: list[PublicRepo] = []
    for index, raw_entry in enumerate(_records(value, "public")):
        context = f"public[{index}]"
        entry = _as_mapping(raw_entry, context)
        name = _required_string(entry, "name", context)
        if "/" in name or "\\" in name or ".." in name:
            raise ValueError(f"{context}.name must not contain path separators or '..'")
        if _NAME_PATTERN.fullmatch(name) is None:
            raise ValueError(f"{context}.name must be a filesystem-safe name")
        url = _required_string(entry, "url", context)
        language = _required_string(entry, "language", context)
        sha = _required_string(entry, "sha", context)
        note = _required_string(entry, "note", context)
        if _SHA_PATTERN.fullmatch(sha) is None:
            raise ValueError(f"{context}.sha must be 40 lowercase hexadecimal characters")
        parsed.append(
            PublicRepo(
                name=name,
                url=url,
                language=language,
                sha=sha,
                note=note,
            )
        )
    return tuple(parsed)


def load_corpus(path: str | Path = _DEFAULT_CORPUS_PATH) -> Corpus:
    """Load the YAML corpus and reject invalid pins and duplicate repository names."""
    corpus_path = Path(path)
    try:
        document = yaml.safe_load(corpus_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML in {corpus_path}") from exc
    root = _as_mapping(document, "corpus")
    tools = _parse_tools(root.get("tools"))
    synthetic = _parse_synthetic(root.get("synthetic"))
    public = _parse_public(root.get("public"))

    names = [entry.name for entry in (*synthetic, *public)]
    if len(names) != len(set(names)):
        raise ValueError("synthetic and public repository names must be unique")
    return Corpus(tools=tools, synthetic=synthetic, public=public)
