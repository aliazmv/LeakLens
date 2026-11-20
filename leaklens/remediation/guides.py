"""Remediation guide lookup.

Author/Owner: Ali Azimzada (UX, Dashboard & Documentation)
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any

import yaml
from pydantic import BaseModel, Field

from leaklens.models import ExposureStatus


class Guide(BaseModel):
    """Remediation guide for one secret type."""

    key: str
    title: str
    steps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    text = resources.files("leaklens.remediation").joinpath("guides.yaml").read_text("utf-8")
    return yaml.safe_load(text) or {}


def get_guide(key: str) -> Guide:
    """Return the provider-specific guide, falling back to ``generic``."""
    guides = _load().get("guides", {})
    data = guides.get(key) or guides.get("generic") or {"title": "Rotate the secret"}
    return Guide(key=key if key in guides else "generic", **data)


def all_guides() -> list[Guide]:
    """All guides (used by the dashboard)."""
    return [get_guide(k) for k in _load().get("guides", {})]


def remediation_steps(key: str, exposure: ExposureStatus) -> tuple[str, list[str]]:
    """Ordered, exposure-aware remediation steps for a finding.

    Active secrets additionally get "remove from HEAD"; every finding gets the
    history purge and prevention steps because the value lives in Git history.
    """
    data = _load()
    common = data.get("common", {})
    guide = get_guide(key)
    steps: list[str] = []
    if common.get("rotate_first"):
        steps.append(str(common["rotate_first"]).strip())
    steps.extend(guide.steps)
    if exposure == ExposureStatus.ACTIVE:
        steps.extend(common.get("remove_from_head", []))
    steps.extend(common.get("purge_history", []))
    steps.extend(common.get("prevent", []))
    return guide.title, steps
