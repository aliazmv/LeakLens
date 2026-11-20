"""OSV.dev lookups for pinned dependencies (supply-chain context).

Author/Owner: Heydar Ibrahimov (Risk & Threat Intelligence)

A leaked credential is worse when the same repository also ships a known
vulnerable dependency (e.g. an RCE that lets an attacker reach the secret's
target). This module parses ``requirements*.txt`` and ``package.json`` from the
scanned tree and asks the OSV.dev batch API about them. Only package names and
versions are sent, never secrets. Opt-in only (``--check-osv``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

import httpx

from leaklens import __version__
from leaklens.models import DependencyAdvisory

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
BATCH_SIZE = 500
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][^\s;#,]*)")
_NPM_EXACT = re.compile(r"^[~^=v]?\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)$")


@dataclass(frozen=True)
class Dependency:
    """A pinned dependency found in a manifest."""

    ecosystem: str
    name: str
    version: str
    manifest: str


def is_manifest(path: str) -> bool:
    """True for manifests this module understands."""
    name = PurePosixPath(path).name.lower()
    return name == "package.json" or (name.startswith("requirements") and name.endswith(".txt"))


def parse_requirements(text: str, manifest: str) -> list[Dependency]:
    """Parse ``name==version`` pins from a pip requirements file."""
    deps = []
    for line in text.splitlines():
        m = _REQ_LINE.match(line)
        if m:
            deps.append(Dependency("PyPI", m.group(1).lower(), m.group(2), manifest))
    return deps


def parse_package_json(text: str, manifest: str) -> list[Dependency]:
    """Parse exact / caret / tilde versions from package.json (lower bound is used)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    deps = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            m = _NPM_EXACT.match(str(spec).strip())
            if m:
                deps.append(Dependency("npm", name, m.group(1), manifest))
    return deps


def parse_manifests(files: Iterable[tuple[str, str]]) -> list[Dependency]:
    """Extract dependencies from ``(path, text)`` pairs (non-manifests are skipped)."""
    deps: list[Dependency] = []
    for path, text in files:
        if not is_manifest(path):
            continue
        if path.lower().endswith(".json"):
            deps.extend(parse_package_json(text, path))
        else:
            deps.extend(parse_requirements(text, path))
    return deps


class OSVClient:
    """Minimal OSV.dev batch client with timeout and graceful offline failure."""

    def __init__(self, client: httpx.Client | None = None, timeout: float = 10.0) -> None:
        self._own = client is None
        self.client = client or httpx.Client(
            timeout=timeout, headers={"User-Agent": f"leaklens/{__version__}"}
        )
        self.errors: list[str] = []

    def query(self, deps: list[Dependency]) -> list[DependencyAdvisory]:
        """Return advisories for vulnerable dependencies (empty list when offline)."""
        unique = list(dict.fromkeys(deps))
        advisories: list[DependencyAdvisory] = []
        for i in range(0, len(unique), BATCH_SIZE):
            chunk = unique[i : i + BATCH_SIZE]
            payload = {
                "queries": [
                    {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                    for d in chunk
                ]
            }
            try:
                resp = self.client.post(OSV_BATCH_URL, json=payload)
                resp.raise_for_status()
                results = resp.json().get("results", [])
            except (httpx.HTTPError, ValueError) as exc:
                self.errors.append(f"OSV.dev query unavailable ({type(exc).__name__})")
                return advisories
            for dep, res in zip(chunk, results, strict=False):
                ids = [v.get("id", "") for v in (res or {}).get("vulns", []) if v.get("id")]
                if ids:
                    advisories.append(
                        DependencyAdvisory(
                            ecosystem=dep.ecosystem,
                            package=dep.name,
                            version=dep.version,
                            manifest=dep.manifest,
                            vuln_ids=ids,
                            summary=f"{len(ids)} known vulnerability record(s)",
                        )
                    )
        return advisories

    def close(self) -> None:
        """Close the HTTP client if owned."""
        if self._own:
            self.client.close()
