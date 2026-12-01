"""Verify that a release tag matches the version declared in ``pyproject.toml``.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)

Used by ``.github/workflows/release.yml`` to stop a release when a ``v*`` tag and
``pyproject.toml`` disagree. Exits ``0`` when they match, ``1`` when they differ
and ``2`` on a usage error.

Usage::

    python scripts/check_version.py v1.2.3
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def project_version(path: Path = PYPROJECT) -> str:
    """Read the ``[project] version`` from a ``pyproject.toml``."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def tag_matches(tag: str, version: str) -> bool:
    """True when ``tag`` equals ``version`` (ignoring a leading ``v``)."""
    stripped = tag[1:] if tag.startswith("v") else tag
    return stripped == version


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: check_version.py vX.Y.Z", file=sys.stderr)
        return 2
    tag = argv[0]
    version = project_version()
    if tag_matches(tag, version):
        print(f"tag {tag} matches pyproject.toml version {version}")
        return 0
    print(
        f"tag {tag} does not match pyproject.toml version {version}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
