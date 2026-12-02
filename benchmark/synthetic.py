"""Deterministic synthetic Git repositories and their secret-free ground truth.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import random
import shutil
import subprocess
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path, PurePosixPath

from benchmark.metrics import GroundTruthItem
from leaklens import fakes
from leaklens.demo import build_demo_repo, demo_secrets
from leaklens.detectors.pipeline import DetectionPipeline
from leaklens.detectors.regex import RawMatch, Rule, default_rules
from leaklens.masking import fingerprint

LOGGER = logging.getLogger(__name__)
SKIPPED_PROVIDER_RULES: list[str] = []
_AUTHOR_NAME = "LeakLens Benchmark"
_AUTHOR_EMAIL = "benchmark@example.invalid"
_BASE_DATE = "2025-01-01T00:00:00+00:00"
_PROVIDER_EXTENSIONS = (".yaml", ".json", ".env", ".py", ".js", ".xml", ".ipynb")
_RULE_GENERATOR_ALIASES: dict[str, Callable[[random.Random], str]] = {
    "aws-secret-access-key": fakes.aws_secret_access_key,
    "generic-high-entropy": fakes.high_entropy,
    "generic-password": fakes.password,
    "openai-api-key-context": fakes.openai_context_key,
    "private-key": fakes.pem_private_key,
    "xml-password": fakes.password,
}
_DEMO_SECRET_KEYS: dict[tuple[str, str], str] = {
    ("aws-access-key-id", "app/settings.py"): "aws_id",
    ("aws-secret-access-key", "app/settings.py"): "aws_secret",
    ("github-pat", ".env"): "gh",
    ("stripe-live-secret-key", ".env"): "stripe",
    ("private-key", "deploy/id_ed25519"): "pem",
    ("slack-webhook", "app/notify.py"): "slack",
    ("database-uri", "docker-compose.yml"): "db_uri",
    ("google-api-key", "frontend/config.js"): "google",
    ("jwt", "tests/fixtures/auth.json"): "jwt",
    ("generic-high-entropy", "app/signing.py"): "signing",
    ("anthropic-api-key", "app/ai.py"): "anthropic",
    ("stripe-live-secret-key", "app/payments.py"): "stripe_branch",
    ("sendgrid-api-key", "app/mailer.py"): "sendgrid",
    ("generic-password", "config/database.yml"): "yaml_pw",
}


class _GitRepo:
    """Create commits with stable metadata in a newly-created local repository."""

    def __init__(self, dest: Path) -> None:
        self.path = Path(dest)
        if self.path.exists():
            raise FileExistsError(f"refusing to overwrite existing path: {self.path}")
        if shutil.which("git") is None:
            raise RuntimeError("git is required to build synthetic benchmark repositories")
        self.path.mkdir(parents=True)
        self._commit_number = 0
        self.git("init", "-q", "-b", "main")
        self.git("config", "core.autocrlf", "false")

    @property
    def name(self) -> str:
        """Return the repository's stable display name."""
        return self.path.name or "synthetic"

    def git(self, *args: str, commit_date: str | None = None) -> str:
        """Run git using a fixed identity and, for commits, deterministic dates."""
        date = commit_date or _BASE_DATE
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": _AUTHOR_NAME,
            "GIT_AUTHOR_EMAIL": _AUTHOR_EMAIL,
            "GIT_COMMITTER_NAME": _AUTHOR_NAME,
            "GIT_COMMITTER_EMAIL": _AUTHOR_EMAIL,
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_DATE": date,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        process = subprocess.run(
            ["git", "-c", "commit.gpgsign=false", *args],
            cwd=self.path,
            env=env,
            capture_output=True,
            check=False,
        )
        if process.returncode:
            detail = process.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git command failed ({process.returncode}): {detail}")
        return process.stdout.decode("utf-8", errors="replace")

    def commit(self, message: str, files: dict[str, str | None]) -> None:
        """Write or delete files, then create a deterministic commit."""
        for relative, content in files.items():
            path = self.path.joinpath(*PurePosixPath(relative).parts)
            if content is None:
                self.git("rm", "-q", relative)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8", newline="\n")
                self.git("add", "--", relative)
        minute = self._commit_number
        self._commit_number += 1
        date = f"2025-01-01T00:{minute:02d}:00+00:00"
        self.git("commit", "-q", "-m", message, commit_date=date)


def _raw_match(rule: Rule, content: str) -> RawMatch:
    """Return the matching detector candidate without filtering or exposing its value."""
    pipeline = DetectionPipeline()
    lines = list(enumerate(content.splitlines(), start=1))
    for candidate in pipeline.raw_matches(lines):
        if candidate.rule.id == rule.id:
            return candidate
    raise ValueError(f"generated fake did not match detector rule {rule.id}")


def _truth_item(
    repo: str,
    path: str,
    rule: Rule,
    content: str,
    exposure: str = "active",
) -> GroundTruthItem:
    """Build ground truth from the exact value and line recognized by LeakLens."""
    match = _raw_match(rule, content)
    return GroundTruthItem(
        repo=repo,
        file=path,
        line=match.line_no,
        rule=rule.id,
        fingerprint=fingerprint(match.secret),
        exposure=exposure,
    )


def _rule_by_id(rule_id: str) -> Rule:
    return next(rule for rule in default_rules() if rule.id == rule_id)


def _fake(kind: str, seed: int) -> str:
    """Generate a deterministic fake secret through the project's fake registry."""
    if kind in fakes.FACTORIES:
        return fakes.make(kind, seed)
    factory = _RULE_GENERATOR_ALIASES.get(kind)
    if factory is None:
        raise ValueError(f"no fake generator is registered for {kind}")
    return factory(random.Random(f"{kind}:{seed}"))


def generate_noisy(dest: Path, seed: int = 0) -> list[GroundTruthItem]:
    """Build a noisy repository with placeholders and five planted fake secrets."""
    repo = _GitRepo(dest)
    rng = random.Random(f"noisy:{seed}")
    uuids = [str(uuid.UUID(int=rng.getrandbits(128))) for _ in range(24)]
    hashes = [
        hashlib.sha256(f"noisy-fixture:{seed}:{index}".encode()).hexdigest()
        for index in range(24)
    ]
    image = base64.b64encode(b"\x89PNG\r\n\x1a\n" + rng.randbytes(96)).decode("ascii")
    secrets = [
        ("aws-access-key-id", "credentials/aws.env", "AWS_ACCESS_KEY_ID",
         _fake("aws-access-key-id", seed)),
        ("github-pat", "credentials/source.env", "GITHUB_TOKEN", _fake("github-pat", seed)),
        ("stripe-live-secret-key", "config/payments.yaml", "stripe_secret_key",
         _fake("stripe-live-secret-key", seed)),
        ("slack-webhook", "config/notifications.py", "SLACK_WEBHOOK_URL",
         _fake("slack-webhook", seed)),
        ("sendgrid-api-key", "config/email.js", "SENDGRID_API_KEY",
         _fake("sendgrid-api-key", seed)),
    ]
    files: dict[str, str] = {
        ".env.example": (
            "API_KEY=YOUR_API_KEY_HERE\n"
            "DB_PASSWORD=changeme\n"
            "ACCESS_TOKEN=<replace-me>\n"
            "SIGNING_SECRET=${SIGNING_SECRET}\n"
        ),
        "fixtures/uuids.txt": "\n".join(uuids) + "\n",
        "fixtures/checksums.txt": "\n".join(hashes) + "\n",
        "fixtures/image.b64": f"image_payload={image}\n",
        "package-lock.json": json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    f"node_modules/example-{index}": {"version": f"1.0.{index}"}
                    for index in range(18)
                },
            },
            indent=2,
        )
        + "\n",
        "poetry.lock": "\n".join(
            f'[[package]]\nname = "example-{index}"\nversion = "1.0.{index}"\n'
            for index in range(18)
        ),
    }
    truth: list[GroundTruthItem] = []
    for rule_id, path, key, value in secrets:
        content = f'{key} = "{value}"\n'
        if path.endswith(".env"):
            content = f"{key}={value}\n"
        elif path.endswith(".yaml"):
            content = f'{key}: "{value}"\n'
        files[path] = content
        truth.append(_truth_item(repo.name, path, _rule_by_id(rule_id), content))
    repo.commit("Create noisy synthetic corpus", files)
    return truth


def generate_history(dest: Path, seed: int = 0) -> list[GroundTruthItem]:
    """Build history containing archived, renamed, branch-only, merged, and active fakes."""
    repo = _GitRepo(dest)
    repo.commit("Initialize synthetic history", {"README.md": "Synthetic history fixture.\n"})

    archived_specs = [
        ("github-pat", ".env", "GITHUB_TOKEN", seed),
        ("stripe-live-secret-key", "archive/stripe.env", "STRIPE_SECRET_KEY", seed + 101),
        ("slack-webhook", "archive/slack.env", "SLACK_WEBHOOK_URL", seed + 102),
        ("sendgrid-api-key", "archive/sendgrid.env", "SENDGRID_API_KEY", seed + 103),
        (
            "aws-secret-access-key",
            "archive/aws.env",
            "AWS_SECRET_ACCESS_KEY",
            seed + 104,
        ),
    ]
    archived_contents = {
        path: f"{key}={_fake(kind, fake_seed)}\n"
        for kind, path, key, fake_seed in archived_specs
    }
    repo.commit("Add archived credentials", archived_contents)
    repo.commit(
        "Remove archived credentials",
        {path: None for path in archived_contents},
    )

    renamed = _fake("stripe-live-secret-key", seed)
    renamed_content = f'STRIPE_SECRET_KEY = "{renamed}"\n'
    repo.commit("Add payment configuration", {"app/legacy.py": renamed_content})
    repo.git("mv", "app/legacy.py", "app/current.py")
    repo.commit("Rename payment configuration", {})

    branch_specs = [
        ("google-api-key", "branches/only.js", "GOOGLE_MAPS_KEY", seed),
        ("github-pat", "branches/only-github.env", "GITHUB_TOKEN", seed + 201),
        (
            "stripe-live-secret-key",
            "branches/only-stripe.env",
            "STRIPE_SECRET_KEY",
            seed + 202,
        ),
        ("slack-webhook", "branches/only-slack.env", "SLACK_WEBHOOK_URL", seed + 203),
        ("database-uri", "branches/only-db.env", "DATABASE_URL", seed + 204),
    ]
    branch_contents = {
        path: f"{key}={_fake(kind, fake_seed)}\n"
        for kind, path, key, fake_seed in branch_specs
    }
    repo.git("checkout", "-q", "-b", "feature/only")
    repo.commit("Add branch-only credentials", branch_contents)
    repo.git("checkout", "-q", "main")

    merged = _fake("aws-access-key-id", seed)
    repo.git("checkout", "-q", "-b", "feature/merged")
    merged_content = f"AWS_ACCESS_KEY_ID = {merged}\n"
    repo.commit("Add key on a branch that will merge", {"app/merged.py": merged_content})
    repo.git("checkout", "-q", "main")
    repo.git("merge", "--no-ff", "--no-edit", "feature/merged", commit_date=_BASE_DATE)

    active = _fake("sendgrid-api-key", seed)
    active_content = f'SENDGRID_API_KEY = "{active}"\n'
    repo.commit("Add active email provider key", {"app/email.py": active_content})
    active_specs = [
        ("slack-webhook", "app/notifications.env", "SLACK_WEBHOOK_URL", seed + 301),
        (
            "aws-secret-access-key",
            "app/cloud.env",
            "AWS_SECRET_ACCESS_KEY",
            seed + 302,
        ),
    ]
    active_contents = {
        path: f"{key}={_fake(kind, fake_seed)}\n"
        for kind, path, key, fake_seed in active_specs
    }
    repo.commit("Add active notification and cloud credentials", active_contents)

    truth = [
        _truth_item(
            repo.name,
            path,
            _rule_by_id(kind),
            archived_contents[path],
            "archived",
        )
        for kind, path, _key, _fake_seed in archived_specs
    ]
    truth.extend(
        [
            _truth_item(
                repo.name,
                "app/legacy.py",
                _rule_by_id("stripe-live-secret-key"),
                renamed_content,
                "active",
            ),
            _truth_item(
                repo.name,
                "app/merged.py",
                _rule_by_id("aws-access-key-id"),
                merged_content,
                "active",
            ),
            _truth_item(
                repo.name,
                "app/email.py",
                _rule_by_id("sendgrid-api-key"),
                active_content,
                "active",
            ),
        ]
    )
    truth.extend(
        _truth_item(
            repo.name,
            path,
            _rule_by_id(kind),
            branch_contents[path],
            "branch_only",
        )
        for kind, path, _key, _fake_seed in branch_specs
    )
    truth.extend(
        _truth_item(
            repo.name,
            path,
            _rule_by_id(kind),
            active_contents[path],
            "active",
        )
        for kind, path, _key, _fake_seed in active_specs
    )
    return truth


def _provider_generator(rule: Rule) -> Callable[[random.Random], str] | None:
    """Find a registered fake factory or a narrowly-scoped alias for a detector rule."""
    factory = fakes.FACTORIES.get(rule.id)
    if factory is not None:
        return factory
    return _RULE_GENERATOR_ALIASES.get(rule.id)


def provider_rules_without_fake_generators() -> list[str]:
    """Return detector rule IDs lacking both a fake factory and a local alias."""
    return [
        rule.id
        for rule in default_rules()
        if _provider_generator(rule) is None
    ]


def _provider_content(rule: Rule, extension: str, value: str) -> str:
    """Place one generated fake in a source form suitable for the selected file type."""
    if rule.detector == "pem":
        return value + "\n"
    if rule.detector == "entropy":
        return f'signing_material = "{value}"\n'
    context = " ".join(rule.context)
    detected_value = f"{context} {value}".strip()
    key = "_".join(
        "".join(character if character.isalnum() else " " for character in rule.name)
        .upper()
        .split()
    )
    if extension == ".yaml":
        return f'{key}: "{detected_value}"\n'
    if extension == ".json":
        return json.dumps({key: detected_value}) + "\n"
    if extension == ".env":
        return f"{key}={detected_value}\n"
    if extension in {".py", ".js"}:
        return f'{key} = "{detected_value}"\n'
    if extension == ".xml":
        tag = "pass" if "pass" in rule.keywords else "credential"
        return f"<{tag}>{detected_value}</{tag}>\n"
    if extension == ".ipynb":
        source = f'{key} = "{detected_value}"\n'
        notebook = {
            "cells": [
                {
                    "cell_type": "code",
                    "execution_count": None,
                    "metadata": {},
                    "outputs": [],
                    "source": [source],
                }
            ],
            "metadata": {},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        return json.dumps(notebook) + "\n"
    raise ValueError(f"unsupported provider file extension: {extension}")


def generate_providers(dest: Path, seed: int = 0) -> list[GroundTruthItem]:
    """Build one fake per detector rule with an available fake generator."""
    repo = _GitRepo(dest)
    rules = list(default_rules())
    supported = [(rule, _provider_generator(rule)) for rule in rules]
    SKIPPED_PROVIDER_RULES.clear()
    SKIPPED_PROVIDER_RULES.extend(provider_rules_without_fake_generators())
    if SKIPPED_PROVIDER_RULES:
        LOGGER.info("Skipping rules without registered fake generators: %s", SKIPPED_PROVIDER_RULES)

    files: dict[str, str] = {}
    truth: list[GroundTruthItem] = []
    for index, (rule, factory) in enumerate(supported):
        if factory is None:
            continue
        value = (
            fakes.make(rule.id, seed)
            if rule.id in fakes.FACTORIES
            else factory(random.Random(f"{rule.id}:{seed}"))
        )
        if "xml" in rule.name.lower():
            extension = ".xml"
        else:
            extension = _PROVIDER_EXTENSIONS[index % len(_PROVIDER_EXTENSIONS)]
        path = f"providers/{index:02d}-provider{extension}"
        content = _provider_content(rule, extension, value)
        files[path] = content
        truth.append(_truth_item(repo.name, path, rule, content))

    repo.commit("Create provider-rule synthetic corpus", files)
    return truth


def demo_ground_truth(dest: Path) -> list[GroundTruthItem]:
    """Build the demo repository and derive fingerprint-only truth from its planted fakes."""
    planted = build_demo_repo(dest)
    secrets = demo_secrets()
    truth: list[GroundTruthItem] = []
    for item in planted:
        key = _DEMO_SECRET_KEYS[(item.rule_id, item.file)]
        value = secrets[key]
        if item.rule_id == "aws-secret-access-key":
            content = f"AWS_SECRET_ACCESS_KEY = '{value}'\n"
        elif item.rule_id == "generic-high-entropy":
            content = f'signing_key = "{value}"\n'
        elif item.rule_id == "generic-password":
            content = f'password = "{value}"\n'
        else:
            content = value + ("\n" if item.rule_id == "private-key" else "")
        rule = _rule_by_id(item.rule_id)
        match = _raw_match(rule, content)
        exposure = "branch_only" if "unmerged branch only" in item.note else item.exposure
        truth.append(
            GroundTruthItem(
                repo=Path(dest).name,
                file=item.file,
                line=None,
                rule=item.rule_id,
                fingerprint=fingerprint(match.secret),
                exposure=exposure,
            )
        )
    return truth


def write_ground_truth(
    items: Iterable[GroundTruthItem], path: Path, seed: int | None = None
) -> None:
    """Write ground truth as JSON containing fingerprints and metadata only."""
    materialized = list(items)
    repos = {item.repo for item in materialized}
    if len(repos) > 1:
        raise ValueError("one ground-truth file can contain findings from only one repo")
    records = [
        {
            "repo": item.repo,
            "file": item.file,
            "line": item.line,
            "rule": item.rule,
            "fingerprint": item.fingerprint,
            "exposure": item.exposure,
        }
        for item in materialized
    ]
    payload = {
        "schema_version": 1,
        "repo": next(iter(repos), None),
        "seed": seed,
        "expected_findings": records,
    }
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_ground_truth(path: Path) -> list[GroundTruthItem]:
    """Load and validate fingerprint-only ground-truth JSON."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    expected_top_level = {"schema_version", "repo", "seed", "expected_findings"}
    if not isinstance(payload, dict) or set(payload) != expected_top_level:
        raise ValueError("ground truth must contain the version, repo, seed, and findings")
    if payload["schema_version"] != 1:
        raise ValueError("unsupported ground-truth schema version")
    if payload["repo"] is not None and not isinstance(payload["repo"], str):
        raise ValueError("ground-truth repo must be a string or null")
    if payload["seed"] is not None and (
        not isinstance(payload["seed"], int) or isinstance(payload["seed"], bool)
    ):
        raise ValueError("ground-truth seed must be an integer or null")
    records = payload["expected_findings"]
    if not isinstance(records, list):
        raise ValueError("expected_findings must be a JSON list")
    items: list[GroundTruthItem] = []
    required = {"repo", "file", "line", "rule", "fingerprint", "exposure"}
    for record in records:
        if not isinstance(record, dict) or set(record) != required:
            raise ValueError("each ground-truth record must contain exactly the required fields")
        if any(not isinstance(record[key], str) for key in required - {"line"}):
            raise ValueError("ground-truth string fields must be strings")
        line = record["line"]
        if line is not None and (not isinstance(line, int) or isinstance(line, bool)):
            raise ValueError("ground-truth line must be an integer or null")
        items.append(
            GroundTruthItem(
                repo=record["repo"],
                file=record["file"],
                line=line,
                rule=record["rule"],
                fingerprint=record["fingerprint"],
                exposure=record["exposure"],
            )
        )
    return items
