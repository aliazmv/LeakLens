"""False-positive reduction: placeholders, code references, test paths, allowlists.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

from leaklens.config import LeakLensConfig
from leaklens.detectors.regex import RawMatch

INLINE_IGNORE_MARKERS: tuple[str, ...] = (
    "leaklens:ignore",
    "leaklens: ignore",
    "pragma: allowlist secret",  # detect-secrets compatibility
    "gitleaks:allow",  # gitleaks compatibility
)

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "xxxx", "example", "changeme", "change_me", "change-me", "dummy", "placeholder",
    "your_", "your-", "yourkey", "yourtoken", "yourpassword", "<", ">", "${", "{{", "%(",
    "redacted", "sample", "insert_", "insert-", "replace_me", "replaceme", "replace-me",
    "todo", "fixme", "****", "...", "foobar", "lorem", "notreal", "not_real", "not-a-real",
    "fake", "mock", "secret_here", "key_here", "token_here", "password_here",
)
PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "password", "passwd", "secret", "changeme", "none", "null", "nil", "true", "false",
        "undefined", "empty", "string", "value", "required", "optional", "default", "env",
        "test", "testing", "demo", "username", "user", "admin", "token", "apikey", "api_key",
    }
)
CONFIG_SUFFIXES: frozenset[str] = frozenset(
    {
        ".env", ".ini", ".cfg", ".conf", ".config", ".properties", ".yml", ".yaml", ".toml",
        ".json", ".xml", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".tf", ".tfvars",
        ".txt", ".sql", ".npmrc", ".pypirc", ".netrc", ".dockerfile",
    }
)
_CODE_REF_CHARS = set("()[]{}$%")
_DOTTED_IDENT = re.compile(r"^[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+$")
_BARE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
#: f-string / format / shell / batch interpolation: {name}, {0}, $VAR, %VAR%
_INTERPOLATION = re.compile(r"\{[A-Za-z_0-9][\w.\[\]'\"]*\}|^\$[A-Za-z_]\w*$|^%[A-Za-z_]\w*%$")
_GENERIC_RULES = frozenset({"generic-password", "generic-high-entropy"})


@dataclass
class FilterDecision:
    """Outcome of evaluating one candidate."""

    keep: bool
    reason: str = ""
    confidence_delta: float = 0.0
    tags: list[str] = field(default_factory=list)


def is_placeholder(secret: str) -> bool:
    """True for template values such as ``changeme``, ``<your-key>`` or ``xxxxxxxx``."""
    s = secret.strip().strip("\"'`")
    low = s.lower()
    if low in PLACEHOLDER_EXACT:
        return True
    if any(p in low for p in PLACEHOLDER_SUBSTRINGS):
        return True
    if _INTERPOLATION.search(s):
        return True
    core = re.sub(r"^(?:[a-z]{2,4}[_-])+", "", low)  # strip prefixes like sk_live_ / ghp_
    if len(core) >= 6 and len(set(core)) <= 3:
        return True  # aaaaaa, 000000, abababab
    return core in ("0123456789", "123456789", "1234567890", "abcdefghijklmnopqrstuvwxyz")


_TRAILING_ESCAPES = re.compile(r"(?:\\[nrt])+$")


def strip_trailing_escapes(value: str) -> str:
    r"""Drop literal ``\n`` / ``\r`` / ``\t`` escapes left by matching inside a string literal."""
    return _TRAILING_ESCAPES.sub("", value)


def looks_like_code_reference(value: str) -> bool:
    """True if an unquoted value is an expression rather than a literal."""
    value = strip_trailing_escapes(value)
    if any(c in _CODE_REF_CHARS for c in value):
        return True
    return bool(_DOTTED_IDENT.match(value))


def is_config_path(path: str) -> bool:
    """Files where unquoted ``KEY=value`` assignments are literal values."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if name.startswith(".env") or name in {"dockerfile", "docker-compose.yml", "procfile"}:
        return True
    return p.suffix.lower() in CONFIG_SUFFIXES


def glob_match(path: str, patterns: list[str]) -> bool:
    """Match a repo-relative POSIX path against ``**``-style glob patterns."""
    p = path.replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return any(fnmatchcase(p, pat) or fnmatchcase("/" + p, pat) for pat in patterns)


def has_inline_ignore(line: str) -> bool:
    """True if the source line carries a ``leaklens:ignore`` style marker."""
    low = line.lower()
    return any(m in low for m in INLINE_IGNORE_MARKERS)


class FindingFilter:
    """Applies configuration-driven and heuristic false-positive filters."""

    def __init__(self, config: LeakLensConfig | None = None) -> None:
        self.config = config or LeakLensConfig()
        al = self.config.allowlist
        self._allow_fp = set(al.fingerprints)
        self._allow_rules = set(al.rules)
        self._allow_commits = tuple(al.commits)
        self._allow_regexes = [re.compile(r) for r in al.regexes]

    def path_excluded(self, path: str) -> bool:
        """True if the file is excluded or allowlisted by path."""
        return glob_match(path, self.config.all_excludes) or glob_match(
            path, self.config.allowlist.paths
        )

    def is_test_path(self, path: str) -> bool:
        """True for test / fixture / mock locations."""
        return glob_match(path, self.config.test_path_patterns)

    def commit_allowed(self, sha: str) -> bool:
        """True if the commit is allowlisted (prefix match)."""
        return any(sha.startswith(c) for c in self._allow_commits if c)

    def evaluate(
        self, match: RawMatch, path: str, entropy: float, fingerprint: str
    ) -> FilterDecision:
        """Decide whether to keep a candidate and how to adjust its confidence."""
        rule = match.rule
        if has_inline_ignore(match.line):
            return FilterDecision(False, "inline-ignore")
        if rule.id in self._allow_rules:
            return FilterDecision(False, "allowlist-rule")
        if fingerprint in self._allow_fp:
            return FilterDecision(False, "allowlist-fingerprint")
        if any(r.search(match.secret) for r in self._allow_regexes):
            return FilterDecision(False, "allowlist-regex")
        if rule.id != "private-key" and is_placeholder(match.secret):
            return FilterDecision(False, "placeholder")
        if rule.entropy_min is not None and entropy < rule.entropy_min:
            return FilterDecision(False, "below-rule-entropy")

        delta = 0.0
        tags: list[str] = []
        if rule.id == "generic-password":
            quoted = bool(match.groups.get("q"))
            if not quoted and looks_like_code_reference(match.secret):
                return FilterDecision(False, "code-reference")
            bare = _BARE_IDENT.match(strip_trailing_escapes(match.secret))
            if not quoted and bare and not is_config_path(path):
                return FilterDecision(False, "identifier")
            if entropy < 2.5:
                delta -= 0.2
                tags.append("low-entropy")
        if self.is_test_path(path):
            delta -= 0.3
            tags.append("test-path")
        if rule.id in _GENERIC_RULES:
            tags.append("generic")
        return FilterDecision(True, "", delta, tags)
