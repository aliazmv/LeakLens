"""Regex rule engine with keyword prefiltering and multi-line PEM support.

Author/Owner: Lala Aliyeva (Detection Rules Engineer)
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from leaklens.models import Severity

VALID_CATEGORIES = {
    "cloud-credential",
    "vcs-token",
    "api-key",
    "payment",
    "messaging",
    "private-key",
    "password",
    "database",
    "token",
    "generic",
}
_PEM_END_RE = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_HEADER_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):", re.I)
_PEM_STRIP_RE = re.compile(r"\\n|\\r|[\s\"',;]")
_PUTTY_HEADER_RE = re.compile(r"^PuTTY-User-Key-File-(?P<version>[23]):\s*(?P<kind>\S+)$", re.I)
_PUTTY_PRIVATE_LINES_RE = re.compile(r"^Private-Lines:\s*(?P<count>\d+)\s*$", re.I)
_PUTTY_BASE64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PUTTY_MAC_RE = re.compile(r"Private-MAC:\s*(?:[0-9a-f]{40}|[0-9a-f]{64})", re.I)
PEM_MAX_LINES = 400
PEM_MIN_BODY = 40


@dataclass(frozen=True)
class Rule:
    """One detection rule loaded from ``rules.yaml``."""

    id: str
    name: str
    category: str
    base_severity: Severity
    regex: str | None = None
    keywords: tuple[str, ...] = ()
    #: platform words; when set, one must also occur in the line (cuts dummy look-alikes)
    context: tuple[str, ...] = ()
    detector: str = "regex"
    checksum: str | None = None
    #: check the secret against Pwned Passwords (human-chosen passwords only, never API tokens)
    breach_check: bool = False
    confidence: float = 0.8
    entropy_min: float | None = None
    priority: int = 50
    remediation_key: str = "generic"
    impact: str = ""
    compiled: re.Pattern[str] | None = field(default=None, compare=False, repr=False)

    def extract(self, m: re.Match[str]) -> tuple[str, int, int]:
        """Return ``(secret, start, end)`` for a regex match of this rule."""
        if "secret" in m.re.groupindex:
            return m.group("secret"), m.start("secret"), m.end("secret")
        if m.re.groups:
            return m.group(1), m.start(1), m.end(1)
        return m.group(0), m.start(0), m.end(0)


@dataclass(slots=True)
class RawMatch:
    """An unfiltered candidate secret produced by a detector."""

    rule: Rule
    secret: str
    line_no: int
    start: int
    end: int
    line: str
    groups: dict[str, str | None] = field(default_factory=dict)


def _rule_from_dict(d: dict[str, Any]) -> Rule:
    missing = {"id", "name", "category", "base_severity"} - set(d)
    if missing:
        raise ValueError(f"rule {d.get('id', '?')}: missing field(s) {sorted(missing)}")
    if d["category"] not in VALID_CATEGORIES:
        raise ValueError(f"rule {d['id']}: unknown category {d['category']!r}")
    detector = d.get("detector", "regex")
    pattern = d.get("regex")
    if detector in ("regex", "pem") and not pattern:
        raise ValueError(f"rule {d['id']}: detector {detector!r} requires a regex")
    compiled = re.compile(pattern) if pattern else None
    return Rule(
        id=str(d["id"]),
        name=str(d["name"]),
        category=str(d["category"]),
        base_severity=Severity.parse(d["base_severity"]),
        regex=pattern,
        keywords=tuple(str(k).lower() for k in d.get("keywords") or ()),
        context=tuple(str(k).lower() for k in d.get("context") or ()),
        detector=detector,
        confidence=float(d.get("confidence", 0.8)),
        entropy_min=float(d["entropy_min"]) if d.get("entropy_min") is not None else None,
        priority=int(d.get("priority", 50)),
        remediation_key=str(d.get("remediation_key", "generic")),
        impact=str(d.get("impact", "")).strip(),
        compiled=compiled,
        checksum=str(d["checksum"]) if d.get("checksum") is not None else None,
        # explicit per rule; rules without the key keep the hackathon default (by category)
        breach_check=bool(d["breach_check"])
        if d.get("breach_check") is not None
        else d["category"] in ("password", "database"),
    )


def load_rules(path: Path | None = None) -> list[Rule]:
    """Load and validate rules from ``path`` (defaults to the bundled ``rules.yaml``)."""
    if path is None:
        text = resources.files("leaklens.detectors").joinpath("rules.yaml").read_text("utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    rules = [_rule_from_dict(r) for r in data.get("rules", [])]
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate rule id(s): {sorted(dupes)}")
    return rules


@lru_cache(maxsize=1)
def default_rules() -> tuple[Rule, ...]:
    """Cached bundled rule set."""
    return tuple(load_rules())


def resolve_overlaps(matches: list[RawMatch]) -> list[RawMatch]:
    """Drop matches whose secret span overlaps a higher-priority match on the same line."""
    ordered = sorted(matches, key=lambda m: (-m.rule.priority, -(m.end - m.start), m.start))
    kept: list[RawMatch] = []
    for m in ordered:
        if any(
            k.line_no == m.line_no and m.start < k.end and k.start < m.end for k in kept
        ):
            continue
        kept.append(m)
    return sorted(kept, key=lambda m: (m.line_no, m.start))


class RuleEngine:
    """Runs regex and multi-line private-key rules over lines of text.

    A rule's regex is only evaluated on lines containing one of its keywords
    (case-insensitive substring), which skips the vast majority of lines cheaply.
    """

    def __init__(self, rules: Sequence[Rule] | None = None, disabled: Iterable[str] = ()) -> None:
        all_rules = list(rules) if rules is not None else list(default_rules())
        off = set(disabled)
        self.rules: list[Rule] = [r for r in all_rules if r.id not in off]
        self.line_rules = [r for r in self.rules if r.detector == "regex" and r.compiled]
        self.pem_rules = [r for r in self.rules if r.detector == "pem" and r.compiled]

    def rule(self, rule_id: str) -> Rule | None:
        """Look up a rule by id."""
        return next((r for r in self.rules if r.id == rule_id), None)

    def scan_line(self, text: str, line_no: int = 0) -> list[RawMatch]:
        """Run all single-line regex rules against one line (overlaps resolved)."""
        lower = text.lower()
        found: list[RawMatch] = []
        for rule in self.line_rules:
            if rule.keywords and not any(k in lower for k in rule.keywords):
                continue
            if rule.context and not any(c in lower for c in rule.context):
                continue
            assert rule.compiled is not None
            for m in rule.compiled.finditer(text):
                secret, start, end = rule.extract(m)
                if not secret:
                    continue
                found.append(
                    RawMatch(rule, secret, line_no, start, end, text, groups=m.groupdict())
                )
        return resolve_overlaps(found)

    def scan_lines(self, lines: Sequence[tuple[int, str]]) -> list[RawMatch]:
        """Scan consecutive ``(line_no, text)`` pairs of one file.

        PEM and PuTTY private-key blocks spanning several lines are reassembled.
        Only private-key material, not PuTTY metadata, becomes the secret.
        """
        results: list[RawMatch] = []
        i = 0
        n = len(lines)
        while i < n:
            line_no, text = lines[i]
            pem = self._match_pem(text) if self.pem_rules else None
            if pem is not None:
                rule, m = pem
                body, consumed = self._collect_pem(lines, i, m.end())
                if len(body) >= PEM_MIN_BODY:
                    results.append(
                        RawMatch(rule, body, line_no, m.start(), len(text), text,
                                 groups={"kind": m.group("kind")})
                    )
                i += max(consumed, 1)
                continue
            putty = self._match_putty(lines, i) if self.pem_rules else None
            if putty is not None:
                match, consumed = putty
                results.append(match)
                i += consumed
                continue
            results.extend(self.scan_line(text, line_no))
            i += 1
        return results

    def _match_putty(
        self,
        lines: Sequence[tuple[int, str]],
        start: int,
    ) -> tuple[RawMatch, int] | None:
        header_no, header = lines[start]
        header_match = _PUTTY_HEADER_RE.fullmatch(header.strip())
        if header_match is None:
            return None
        rule = next((item for item in self.pem_rules if item.id == "private-key"), None)
        if rule is None:
            return None

        private_index = None
        private_count = 0
        previous_no = header_no
        for index in range(start + 1, min(len(lines), start + PEM_MAX_LINES)):
            line_no, text = lines[index]
            if line_no != previous_no + 1:
                return None
            previous_no = line_no
            count_match = _PUTTY_PRIVATE_LINES_RE.fullmatch(text.strip())
            if count_match is not None:
                private_index = index
                private_count = int(count_match.group("count"))
                break
        if private_index is None or not 1 <= private_count <= PEM_MAX_LINES:
            return None

        data_start = private_index + 1
        data_end = data_start + private_count
        if data_end > len(lines):
            return None
        private_parts: list[str] = []
        previous_no = lines[private_index][0]
        for line_no, text in lines[data_start:data_end]:
            if line_no != previous_no + 1:
                return None
            previous_no = line_no
            encoded = text.strip()
            if _PUTTY_BASE64_RE.fullmatch(encoded) is None:
                return None
            private_parts.append(encoded)
        body = "".join(private_parts)
        if len(body) < PEM_MIN_BODY:
            return None
        try:
            base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            return None

        consumed_end = data_end
        if data_end < len(lines):
            mac_no, mac_line = lines[data_end]
            if (
                mac_no == previous_no + 1
                and _PUTTY_MAC_RE.fullmatch(mac_line.strip()) is not None
            ):
                consumed_end += 1

        private_header = lines[private_index][1]
        match = RawMatch(
            rule,
            body,
            lines[private_index][0],
            0,
            len(private_header),
            private_header,
            groups={"kind": f"PuTTY {header_match.group('kind')}"},
        )
        return match, consumed_end - start

    def _match_pem(self, text: str) -> tuple[Rule, re.Match[str]] | None:
        if "-----begin" not in text.lower():
            return None
        for rule in self.pem_rules:
            assert rule.compiled is not None
            m = rule.compiled.search(text)
            if m:
                return rule, m
        return None

    @staticmethod
    def _collect_pem(lines: Sequence[tuple[int, str]], i: int, begin_end: int) -> tuple[str, int]:
        """Collect the PEM body starting after the BEGIN marker on ``lines[i]``.

        Returns ``(normalized_body, number_of_lines_consumed)``.
        """
        first_no, first = lines[i]
        rest = first[begin_end:]
        end_m = _PEM_END_RE.search(rest)
        if end_m:  # single-line PEM (e.g. JSON string with literal \n)
            return _PEM_STRIP_RE.sub("", rest[: end_m.start()]), 1
        parts = [rest]
        consumed = 1
        expected = first_no + 1
        for j in range(i + 1, min(len(lines), i + PEM_MAX_LINES)):
            no, text = lines[j]
            if no != expected:
                break
            consumed += 1
            expected += 1
            end_m = _PEM_END_RE.search(text)
            if end_m:
                parts.append(text[: end_m.start()])
                break
            if not _PEM_HEADER_RE.match(text.strip()):
                parts.append(text)
        return _PEM_STRIP_RE.sub("", "".join(parts)), consumed
