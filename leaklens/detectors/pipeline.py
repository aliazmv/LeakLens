"""Detection pipeline: regex rules + entropy detector + false-positive filters.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)

Turns the added lines of one file into filtered :class:`Candidate` objects.
The raw secret lives only on the in-memory ``Candidate`` and is never
serialized; downstream code keeps just the mask and fingerprint.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from leaklens.config import LeakLensConfig
from leaklens.detectors.checksums import github_checksum_status
from leaklens.detectors.entropy import EntropyDetector, shannon_entropy
from leaklens.detectors.filters import FindingFilter
from leaklens.detectors.regex import RawMatch, Rule, RuleEngine, default_rules
from leaklens.masking import fingerprint, mask_secret, redact_line


@dataclass(slots=True)
class Candidate:
    """A filtered detection, still holding the raw secret in memory only."""

    rule: Rule
    secret: str
    fingerprint: str
    line_no: int
    snippet: str
    entropy: float
    confidence: float
    tags: list[str] = field(default_factory=list)
    #: the login next to the secret (``user`` group of URI rules); in memory only, like secret
    account: str = ""

    @property
    def masked(self) -> str:
        """Masked display value."""
        return mask_secret(self.secret)


class DetectionPipeline:
    """Runs all detectors on a file's lines and applies filters."""

    def __init__(
        self, config: LeakLensConfig | None = None, rules: Sequence[Rule] | None = None
    ) -> None:
        self.config = config or LeakLensConfig()
        all_rules = list(rules) if rules is not None else list(default_rules())
        self.engine = RuleEngine(all_rules, disabled=self.config.disabled_rules)
        entropy_rule = self.engine.rule("generic-high-entropy")
        self.entropy = (
            EntropyDetector(entropy_rule, self.config.entropy) if entropy_rule else None
        )
        self.filter = FindingFilter(self.config)
        self.rejected: dict[str, int] = {}

    def raw_matches(self, lines: Sequence[tuple[int, str]]) -> list[RawMatch]:
        """All unfiltered matches (regex, PEM and entropy) for a file's lines."""
        matches = self.engine.scan_lines(lines)
        if self.entropy is None:
            return matches
        taken: dict[int, list[tuple[int, int]]] = {}
        pem_lines: set[int] = set()
        for m in matches:
            taken.setdefault(m.line_no, []).append((m.start, m.end))
            if m.rule.detector == "pem":
                pem_lines.add(m.line_no)
        extra: list[RawMatch] = []
        for line_no, text in lines:
            if line_no in pem_lines:
                continue
            extra.extend(self.entropy.scan_line(text, line_no, taken.get(line_no, ())))
        return sorted(matches + extra, key=lambda m: (m.line_no, m.start))

    def scan(self, path: str, lines: Sequence[tuple[int, str]]) -> list[Candidate]:
        """Detect and filter secrets in the given ``(line_no, text)`` pairs of ``path``."""
        if self.filter.path_excluded(path):
            return []
        raw = self.raw_matches(lines)
        spans_by_line: dict[int, list[tuple[int, int]]] = {}
        for m in raw:
            spans_by_line.setdefault(m.line_no, []).append((m.start, m.end))

        out: list[Candidate] = []
        for m in raw:
            fp = fingerprint(m.secret)
            ent = shannon_entropy(m.secret)
            decision = self.filter.evaluate(m, path, ent, fp)
            if not decision.keep:
                self.rejected[decision.reason] = self.rejected.get(decision.reason, 0) + 1
                continue
            confidence = max(0.05, min(1.0, m.rule.confidence + decision.confidence_delta))
            tags = list(decision.tags)

            # Provider checksum (GitHub/npm CRC32): a valid one proves the token format is real,
            # an invalid one marks a look-alike that is kept for review but never gates CI.
            checksum_ok = (
                github_checksum_status(m.secret) if m.rule.checksum == "github" else None
            )
            if checksum_ok is True:
                # raise the rule's base to 0.99; path adjustments (tests/, docs/) still apply
                confidence = max(0.05, min(0.99, 0.99 + decision.confidence_delta))
                tags.append("checksum-valid")
            elif checksum_ok is False:
                confidence = 0.3
                tags.append("checksum-invalid")

            if checksum_ok is not False and confidence < self.config.min_confidence:
                self.rejected["min-confidence"] = self.rejected.get("min-confidence", 0) + 1
                continue
            if m.rule.detector == "pem":
                snippet = f"-----BEGIN {m.groups.get('kind') or 'PRIVATE KEY'}----- [body redacted]"
            else:
                snippet = redact_line(m.line, spans_by_line.get(m.line_no, []))
            out.append(
                Candidate(
                    rule=m.rule,
                    secret=m.secret,
                    fingerprint=fp,
                    line_no=m.line_no,
                    snippet=snippet,
                    entropy=round(ent, 3),
                    confidence=round(confidence, 2),
                    tags=tags,
                    account=m.groups.get("user") or "",
                )
            )
        return out
