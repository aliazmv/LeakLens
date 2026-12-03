"""CI/CD policy gate: decide whether a scan violates the security policy.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from leaklens.models import Finding, ScanResult, Severity

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")


@dataclass
class GateResult:
    """Outcome of evaluating the policy gate."""

    violated: bool
    threshold: str
    violations: list[Finding] = field(default_factory=list)

    @property
    def message(self) -> str:
        """One-line verdict for logs."""
        if self.threshold == "none":
            return "Policy gate disabled (--fail-on none)."
        if not self.violated:
            return f"Policy gate PASSED: no findings at or above '{self.threshold}'."
        return (
            f"Policy gate FAILED: {len(self.violations)} finding(s) at or above "
            f"'{self.threshold}'."
        )


def evaluate_gate(
    results: ScanResult | list[ScanResult],
    fail_on: str | Severity,
    min_confidence: float = 0.0,
) -> GateResult:
    """Return the gate verdict for one or many scan results.

    A finding violates the policy when its severity >= ``fail_on`` and its
    confidence >= ``min_confidence``. Findings accepted in a baseline
    (``Finding.baselined``) are reported but never block the gate - this is the
    single place that decides that, so ``scan``, ``scan-multi`` and ``notify``
    all inherit exactly the same policy.
    """
    threshold = fail_on.value if isinstance(fail_on, Severity) else str(fail_on).lower()
    if threshold not in FAIL_ON_CHOICES:
        raise ValueError(f"--fail-on must be one of {', '.join(FAIL_ON_CHOICES)}")
    if threshold == "none":
        return GateResult(False, threshold)
    level = Severity.parse(threshold)
    items = results if isinstance(results, list) else [results]
    violations = [
        f
        for r in items
        for f in r.findings
        if f.severity.rank >= level.rank and f.confidence >= min_confidence and not f.baselined
    ]
    return GateResult(bool(violations), threshold, violations)
