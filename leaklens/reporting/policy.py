"""CI/CD policy gate: decide whether a scan violates the security policy.

Author/Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from leaklens.models import Finding, ScanResult, Severity

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")


@dataclass
class GateResult:
    """Outcome of evaluating the policy gate.

    Two independent rules: severity (``--fail-on``) and risk score (``--fail-on-risk``).
    The gate fails when either one is violated.
    """

    violated: bool
    threshold: str
    #: findings that broke the severity rule
    violations: list[Finding] = field(default_factory=list)
    #: ``--fail-on-risk`` value, None when the risk rule is off
    risk_threshold: int | None = None
    #: findings with ``risk_score >= risk_threshold``
    risk_violations: list[Finding] = field(default_factory=list)

    @property
    def message(self) -> str:
        """One-line verdict for logs."""
        severity_on = self.threshold != "none"
        risk_on = self.risk_threshold is not None
        if not severity_on and not risk_on:
            return "Policy gate disabled (--fail-on none)."
        if not self.violated:
            rules = []
            if severity_on:
                rules.append(f"at or above '{self.threshold}'")
            if risk_on:
                rules.append(f"with risk >= {self.risk_threshold}")
            return f"Policy gate PASSED: no findings {' or '.join(rules)}."
        broken = []
        if self.violations:
            broken.append(f"{len(self.violations)} finding(s) at or above '{self.threshold}'")
        if self.risk_violations:
            broken.append(
                f"{len(self.risk_violations)} finding(s) with risk >= {self.risk_threshold}"
            )
        return f"Policy gate FAILED: {'; '.join(broken)}."


def evaluate_gate(
    results: ScanResult | list[ScanResult],
    fail_on: str | Severity,
    min_confidence: float = 0.0,
    fail_on_risk: int | None = None,
) -> GateResult:
    """Return the gate verdict for one or many scan results.

    A finding violates the policy when its severity >= ``fail_on`` and its
    confidence >= ``min_confidence``, or when ``fail_on_risk`` is set and its
    ``risk_score >= fail_on_risk`` (the score already accounts for confidence).
    Findings accepted in a baseline (``Finding.baselined``) are reported but never
    block either rule - this is the single place that decides that, so ``scan``,
    ``scan-multi`` and ``notify`` all inherit exactly the same policy.
    """
    threshold = fail_on.value if isinstance(fail_on, Severity) else str(fail_on).lower()
    if threshold not in FAIL_ON_CHOICES:
        raise ValueError(f"--fail-on must be one of {', '.join(FAIL_ON_CHOICES)}")
    if fail_on_risk is not None and not 0 <= fail_on_risk <= 101:
        raise ValueError("--fail-on-risk must be between 0 and 101")
    items = results if isinstance(results, list) else [results]
    findings = [f for r in items for f in r.findings if not f.baselined]
    violations: list[Finding] = []
    if threshold != "none":
        level = Severity.parse(threshold)
        violations = [
            f
            for f in findings
            if f.severity.rank >= level.rank and f.confidence >= min_confidence
        ]
    risk_violations = (
        [f for f in findings if f.risk_score >= fail_on_risk] if fail_on_risk is not None else []
    )
    return GateResult(
        bool(violations or risk_violations), threshold, violations, fail_on_risk, risk_violations
    )
