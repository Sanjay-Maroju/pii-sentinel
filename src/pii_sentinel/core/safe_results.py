"""Safe, presentation-ready scan result models without raw identifiers."""

from __future__ import annotations

from dataclasses import dataclass

from pii_sentinel.core.masking import mask_value
from pii_sentinel.core.results import ScanFinding
from pii_sentinel.core.risk import RiskLevel, explain_risk


@dataclass(frozen=True)
class SafeFinding:
    """Immutable finding safe for display or downstream serialization.

    Excludes ``raw_value``, ``normalized_value``, ``PIICandidate``, and
    ``ScanFinding`` so raw identifiers cannot be exposed via attributes or
    ``repr()``.
    """

    pii_type: str
    masked_value: str
    start: int
    end: int
    checksum_valid: bool | None
    risk_level: RiskLevel
    risk_reason: str


def create_safe_finding(finding: ScanFinding) -> SafeFinding:
    """Convert an internal :class:`ScanFinding` into a :class:`SafeFinding`.

    Raises:
        TypeError: If ``finding`` is not a :class:`ScanFinding`.
        ValueError: If ``finding.candidate.pii_type`` or ``raw_value`` is invalid.
    """
    if not isinstance(finding, ScanFinding):
        raise TypeError("finding must be a ScanFinding instance.")

    risk_level, risk_reason = explain_risk(finding)
    masked_value = mask_value(finding.candidate.pii_type, finding.candidate.raw_value)

    return SafeFinding(
        pii_type=finding.candidate.pii_type,
        masked_value=masked_value,
        start=finding.candidate.start,
        end=finding.candidate.end,
        checksum_valid=finding.checksum_valid,
        risk_level=risk_level,
        risk_reason=risk_reason,
    )


def create_safe_results(findings: list[ScanFinding]) -> list[SafeFinding]:
    """Convert a list of :class:`ScanFinding` objects into :class:`SafeFinding` objects."""
    if not isinstance(findings, list):
        raise TypeError("findings must be a list of ScanFinding instances.")
    return [create_safe_finding(finding) for finding in findings]
