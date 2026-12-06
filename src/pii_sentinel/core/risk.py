"""Deterministic risk classification for scanned PII findings.

Risk levels represent application-defined privacy policies rather than
regulatory or legal certifications.
"""

from __future__ import annotations

from enum import Enum

from pii_sentinel.core.results import ScanFinding


class RiskLevel(str, Enum):
    """Application-defined privacy risk levels."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"


_RISK_POLICY: dict[str, tuple[RiskLevel, str]] = {
    "aadhaar": (
        RiskLevel.HIGH,
        "Government-issued identity format (application policy: HIGH regardless of checksum).",
    ),
    "credit_card": (
        RiskLevel.HIGH,
        "Payment card format (application policy: HIGH regardless of checksum).",
    ),
    "indian_mobile": (
        RiskLevel.MEDIUM,
        "Personal contact mobile format (application policy: MEDIUM).",
    ),
    "email": (
        RiskLevel.MEDIUM,
        "Personal contact email format (application policy: MEDIUM).",
    ),
}


def explain_risk(finding: ScanFinding) -> tuple[RiskLevel, str]:
    """Return the ``(RiskLevel, risk_reason)`` pair for ``finding``.

    Checksum status never reduces privacy risk because a checksum failure
    does not prove that a candidate contains no sensitive information.

    Raises:
        TypeError: If ``finding`` is not a :class:`ScanFinding`.
        ValueError: If ``finding.candidate.pii_type`` is unsupported.
    """
    if not isinstance(finding, ScanFinding):
        raise TypeError("finding must be a ScanFinding instance.")

    policy = _RISK_POLICY.get(finding.candidate.pii_type)
    if policy is None:
        raise ValueError("Unsupported PII type for risk classification.")
    return policy


def classify_risk(finding: ScanFinding) -> RiskLevel:
    """Classify the application-defined privacy risk of ``finding``.

    Args:
        finding: A :class:`ScanFinding` produced by the scanning engine.

    Returns:
        :class:`RiskLevel` (``HIGH`` or ``MEDIUM``).

    Raises:
        TypeError: If ``finding`` is not a :class:`ScanFinding`.
        ValueError: If ``finding.candidate.pii_type`` is unsupported.
    """
    level, _reason = explain_risk(finding)
    return level
