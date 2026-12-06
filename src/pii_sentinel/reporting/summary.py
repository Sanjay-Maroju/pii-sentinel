"""Sanitized scan summary statistics generator."""

from __future__ import annotations

from pii_sentinel.core.risk import RiskLevel
from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.models import ScanSummary, validate_safe_findings


def generate_summary(findings: list[SafeFinding]) -> ScanSummary:
    """Compute deterministic summary counts from :class:`SafeFinding` records.

    Args:
        findings: List of sanitized :class:`SafeFinding` objects.

    Returns:
        Immutable :class:`ScanSummary` with category, risk, and checksum counts.

    Raises:
        TypeError: If ``findings`` is not a ``list`` or contains non-``SafeFinding`` items.
    """
    validate_safe_findings(findings)

    aadhaar_count = 0
    credit_card_count = 0
    email_count = 0
    indian_mobile_count = 0
    high_risk_count = 0
    medium_risk_count = 0
    checksum_valid_count = 0
    checksum_invalid_count = 0
    checksum_not_applicable_count = 0

    for finding in findings:
        if finding.pii_type == "aadhaar":
            aadhaar_count += 1
        elif finding.pii_type == "credit_card":
            credit_card_count += 1
        elif finding.pii_type == "email":
            email_count += 1
        elif finding.pii_type == "indian_mobile":
            indian_mobile_count += 1

        if finding.risk_level == RiskLevel.HIGH:
            high_risk_count += 1
        elif finding.risk_level == RiskLevel.MEDIUM:
            medium_risk_count += 1

        if finding.checksum_valid is True:
            checksum_valid_count += 1
        elif finding.checksum_valid is False:
            checksum_invalid_count += 1
        else:
            checksum_not_applicable_count += 1

    return ScanSummary(
        total_findings=len(findings),
        aadhaar_count=aadhaar_count,
        credit_card_count=credit_card_count,
        email_count=email_count,
        indian_mobile_count=indian_mobile_count,
        high_risk_count=high_risk_count,
        medium_risk_count=medium_risk_count,
        checksum_valid_count=checksum_valid_count,
        checksum_invalid_count=checksum_invalid_count,
        checksum_not_applicable_count=checksum_not_applicable_count,
    )
