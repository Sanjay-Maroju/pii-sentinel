"""Unit tests for sanitized scan summary statistics."""

import pytest

from pii_sentinel.core.risk import RiskLevel
from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.models import ScanSummary
from pii_sentinel.reporting.summary import generate_summary


def _make_safe(
    pii_type: str,
    masked_value: str,
    checksum_valid: bool | None,
    risk_level: RiskLevel,
) -> SafeFinding:
    return SafeFinding(
        pii_type=pii_type,
        masked_value=masked_value,
        start=0,
        end=len(masked_value),
        checksum_valid=checksum_valid,
        risk_level=risk_level,
        risk_reason="Synthetic test reason.",
    )


class TestGenerateSummary:
    """Tests for generate_summary counts and immutability."""

    def test_empty_findings_returns_zero_counts(self) -> None:
        summary = generate_summary([])
        assert summary == ScanSummary(
            total_findings=0,
            aadhaar_count=0,
            credit_card_count=0,
            email_count=0,
            indian_mobile_count=0,
            high_risk_count=0,
            medium_risk_count=0,
            checksum_valid_count=0,
            checksum_invalid_count=0,
            checksum_not_applicable_count=0,
        )

    def test_single_finding_counts(self) -> None:
        finding = _make_safe("aadhaar", "********9010", True, RiskLevel.HIGH)
        summary = generate_summary([finding])
        assert summary.total_findings == 1
        assert summary.aadhaar_count == 1
        assert summary.high_risk_count == 1
        assert summary.checksum_valid_count == 1
        assert summary.checksum_invalid_count == 0
        assert summary.checksum_not_applicable_count == 0

    def test_mixed_findings_counts(self) -> None:
        findings = [
            _make_safe("aadhaar", "********9010", True, RiskLevel.HIGH),
            _make_safe("aadhaar", "********9012", False, RiskLevel.HIGH),
            _make_safe("credit_card", "************0366", True, RiskLevel.HIGH),
            _make_safe("email", "s****@example.com", None, RiskLevel.MEDIUM),
            _make_safe("indian_mobile", "******3210", None, RiskLevel.MEDIUM),
        ]
        summary = generate_summary(findings)
        assert summary == ScanSummary(
            total_findings=5,
            aadhaar_count=2,
            credit_card_count=1,
            email_count=1,
            indian_mobile_count=1,
            high_risk_count=3,
            medium_risk_count=2,
            checksum_valid_count=2,
            checksum_invalid_count=1,
            checksum_not_applicable_count=2,
        )

    @pytest.mark.parametrize("bad_input", [None, "not-a-list", 123, [None]])
    def test_invalid_inputs_raise_type_error(self, bad_input: object) -> None:
        with pytest.raises(TypeError):
            generate_summary(bad_input)  # type: ignore[arg-type]
