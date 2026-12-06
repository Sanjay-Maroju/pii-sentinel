"""Unit tests for deterministic PII risk classification."""

import pytest

from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.results import ScanFinding
from pii_sentinel.core.risk import RiskLevel, classify_risk, explain_risk


class TestRiskClassification:
    """Tests for application-defined risk policy mapping."""

    @pytest.mark.parametrize(
        ("pii_type", "checksum_valid", "expected_level"),
        [
            ("aadhaar", True, RiskLevel.HIGH),
            ("aadhaar", False, RiskLevel.HIGH),
            ("credit_card", True, RiskLevel.HIGH),
            ("credit_card", False, RiskLevel.HIGH),
            ("indian_mobile", None, RiskLevel.MEDIUM),
            ("email", None, RiskLevel.MEDIUM),
        ],
    )
    def test_risk_levels_independent_of_checksum_validity(
        self, pii_type: str, checksum_valid: bool | None, expected_level: RiskLevel
    ) -> None:
        finding = ScanFinding(
            candidate=PIICandidate(
                pii_type=pii_type,
                raw_value="synthetic",
                normalized_value="synthetic",
                start=0,
                end=9,
            ),
            checksum_valid=checksum_valid,
        )
        assert classify_risk(finding) == expected_level
        level, reason = explain_risk(finding)
        assert level == expected_level
        assert isinstance(reason, str) and len(reason) > 0

    def test_unsupported_pii_type_raises_value_error(self) -> None:
        finding = ScanFinding(
            candidate=PIICandidate(
                pii_type="passport",
                raw_value="A1234567",
                normalized_value="A1234567",
                start=0,
                end=8,
            ),
            checksum_valid=None,
        )
        with pytest.raises(ValueError):
            classify_risk(finding)

    @pytest.mark.parametrize("bad_finding", [None, "aadhaar", 123])
    def test_non_scan_finding_raises_type_error(self, bad_finding: object) -> None:
        with pytest.raises(TypeError):
            classify_risk(bad_finding)  # type: ignore[arg-type]
