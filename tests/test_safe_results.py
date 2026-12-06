"""Privacy-focused unit tests for SafeFinding and safe result conversion."""

from dataclasses import fields

import pytest

from pii_sentinel import (
    RiskLevel,
    SafeFinding,
    create_safe_finding,
    create_safe_results,
    scan_text,
)


class TestSafeResults:
    """Tests ensuring SafeFinding excludes raw and normalized PII."""

    def test_safe_finding_schema_excludes_raw_and_embedded_objects(self) -> None:
        field_names = {f.name for f in fields(SafeFinding)}
        assert field_names == {
            "pii_type",
            "masked_value",
            "start",
            "end",
            "checksum_valid",
            "risk_level",
            "risk_reason",
        }
        assert "raw_value" not in field_names
        assert "normalized_value" not in field_names
        assert "candidate" not in field_names
        assert "finding" not in field_names

    def test_create_safe_results_from_unified_scan(self) -> None:
        text = (
            "Aadhaar 1234 5678 9010, card 4532-0151-1283-0366, "
            "mobile +91 98765 43210, email sunny@example.com."
        )
        findings = scan_text(text)
        safe_results = create_safe_results(findings)
        assert len(safe_results) == 4

        by_type = {item.pii_type: item for item in safe_results}

        assert by_type["aadhaar"].masked_value == "**** **** 9010"
        assert by_type["aadhaar"].checksum_valid is True
        assert by_type["aadhaar"].risk_level == RiskLevel.HIGH

        assert by_type["credit_card"].masked_value == "****-****-****-0366"
        assert by_type["credit_card"].checksum_valid is True
        assert by_type["credit_card"].risk_level == RiskLevel.HIGH

        assert by_type["indian_mobile"].masked_value == "+** ***** *3210"
        assert by_type["indian_mobile"].checksum_valid is None
        assert by_type["indian_mobile"].risk_level == RiskLevel.MEDIUM

        assert by_type["email"].masked_value == "s****@example.com"
        assert by_type["email"].checksum_valid is None
        assert by_type["email"].risk_level == RiskLevel.MEDIUM

        # Offsets preserved and raw identifiers absent from repr()
        for original, safe in zip(findings, safe_results, strict=True):
            assert safe.start == original.candidate.start
            assert safe.end == original.candidate.end
            assert original.candidate.raw_value not in repr(safe)
            assert original.candidate.normalized_value not in repr(safe)

    def test_invalid_inputs_raise_type_error(self) -> None:
        with pytest.raises(TypeError):
            create_safe_finding(None)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            create_safe_results("not-a-list")  # type: ignore[arg-type]
