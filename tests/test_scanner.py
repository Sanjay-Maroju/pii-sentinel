"""Integration tests for the unified PII scanning engine."""

import pytest

from pii_sentinel import ScanFinding, scan_text
from pii_sentinel.core.models import PIICandidate


class TestScannerDetectorAndChecksumIntegration:
    """Tests integrating all four detectors with Verhoeff and Luhn checksums."""

    @pytest.mark.parametrize(
        ("text", "expected_type", "expected_norm", "expected_checksum"),
        [
            # Synthetic 12-digit Verhoeff-valid Aadhaar format
            ("Aadhaar: 1234 5678 9010", "aadhaar", "123456789010", True),
            # Synthetic 12-digit Verhoeff-invalid Aadhaar format (still returned)
            ("Aadhaar: 1234-5678-9012", "aadhaar", "123456789012", False),
            # Synthetic Luhn-valid credit-card format
            ("Card: 4532-0151-1283-0366", "credit_card", "4532015112830366", True),
            # Synthetic Luhn-invalid credit-card format (still returned)
            ("Card: 1234 5678 9012 3456", "credit_card", "1234567890123456", False),
            # Email: checksum not applicable (None)
            ("Email: alice.dev+tag@example.org.", "email", "alice.dev+tag@example.org", None),
            # Indian mobile: checksum not applicable (None)
            ("Mobile: +91 98765 43210.", "indian_mobile", "9876543210", None),
        ],
    )
    def test_single_pii_type_and_checksum_status(
        self,
        text: str,
        expected_type: str,
        expected_norm: str,
        expected_checksum: bool | None,
    ) -> None:
        findings = scan_text(text)
        assert len(findings) == 1
        finding = findings[0]
        assert isinstance(finding, ScanFinding)
        assert finding.candidate.pii_type == expected_type
        assert finding.candidate.normalized_value == expected_norm
        assert finding.checksum_valid is expected_checksum
        assert (
            text[finding.candidate.start : finding.candidate.end]
            == finding.candidate.raw_value
        )

    def test_multiple_pii_types_and_deterministic_ordering(self) -> None:
        text = (
            "User bob_1@example.com has card 4532 0151 1283 0366, "
            "mobile +91-98765-43210, and Aadhaar 1234 5678 9010."
        )
        findings = scan_text(text)
        assert [f.candidate.pii_type for f in findings] == [
            "email",
            "credit_card",
            "indian_mobile",
            "aadhaar",
        ]
        assert [f.checksum_valid for f in findings] == [None, True, None, True]
        starts = [f.candidate.start for f in findings]
        assert starts == sorted(starts)
        for f in findings:
            assert text[f.candidate.start : f.candidate.end] == f.candidate.raw_value


class TestScannerOverlapAndEdgeCases:
    """Tests for overlapping classifications, deduplication, and error handling."""

    def test_overlapping_aadhaar_and_mobile_both_preserved(self) -> None:
        # 12-digit sequence beginning with "91" matches both aadhaar and indian_mobile.
        text = "Identifier: 919876543210."
        findings = scan_text(text)
        assert len(findings) == 2
        # Same (start, end) -> sorted alphabetically by pii_type ("aadhaar" < "indian_mobile").
        assert [f.candidate.pii_type for f in findings] == [
            "aadhaar",
            "indian_mobile",
        ]
        assert findings[0].candidate.normalized_value == "919876543210"
        assert findings[0].checksum_valid in (True, False)
        assert findings[1].candidate.normalized_value == "9876543210"
        assert findings[1].checksum_valid is None
        for f in findings:
            assert text[f.candidate.start : f.candidate.end] == "919876543210"

    def test_deduplicates_identical_type_start_end(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dup = PIICandidate(
            pii_type="email",
            raw_value="a@example.com",
            normalized_value="a@example.com",
            start=0,
            end=13,
        )
        monkeypatch.setattr(
            "pii_sentinel.core.scanner.detect_email_candidates",
            lambda _text: [dup, dup],
        )
        findings = scan_text("a@example.com")
        assert len(findings) == 1
        assert findings[0].candidate == dup
        assert findings[0].checksum_valid is None

    @pytest.mark.parametrize("text", ["", "No PII candidates appear in this text."])
    def test_empty_and_no_pii_inputs_return_empty_list(self, text: str) -> None:
        assert scan_text(text) == []

    @pytest.mark.parametrize("bad_input", [None, 12345, b"text", ["a@example.com"]])
    def test_non_string_input_raises_type_error(self, bad_input: object) -> None:
        with pytest.raises(TypeError):
            scan_text(bad_input)  # type: ignore[arg-type]
