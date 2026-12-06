"""Unit tests for the Indian mobile-number PII candidate detector."""

import pytest

from pii_sentinel.detectors.phone_detector import detect_indian_mobile_candidates


class TestIndianMobileDetection:
    """Tests for Indian mobile-number candidate extraction."""

    @pytest.mark.parametrize(
        ("text", "expected_raw", "expected_norm"),
        [
            # Starting digits 6, 7, 8, 9
            ("Call 6123456789 now.", "6123456789", "6123456789"),
            ("Call 7123456789 now.", "7123456789", "7123456789"),
            ("Call 8123456789 now.", "8123456789", "8123456789"),
            ("Call 9876543210 now.", "9876543210", "9876543210"),
            # +91 prefix variants
            ("Mobile: +919876543210", "+919876543210", "9876543210"),
            ("Mobile: +91 98765 43210.", "+91 98765 43210", "9876543210"),
            ("Mobile: +91-98765-43210!", "+91-98765-43210", "9876543210"),
            # 91 prefix variants
            ("Mobile: 919876543210", "919876543210", "9876543210"),
            ("Mobile: 91 98765 43210", "91 98765 43210", "9876543210"),
            ("Mobile: 91-98765-43210", "91-98765-43210", "9876543210"),
            # 0 prefix variants
            ("Mobile: 09876543210", "09876543210", "9876543210"),
            ("Mobile: 0 98765 43210", "0 98765 43210", "9876543210"),
            ("Mobile: 0-98765-43210", "0-98765-43210", "9876543210"),
            # Space/hyphen without prefix
            ("Reach at 98765 43210 or...", "98765 43210", "9876543210"),
            ("Reach at 98765-43210.", "98765-43210", "9876543210"),
        ],
    )
    def test_valid_mobile_formats_and_positions(
        self, text: str, expected_raw: str, expected_norm: str
    ) -> None:
        results = detect_indian_mobile_candidates(text)
        assert len(results) == 1
        candidate = results[0]
        assert candidate.pii_type == "indian_mobile"
        assert candidate.raw_value == expected_raw
        assert candidate.normalized_value == expected_norm
        assert text[candidate.start : candidate.end] == candidate.raw_value

    def test_multiple_candidates(self) -> None:
        text = "Primary +91 98765 43210, backup 08123456789."
        results = detect_indian_mobile_candidates(text)
        assert len(results) == 2
        assert [c.normalized_value for c in results] == ["9876543210", "8123456789"]
        for c in results:
            assert text[c.start : c.end] == c.raw_value


class TestIndianMobileBoundariesAndRejections:
    """Tests ensuring invalid starting digits, lengths, and embedded fragments fail."""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "No phone numbers.",
            "Invalid start 0: 0123456789",
            "Invalid start 5: 5987654321",
            "Invalid start with +91: +91 5987654321",
            "Too short: 987654321",
            "Too long: 98765432101",
            "Longer numeric token: 19876543210",
            "Foreign prefix: +44 98765 43210",
            "16-digit card: 9876 5432 1012 3456",
        ],
    )
    def test_invalid_numbers_and_longer_sequences_rejected(self, text: str) -> None:
        assert detect_indian_mobile_candidates(text) == []

    def test_non_string_input_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            detect_indian_mobile_candidates(9876543210)  # type: ignore[arg-type]
