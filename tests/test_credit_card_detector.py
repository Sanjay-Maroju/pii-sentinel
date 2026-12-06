"""Unit tests for the credit-card-format PII candidate detector."""

import pytest

from pii_sentinel.detectors.credit_card_detector import detect_credit_card_candidates


class TestCreditCardDetection:
    """Tests for 13-to-19-digit credit-card-format candidate extraction."""

    @pytest.mark.parametrize(
        ("text", "expected_raw", "expected_norm"),
        [
            # 13-digit contiguous
            ("Card: 1234567890123.", "1234567890123", "1234567890123"),
            # 16-digit contiguous (synthetic Luhn-valid and Luhn-invalid)
            ("Card 4532015112830366 ok", "4532015112830366", "4532015112830366"),
            ("Invalid Luhn 1234567890123456 ok", "1234567890123456", "1234567890123456"),
            # 19-digit contiguous
            ("Long card 1234567890123456789!", "1234567890123456789", "1234567890123456789"),
            # Space-separated and hyphen-separated formats
            ("Spaced 4532 0151 1283 0366 end", "4532 0151 1283 0366", "4532015112830366"),
            ("Hyphen 4532-0151-1283-0366 end", "4532-0151-1283-0366", "4532015112830366"),
            # 15-digit grouped (4-6-5) and leading zeros
            ("Grouped 0000 123456 78901.", "0000 123456 78901", "000012345678901"),
            # 19-digit grouped
            ("Card 1234-5678-9012-3456-789.", "1234-5678-9012-3456-789", "1234567890123456789"),
        ],
    )
    def test_valid_credit_card_formats_and_positions(
        self, text: str, expected_raw: str, expected_norm: str
    ) -> None:
        results = detect_credit_card_candidates(text)
        assert len(results) == 1
        candidate = results[0]
        assert candidate.pii_type == "credit_card"
        assert candidate.raw_value == expected_raw
        assert candidate.normalized_value == expected_norm
        assert text[candidate.start : candidate.end] == candidate.raw_value

    def test_multiple_candidates(self) -> None:
        text = "Cards: 4532 0151 1283 0366 and 1234-5678-9012-3456."
        results = detect_credit_card_candidates(text)
        assert len(results) == 2
        assert [c.normalized_value for c in results] == [
            "4532015112830366",
            "1234567890123456",
        ]
        for c in results:
            assert text[c.start : c.end] == c.raw_value


class TestCreditCardBoundariesAndRejections:
    """Tests ensuring invalid lengths and longer numeric sequences are rejected."""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "No cards here.",
            "12-digit Aadhaar: 123456789012",
            "12-digit grouped: 1234 5678 9012",
            "20-digit contiguous: 12345678901234567890",
            "20-digit grouped: 1234 5678 9012 3456 7890",
            "20-digit hyphenated: 1234-5678-9012-3456-7890",
            "Unicode digits: ٤٥٣٢٠١٥١١٢٨٣٠٣٦٦",
        ],
    )
    def test_invalid_lengths_and_longer_sequences_rejected(self, text: str) -> None:
        assert detect_credit_card_candidates(text) == []

    def test_non_string_input_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            detect_credit_card_candidates(1234567890123456)  # type: ignore[arg-type]
