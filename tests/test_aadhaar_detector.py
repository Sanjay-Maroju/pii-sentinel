"""Unit tests for the Aadhaar-format PII candidate detector."""

import pytest

from pii_sentinel.detectors.aadhaar_detector import detect_aadhaar_candidates


class TestAadhaarDetection:
    """Tests for 12-digit Aadhaar-format candidate extraction."""

    @pytest.mark.parametrize(
        ("text", "expected_raw", "expected_norm"),
        [
            ("Aadhaar: 123456789012", "123456789012", "123456789012"),
            ("Aadhaar: 001234567890.", "001234567890", "001234567890"),
            ("ID 1234 5678 9012 verified", "1234 5678 9012", "123456789012"),
            ("ID: 0012-3456-7890.", "0012-3456-7890", "001234567890"),
            # Checksum-invalid 12-digit candidate must still be detected in Phase 2
            ("Synthetic 1111 2222 3333 here", "1111 2222 3333", "111122223333"),
        ],
    )
    def test_valid_aadhaar_formats_and_positions(
        self, text: str, expected_raw: str, expected_norm: str
    ) -> None:
        results = detect_aadhaar_candidates(text)
        assert len(results) == 1
        candidate = results[0]
        assert candidate.pii_type == "aadhaar"
        assert candidate.raw_value == expected_raw
        assert candidate.normalized_value == expected_norm
        assert text[candidate.start : candidate.end] == candidate.raw_value

    def test_multiple_candidates_in_one_sentence(self) -> None:
        text = "First 1234 5678 9012 and second 9876-5432-1098."
        results = detect_aadhaar_candidates(text)
        assert len(results) == 2
        assert [c.normalized_value for c in results] == ["123456789012", "987654321098"]
        for c in results:
            assert text[c.start : c.end] == c.raw_value


class TestAadhaarBoundariesAndRejections:
    """Tests ensuring fragments of longer numbers and invalid lengths are rejected."""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "No numbers here.",
            "Too short: 12345678901",
            "Too short grouped: 1234 5678 901",
            "Too long: 1234567890123",
            "Embedded: abc1234567890123def",
            "16-digit contiguous: 4532015112830366",
            "16-digit spaced card: 4532 0151 1283 0366",
            "16-digit hyphenated card: 4532-0151-1283-0366",
            "Unicode digits: ١٢٣٤٥٦٧٨٩٠١٢",
        ],
    )
    def test_invalid_or_longer_sequences_not_matched(self, text: str) -> None:
        assert detect_aadhaar_candidates(text) == []

    def test_non_string_input_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            detect_aadhaar_candidates(None)  # type: ignore[arg-type]
