"""Unit tests for the PII candidate normalizer."""

import pytest

from pii_sentinel.core.normalizer import normalize_candidate


class TestNormalizerValidCases:
    """Tests for deterministic, type-aware normalization."""

    @pytest.mark.parametrize(
        ("pii_type", "raw_value", "expected"),
        [
            # Aadhaar: spaces, hyphens, leading zeros
            ("aadhaar", "123456789012", "123456789012"),
            ("aadhaar", "1234 5678 9012", "123456789012"),
            ("aadhaar", "1234-5678-9012", "123456789012"),
            ("aadhaar", "0012 3456 7890", "001234567890"),
            # Credit card: spaces, hyphens, leading zeros
            ("credit_card", "4532015112830366", "4532015112830366"),
            ("credit_card", "4532 0151 1283 0366", "4532015112830366"),
            ("credit_card", "4532-0151-1283-0366", "4532015112830366"),
            ("credit_card", "0000-1234-5678-9012", "0000123456789012"),
            # Indian mobile: prefixes and separators
            ("indian_mobile", "9876543210", "9876543210"),
            ("indian_mobile", "98765 43210", "9876543210"),
            ("indian_mobile", "+91 98765 43210", "9876543210"),
            ("indian_mobile", "+91-98765-43210", "9876543210"),
            ("indian_mobile", "91 98765 43210", "9876543210"),
            ("indian_mobile", "919876543210", "9876543210"),
            ("indian_mobile", "09876543210", "9876543210"),
            ("indian_mobile", "0-98765-43210", "9876543210"),
            # 10-digit number starting with "91" must not strip "91"
            ("indian_mobile", "9123456789", "9123456789"),
            # Email: preserved as-is (including case and plus tags)
            ("email", "Alice.User+Tag@Example.COM", "Alice.User+Tag@Example.COM"),
        ],
    )
    def test_normalize_supported_candidates(
        self, pii_type: str, raw_value: str, expected: str
    ) -> None:
        assert normalize_candidate(pii_type, raw_value) == expected


class TestNormalizerErrorHandling:
    """Tests for unsupported types, malformed values, and invalid input types."""

    @pytest.mark.parametrize(
        ("pii_type", "raw_value"),
        [
            ("passport", "A1234567"),
            ("", "123456789012"),
            ("aadhaar", "12345678901"),
            ("aadhaar", "12345678901a"),
            ("credit_card", "123456789012"),
            ("credit_card", "12345678901234567890"),
            ("indian_mobile", "5876543210"),
            ("indian_mobile", "+44 98765 43210"),
            ("email", ""),
            ("email", "   "),
        ],
    )
    def test_invalid_type_or_value_raises_value_error(
        self, pii_type: str, raw_value: str
    ) -> None:
        with pytest.raises(ValueError):
            normalize_candidate(pii_type, raw_value)

    @pytest.mark.parametrize(
        ("pii_type", "raw_value"),
        [
            (None, "123456789012"),
            ("aadhaar", None),
            ("aadhaar", 123456789012),
            (123, "123456789012"),
        ],
    )
    def test_non_string_inputs_raise_type_error(
        self, pii_type: object, raw_value: object
    ) -> None:
        with pytest.raises(TypeError):
            normalize_candidate(pii_type, raw_value)  # type: ignore[arg-type]
