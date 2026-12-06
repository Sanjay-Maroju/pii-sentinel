"""Unit tests for privacy-preserving identifier masking."""

import pytest

from pii_sentinel.core.masking import (
    mask_aadhaar,
    mask_credit_card,
    mask_email,
    mask_indian_mobile,
    mask_value,
)


class TestNumericMasking:
    """Tests for Aadhaar, credit card, and Indian mobile masking."""

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("123456789010", "********9010"),
            ("001234567890", "********7890"),
            ("1234 5678 9010", "**** **** 9010"),
            ("0012-3456-7890", "****-****-7890"),
        ],
    )
    def test_mask_aadhaar(self, raw_value: str, expected: str) -> None:
        assert mask_aadhaar(raw_value) == expected
        assert mask_value("aadhaar", raw_value) == expected

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("4532015112830366", "************0366"),
            ("000012345678901", "***********8901"),
            ("4532 0151 1283 0366", "**** **** **** 0366"),
            ("4532-0151-1283-0366", "****-****-****-0366"),
            ("1234-5678-9012-3456-789", "****-****-****-***6-789"),
        ],
    )
    def test_mask_credit_card(self, raw_value: str, expected: str) -> None:
        assert mask_credit_card(raw_value) == expected
        assert mask_value("credit_card", raw_value) == expected

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("9876543210", "******3210"),
            ("98765-43210", "*****-*3210"),
            ("98765 43210", "***** *3210"),
            ("09876543210", "*******3210"),
            ("919876543210", "********3210"),
            ("+91 98765 43210", "+** ***** *3210"),
            ("+91-98765-43210", "+**-*****-*3210"),
        ],
    )
    def test_mask_indian_mobile(self, raw_value: str, expected: str) -> None:
        masked = mask_indian_mobile(raw_value)
        assert masked == expected
        assert mask_value("indian_mobile", raw_value) == expected
        # Country prefix must not expose the first 6 digits of the national number
        assert "98765" not in masked


class TestEmailMasking:
    """Tests for email local-part masking and domain preservation."""

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("sunny@example.com", "s****@example.com"),
            ("a@example.com", "*@example.com"),
            ("ab@example.com", "a*@example.com"),
            ("alice+tag@sub.example.org", "a********@sub.example.org"),
        ],
    )
    def test_mask_email(self, raw_value: str, expected: str) -> None:
        assert mask_email(raw_value) == expected
        assert mask_value("email", raw_value) == expected


class TestMaskingErrorHandling:
    """Tests for invalid inputs, malformed values, and type checks."""

    @pytest.mark.parametrize(
        ("pii_type", "bad_value"),
        [
            ("aadhaar", ""),
            ("aadhaar", "12345"),
            ("aadhaar", "12345678901a"),
            ("credit_card", ""),
            ("credit_card", "123456789012"),
            ("indian_mobile", ""),
            ("indian_mobile", "123456789"),
            ("email", ""),
            ("email", "not-an-email"),
            ("email", "@example.com"),
            ("email", "user@localhost"),
            ("email", "user name@example.com"),
            ("passport", "A1234567"),
        ],
    )
    def test_malformed_or_unsupported_values_raise_value_error(
        self, pii_type: str, bad_value: str
    ) -> None:
        with pytest.raises(ValueError):
            mask_value(pii_type, bad_value)

    @pytest.mark.parametrize("bad_input", [None, 123456789012, b"123456789012"])
    def test_non_string_input_raises_type_error(self, bad_input: object) -> None:
        with pytest.raises(TypeError):
            mask_aadhaar(bad_input)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            mask_credit_card(bad_input)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            mask_indian_mobile(bad_input)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            mask_email(bad_input)  # type: ignore[arg-type]
