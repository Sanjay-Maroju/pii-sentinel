"""Unit tests for the Luhn checksum validation algorithm."""

import pytest

from pii_sentinel.algorithms.luhn import validate_luhn


class TestLuhnValidCases:
    """Tests for mathematically verified valid Luhn numeric strings."""

    @pytest.mark.parametrize(
        "number",
        [
            "0",
            "00",
            "42",
            "018",
            "79927398713",
            "4532015112830366",
            "0000000000000000",
            "0000000000000042",
        ],
    )
    def test_valid_luhn_numbers(self, number: str) -> None:
        assert validate_luhn(number) is True

    def test_leading_zeros_are_preserved(self) -> None:
        # "018" -> 8 + (1*2) + 0 = 10 (valid); "18" -> 8 + (1*2) = 10 (valid);
        # "0000000000000042" is valid while "0000000000000041" is invalid.
        assert validate_luhn("0000000000000042") is True
        assert validate_luhn("0000000000000041") is False


class TestLuhnInvalidChecksums:
    """Tests for invalid checksums, single-digit errors, and transpositions."""

    @pytest.mark.parametrize(
        "number",
        [
            "1",
            "41",
            "79927398710",
            "79927398711",
            "79927398712",
            "79927398714",
            "4532015112830365",
            "4532015112830367",
        ],
    )
    def test_invalid_checksum_numbers(self, number: str) -> None:
        assert validate_luhn(number) is False

    @pytest.mark.parametrize(
        ("valid_number", "mutated_index", "replacement_digit"),
        [
            ("79927398713", 0, "8"),
            ("79927398713", 4, "1"),
            ("79927398713", 10, "9"),
            ("4532015112830366", 0, "5"),
            ("4532015112830366", 7, "9"),
            ("4532015112830366", 15, "0"),
        ],
    )
    def test_single_digit_modifications_detected(
        self, valid_number: str, mutated_index: int, replacement_digit: str
    ) -> None:
        mutated = (
            valid_number[:mutated_index]
            + replacement_digit
            + valid_number[mutated_index + 1 :]
        )
        assert mutated != valid_number
        assert validate_luhn(mutated) is False

    @pytest.mark.parametrize(
        "transposed",
        [
            # Adjacent transpositions of "79927398713"
            "97927398713",
            "79297398713",
            "79972398713",
            "79923798713",
            "79927938713",
            "79927389713",
            "79927397813",
            "79927398173",
            "79927398731",
            # Adjacent transpositions of "4532015112830366"
            "5432015112830366",
            "4352015112830366",
            "4523015112830366",
        ],
    )
    def test_detected_adjacent_transpositions(self, transposed: str) -> None:
        assert validate_luhn(transposed) is False

    def test_known_luhn_undetected_transposition_09_to_90(self) -> None:
        # Luhn's known mathematical limitation: transposing "09" <-> "90"
        # produces the same weighted sum in both positions.
        assert validate_luhn("091") is True  # 1 + (9*2-9) + 0 = 10
        assert validate_luhn("901") is True  # 1 + (0*2) + 9 = 10


class TestLuhnInputValidation:
    """Tests for strict numeric-string input validation."""

    @pytest.mark.parametrize(
        "invalid_input",
        [
            "",
            " ",
            "4532 0151 1283 0366",
            "4532-0151-1283-0366",
            "4532015112830366 ",
            " 4532015112830366",
            "ABC123",
            "7992739871a",
            "+79927398713",
            "-79927398713",
            "7992739871.3",
            "⁷⁹⁹²⁷³⁹⁸⁷¹³",  # Non-ASCII superscript digits must be rejected
            "٧٩٩٢٧٣٩٨٧١٣",  # Non-ASCII Arabic-Indic digits must be rejected
        ],
    )
    def test_non_numeric_and_empty_strings_rejected(self, invalid_input: str) -> None:
        assert validate_luhn(invalid_input) is False

    @pytest.mark.parametrize("bad_type", [None, 79927398713, 45.32, b"42", ["4", "2"]])
    def test_non_string_inputs_raise_type_error(self, bad_type: object) -> None:
        with pytest.raises(TypeError):
            validate_luhn(bad_type)  # type: ignore[arg-type]
