"""Unit tests for the Verhoeff checksum validation algorithm."""

import pytest

from pii_sentinel.algorithms.verhoeff import validate_verhoeff


class TestVerhoeffValidCases:
    """Tests for mathematically verified valid Verhoeff numeric strings."""

    @pytest.mark.parametrize(
        "number",
        [
            "0",
            "2363",
            "1428570",
            "758722",
            "0002",
        ],
    )
    def test_valid_verhoeff_numbers(self, number: str) -> None:
        assert validate_verhoeff(number) is True

    def test_leading_zeros_are_preserved(self) -> None:
        # "0002" is valid under Verhoeff, whereas "2" without leading zeros is not.
        assert validate_verhoeff("0002") is True
        assert validate_verhoeff("2") is False
        # Prepending an extra zero changes the permutation indices and invalidates it.
        assert validate_verhoeff("00002") is False

    def test_twelve_digit_permutation_wraparound(self) -> None:
        # Synthetic 12-digit vector exercises permutation indexing beyond position 7
        # (positions 8..11 wrap via position % 8).
        assert validate_verhoeff("123456789010") is True
        assert validate_verhoeff("123456789011") is False


class TestVerhoeffInvalidChecksums:
    """Tests for invalid checksums, single-digit errors, and transpositions."""

    @pytest.mark.parametrize(
        "number",
        [
            "2",
            "2360",
            "2361",
            "2362",
            "2364",
            "1428571",
            "758720",
            "0000",
        ],
    )
    def test_invalid_checksum_numbers(self, number: str) -> None:
        assert validate_verhoeff(number) is False

    @pytest.mark.parametrize(
        ("valid_number", "mutated_index", "replacement_digit"),
        [
            ("2363", 0, "1"),
            ("2363", 1, "4"),
            ("2363", 2, "5"),
            ("2363", 3, "9"),
            ("758722", 0, "8"),
            ("758722", 2, "0"),
            ("758722", 5, "3"),
            ("1428570", 3, "9"),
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
        assert validate_verhoeff(mutated) is False

    @pytest.mark.parametrize(
        "transposed",
        [
            # Adjacent transpositions of "2363"
            "3263",
            "2633",
            # Adjacent transpositions of "1428570"
            "4128570",
            "1248570",
            "1482570",
            "1425870",
            "1428750",
            "1428507",
            # Adjacent transpositions of "758722" (distinct adjacent digits)
            "578722",
            "785722",
            "757822",
            "758272",
        ],
    )
    def test_adjacent_transpositions_detected(self, transposed: str) -> None:
        assert validate_verhoeff(transposed) is False


class TestVerhoeffInputValidation:
    """Tests for strict numeric-string input validation."""

    @pytest.mark.parametrize(
        "invalid_input",
        [
            "",
            " ",
            "2363 ",
            " 2363",
            "23 63",
            "23-63",
            "2363-0",
            "ABC123",
            "236a",
            "+2363",
            "-2363",
            "23.63",
            "²³⁶³",  # Non-ASCII superscript digits must be rejected
            "٠١٢٣",  # Non-ASCII Arabic-Indic digits must be rejected
        ],
    )
    def test_non_numeric_and_empty_strings_rejected(self, invalid_input: str) -> None:
        assert validate_verhoeff(invalid_input) is False

    @pytest.mark.parametrize("bad_type", [None, 2363, 23.63, b"2363", ["2", "3"]])
    def test_non_string_inputs_raise_type_error(self, bad_type: object) -> None:
        with pytest.raises(TypeError):
            validate_verhoeff(bad_type)  # type: ignore[arg-type]
