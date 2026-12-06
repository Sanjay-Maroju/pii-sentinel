"""Verhoeff checksum validation algorithm.

This module implements the standard Verhoeff checksum algorithm based on the
dihedral group D5. Passing the Verhoeff checksum indicates mathematical
validity of the digit sequence only; it does not prove genuine identifier
issuance (e.g., Aadhaar issuance), active status, or ownership.
"""

from __future__ import annotations

# Multiplication table (d): Cayley table for the dihedral group D5 (order 10).
# Non-commutative group operation combining the running checksum state `c`
# with the permuted digit `p` via `_MULTIPLICATION_TABLE[c][p]`.
_MULTIPLICATION_TABLE: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Permutation table (p): 8-cycle of permutations applied to each digit based on
# its right-to-left position `i % 8`. Row 0 is the identity permutation for the
# check digit at position 0; rows 1..7 are repeated applications of row 1.
_PERMUTATION_TABLE: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

# Inverse table (inv): Multiplicative inverse of each element in D5 such that
# `_MULTIPLICATION_TABLE[x][_INVERSE_TABLE[x]] == 0`. Used when computing a
# check digit; during validation, the check digit is already included at
# position 0 so the accumulated state must reduce directly to 0.
_INVERSE_TABLE: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def validate_verhoeff(number: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum algorithm.

    Args:
        number: Strict ASCII digit string (e.g., ``"001234567890"``).
            Leading zeros are preserved. Spaces, hyphens, and other
            non-digit characters are rejected.

    Returns:
        ``True`` if ``number`` is a non-empty ASCII digit string with a valid
        Verhoeff checksum, ``False`` otherwise.

    Raises:
        TypeError: If ``number`` is not a ``str``.
    """
    if not isinstance(number, str):
        raise TypeError("Input must be a string.")

    if not number or not all("0" <= ch <= "9" for ch in number):
        return False

    # Process digits from right to left (index 0 is the rightmost check digit).
    # Each digit is permuted according to (position % 8) and combined with the
    # running state `c` using the D5 multiplication table.
    checksum = 0
    for position, ch in enumerate(reversed(number)):
        digit = int(ch)
        permuted = _PERMUTATION_TABLE[position % 8][digit]
        checksum = _MULTIPLICATION_TABLE[checksum][permuted]

    # A valid Verhoeff-protected number always reduces to the identity element 0.
    return checksum == 0
