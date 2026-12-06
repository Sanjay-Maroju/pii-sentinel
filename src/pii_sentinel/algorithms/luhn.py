"""Luhn (Mod-10) checksum validation algorithm.

This module implements the standard Luhn checksum algorithm. Passing the Luhn
checksum indicates mathematical validity of the digit sequence only; it does
not prove that a payment card or identifier is issued, active, or genuine.
"""

from __future__ import annotations


def validate_luhn(number: str) -> bool:
    """Validate a numeric string using the Luhn checksum algorithm.

    Args:
        number: Strict ASCII digit string (e.g., ``"0000000000000000"``).
            Leading zeros are preserved. Spaces, hyphens, and other
            non-digit characters are rejected.

    Returns:
        ``True`` if ``number`` is a non-empty ASCII digit string whose Luhn
        sum is divisible by 10, ``False`` otherwise.

    Raises:
        TypeError: If ``number`` is not a ``str``.
    """
    if not isinstance(number, str):
        raise TypeError("Input must be a string.")

    if not number or not all("0" <= ch <= "9" for ch in number):
        return False

    # Process digits from right to left. The rightmost digit (index 0) is the
    # check digit and is kept as-is; every second digit moving left (odd index)
    # is doubled, subtracting 9 if the doubled value exceeds 9.
    total = 0
    for position, ch in enumerate(reversed(number)):
        digit = int(ch)
        if position % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit

    return total % 10 == 0
