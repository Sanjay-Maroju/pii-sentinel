"""Type-aware normalization for detected PII candidates."""

from __future__ import annotations

_SUPPORTED_PII_TYPES: frozenset[str] = frozenset(
    {"aadhaar", "credit_card", "email", "indian_mobile"}
)


def _strip_spaces_and_hyphens(value: str) -> str:
    """Remove ASCII spaces and hyphens while preserving all other characters."""
    return value.replace(" ", "").replace("-", "")


def _is_ascii_digits(value: str) -> bool:
    """Return True if ``value`` is non-empty and consists only of ASCII 0-9."""
    return bool(value) and all("0" <= ch <= "9" for ch in value)


def _normalize_aadhaar(raw_value: str) -> str:
    cleaned = _strip_spaces_and_hyphens(raw_value)
    if len(cleaned) != 12 or not _is_ascii_digits(cleaned):
        raise ValueError("Aadhaar candidate must normalize to exactly 12 ASCII digits.")
    return cleaned


def _normalize_credit_card(raw_value: str) -> str:
    cleaned = _strip_spaces_and_hyphens(raw_value)
    if not (13 <= len(cleaned) <= 19) or not _is_ascii_digits(cleaned):
        raise ValueError("Credit card candidate must normalize to 13-19 ASCII digits.")
    return cleaned


def _normalize_indian_mobile(raw_value: str) -> str:
    cleaned = _strip_spaces_and_hyphens(raw_value)

    if cleaned.startswith("+91"):
        national = cleaned[3:]
    elif cleaned.startswith("91") and len(cleaned) == 12:
        national = cleaned[2:]
    elif cleaned.startswith("0") and len(cleaned) == 11:
        national = cleaned[1:]
    elif len(cleaned) == 10:
        national = cleaned
    else:
        raise ValueError("Invalid Indian mobile candidate format.")

    if len(national) != 10 or not _is_ascii_digits(national) or national[0] not in "6789":
        raise ValueError(
            "Indian mobile candidate must normalize to a 10-digit number starting with 6-9."
        )
    return national


def _normalize_email(raw_value: str) -> str:
    if not raw_value or not raw_value.strip():
        raise ValueError("Email candidate must not be empty or whitespace.")
    return raw_value


def normalize_candidate(pii_type: str, raw_value: str) -> str:
    """Normalize a detected PII candidate according to its type.

    Args:
        pii_type: Canonical PII type label (``"aadhaar"``, ``"credit_card"``,
            ``"indian_mobile"``, or ``"email"``).
        raw_value: Raw matched substring from the input text.

    Returns:
        Normalized string representation (preserving leading zeros for numeric
        identifiers, and preserving original casing/characters for emails).

    Raises:
        TypeError: If ``pii_type`` or ``raw_value`` is not a ``str``.
        ValueError: If ``pii_type`` is unsupported or ``raw_value`` is invalid
            for the given ``pii_type``.
    """
    if not isinstance(pii_type, str) or not isinstance(raw_value, str):
        raise TypeError("pii_type and raw_value must be strings.")

    if pii_type not in _SUPPORTED_PII_TYPES:
        raise ValueError(f"Unsupported PII type: {pii_type!r}")

    if pii_type == "aadhaar":
        return _normalize_aadhaar(raw_value)
    if pii_type == "credit_card":
        return _normalize_credit_card(raw_value)
    if pii_type == "indian_mobile":
        return _normalize_indian_mobile(raw_value)
    return _normalize_email(raw_value)
