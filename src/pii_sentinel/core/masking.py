"""Privacy-preserving masking utilities for PII Sentinel.

Masking is a display-level privacy technique and does not provide
cryptographic protection or formal anonymization.
"""

from __future__ import annotations

from collections.abc import Callable


def _mask_digits_keep_last_four(
    value: str,
    *,
    min_digits: int,
    max_digits: int | None = None,
    allow_leading_plus: bool = False,
    error_label: str,
) -> str:
    """Mask all ASCII digits except the final four while preserving separators."""
    if not isinstance(value, str):
        raise TypeError("Input value must be a string.")
    if not value:
        raise ValueError(f"Invalid {error_label} value for masking.")

    allowed_separators = {" ", "-"}
    digit_count = 0
    for idx, ch in enumerate(value):
        if "0" <= ch <= "9":
            digit_count += 1
        elif ch in allowed_separators:
            continue
        elif allow_leading_plus and idx == 0 and ch == "+":
            continue
        else:
            raise ValueError(f"Invalid {error_label} value for masking.")

    if digit_count < min_digits or (max_digits is not None and digit_count > max_digits):
        raise ValueError(f"Invalid {error_label} value for masking.")

    digits_to_mask = digit_count - 4
    masked_so_far = 0
    out: list[str] = []
    for ch in value:
        if "0" <= ch <= "9":
            if masked_so_far < digits_to_mask:
                out.append("*")
                masked_so_far += 1
            else:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def mask_aadhaar(value: str) -> str:
    """Mask an Aadhaar-format string, keeping only the final four digits visible."""
    return _mask_digits_keep_last_four(
        value,
        min_digits=12,
        max_digits=12,
        error_label="aadhaar",
    )


def mask_credit_card(value: str) -> str:
    """Mask a credit-card-format string, keeping only the final four digits visible."""
    return _mask_digits_keep_last_four(
        value,
        min_digits=13,
        max_digits=19,
        error_label="credit_card",
    )


def mask_indian_mobile(value: str) -> str:
    """Mask an Indian mobile string, keeping only the final four digits visible."""
    return _mask_digits_keep_last_four(
        value,
        min_digits=10,
        max_digits=12,
        allow_leading_plus=True,
        error_label="indian_mobile",
    )


def mask_email(value: str) -> str:
    """Mask an email local part while preserving the domain.

    - 1-character local part -> ``*``
    - 2-character local part -> first character + ``*``
    - 3+ character local part -> first character + ``*`` for remaining characters
    """
    if not isinstance(value, str):
        raise TypeError("Input value must be a string.")
    if not value or any(ch.isspace() for ch in value) or value.count("@") != 1:
        raise ValueError("Invalid email value for masking.")

    local, domain = value.split("@", 1)
    if not local or not domain or "." not in domain:
        raise ValueError("Invalid email value for masking.")

    if len(local) == 1:
        masked_local = "*"
    else:
        masked_local = local[0] + ("*" * (len(local) - 1))

    return f"{masked_local}@{domain}"


_MASKING_DISPATCH: dict[str, Callable[[str], str]] = {
    "aadhaar": mask_aadhaar,
    "credit_card": mask_credit_card,
    "indian_mobile": mask_indian_mobile,
    "email": mask_email,
}


def mask_value(pii_type: str, value: str) -> str:
    """Mask ``value`` according to ``pii_type``.

    Raises:
        TypeError: If ``pii_type`` or ``value`` is not a ``str``.
        ValueError: If ``pii_type`` is unsupported or ``value`` is invalid.
    """
    if not isinstance(pii_type, str) or not isinstance(value, str):
        raise TypeError("pii_type and value must be strings.")

    masker = _MASKING_DISPATCH.get(pii_type)
    if masker is None:
        raise ValueError("Unsupported PII type for masking.")
    return masker(value)
