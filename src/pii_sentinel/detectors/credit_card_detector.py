"""Credit-card-format PII candidate detector.

Performs pattern-based candidate extraction only. Does not perform Luhn
checksum validation and does not claim a candidate is an issued or active card.
"""

from __future__ import annotations

import re

from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.normalizer import normalize_candidate

# Matches contiguous 13-19 ASCII digits or grouped digit sequences (3-6 digit
# leading group followed by 2-4 groups of 1-6 digits separated by space/hyphen),
# with boundary assertions preventing partial matches inside longer numeric
# tokens (contiguous or separated). Final 13-19 digit count is enforced after
# separator removal.
_CREDIT_CARD_PATTERN = re.compile(
    r"(?<![0-9])(?<![0-9][ -])"
    r"(?:[0-9]{13,19}|[0-9]{3,6}(?:[ -][0-9]{1,6}){2,4})"
    r"(?![0-9])(?![ -][0-9])"
)


def detect_credit_card_candidates(text: str) -> list[PIICandidate]:
    """Detect 13-to-19-digit credit-card-format candidates in ``text``.

    Args:
        text: Input text to scan. Not modified.

    Returns:
        List of :class:`PIICandidate` instances with ``pii_type="credit_card"``.

    Raises:
        TypeError: If ``text`` is not a ``str``.
    """
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")
    if not text:
        return []

    candidates: list[PIICandidate] = []
    for match in _CREDIT_CARD_PATTERN.finditer(text):
        raw_value = match.group(0)
        digits_only = raw_value.replace(" ", "").replace("-", "")
        if not (13 <= len(digits_only) <= 19):
            continue
        candidates.append(
            PIICandidate(
                pii_type="credit_card",
                raw_value=raw_value,
                normalized_value=normalize_candidate("credit_card", raw_value),
                start=match.start(),
                end=match.end(),
            )
        )
    return candidates
