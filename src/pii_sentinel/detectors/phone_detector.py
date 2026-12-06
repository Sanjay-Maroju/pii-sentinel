"""Indian mobile-number PII candidate detector.

Performs pattern-based candidate extraction only. Does not verify active
subscriber status or carrier allocation.
"""

from __future__ import annotations

import re

from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.normalizer import normalize_candidate

# Matches 10-digit Indian mobile numbers starting with 6-9, optionally
# preceded by +91, 91, or 0, with optional space/hyphen separators.
# Boundary assertions prevent matching fragments inside longer numeric tokens.
_INDIAN_MOBILE_PATTERN = re.compile(
    r"(?<![0-9+])(?<![0-9][ -])"
    r"(?:\+91[ -]?|91[ -]?|0[ -]?)?"
    r"[6-9][0-9]{4}[ -]?[0-9]{5}"
    r"(?![0-9])(?![ -][0-9])"
)


def detect_indian_mobile_candidates(text: str) -> list[PIICandidate]:
    """Detect Indian mobile-number candidates in ``text``.

    Args:
        text: Input text to scan. Not modified.

    Returns:
        List of :class:`PIICandidate` instances with
        ``pii_type="indian_mobile"``.

    Raises:
        TypeError: If ``text`` is not a ``str``.
    """
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")
    if not text:
        return []

    candidates: list[PIICandidate] = []
    for match in _INDIAN_MOBILE_PATTERN.finditer(text):
        raw_value = match.group(0)
        candidates.append(
            PIICandidate(
                pii_type="indian_mobile",
                raw_value=raw_value,
                normalized_value=normalize_candidate("indian_mobile", raw_value),
                start=match.start(),
                end=match.end(),
            )
        )
    return candidates
