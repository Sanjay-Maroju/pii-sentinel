"""Aadhaar-format PII candidate detector.

Performs pattern-based candidate extraction only. Does not perform Verhoeff
checksum validation and does not claim genuine Aadhaar issuance.
"""

from __future__ import annotations

import re

from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.normalizer import normalize_candidate

# Matches exactly 12 ASCII digits either contiguously or in 4-4-4 groups
# separated by ASCII spaces or hyphens. Boundary assertions prevent matching
# 12-digit prefixes/suffixes inside longer contiguous or separated numbers
# (such as 16-digit payment card candidates).
_AADHAAR_PATTERN = re.compile(
    r"(?<![0-9])(?<![0-9][ -])[0-9]{4}(?:[ -]?[0-9]{4}){2}(?![0-9])(?![ -][0-9])"
)


def detect_aadhaar_candidates(text: str) -> list[PIICandidate]:
    """Detect 12-digit Aadhaar-format candidates in ``text``.

    Args:
        text: Input text to scan. Not modified.

    Returns:
        List of :class:`PIICandidate` instances with ``pii_type="aadhaar"``.

    Raises:
        TypeError: If ``text`` is not a ``str``.
    """
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")
    if not text:
        return []

    candidates: list[PIICandidate] = []
    for match in _AADHAAR_PATTERN.finditer(text):
        raw_value = match.group(0)
        candidates.append(
            PIICandidate(
                pii_type="aadhaar",
                raw_value=raw_value,
                normalized_value=normalize_candidate("aadhaar", raw_value),
                start=match.start(),
                end=match.end(),
            )
        )
    return candidates
