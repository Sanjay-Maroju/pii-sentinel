"""Email-address PII candidate detector.

Uses a practical, maintainable regular expression rather than the full RFC
5322 grammar. Limitations:
- Supports ASCII alphanumeric local parts with dots, underscores, hyphens,
  percent signs, and plus addressing (no quoted local parts or comments).
- Requires at least one dot in the domain and an ASCII alphabetic TLD of
  length >= 2 (no IP-literal domains or internationalized Unicode domains).
"""

from __future__ import annotations

import re

from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.normalizer import normalize_candidate

_EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*"
    r"@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,}"
    r"(?!(?:\.[A-Za-z0-9])|[A-Za-z0-9_%+-])"
)


def detect_email_candidates(text: str) -> list[PIICandidate]:
    """Detect common email-address candidates in ``text``.

    Args:
        text: Input text to scan. Not modified.

    Returns:
        List of :class:`PIICandidate` instances with ``pii_type="email"``.

    Raises:
        TypeError: If ``text`` is not a ``str``.
    """
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")
    if not text:
        return []

    candidates: list[PIICandidate] = []
    for match in _EMAIL_PATTERN.finditer(text):
        raw_value = match.group(0)
        candidates.append(
            PIICandidate(
                pii_type="email",
                raw_value=raw_value,
                normalized_value=normalize_candidate("email", raw_value),
                start=match.start(),
                end=match.end(),
            )
        )
    return candidates
