"""Unified PII scanning engine for PII Sentinel."""

from __future__ import annotations

from collections.abc import Callable

from pii_sentinel.algorithms.luhn import validate_luhn
from pii_sentinel.algorithms.verhoeff import validate_verhoeff
from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.results import ScanFinding
from pii_sentinel.detectors.aadhaar_detector import detect_aadhaar_candidates
from pii_sentinel.detectors.credit_card_detector import detect_credit_card_candidates
from pii_sentinel.detectors.email_detector import detect_email_candidates
from pii_sentinel.detectors.phone_detector import detect_indian_mobile_candidates

_CHECKSUM_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "aadhaar": validate_verhoeff,
    "credit_card": validate_luhn,
}


def _evaluate_checksum(candidate: PIICandidate) -> bool | None:
    """Return checksum result for supported types, or None when not applicable."""
    validator = _CHECKSUM_VALIDATORS.get(candidate.pii_type)
    if validator is None:
        return None
    return validator(candidate.normalized_value)


def scan_text(text: str) -> list[ScanFinding]:
    """Scan ``text`` across all detectors and evaluate applicable checksums.

    Independent detectors may produce overlapping candidates with different
    ``pii_type`` labels (for example, a 12-digit sequence starting with ``91``
    matching both ``"aadhaar"`` and ``"indian_mobile"``). Both findings are
    preserved; only duplicate ``(pii_type, start, end)`` entries are removed.

    Args:
        text: Input text to scan. Not modified.

    Returns:
        Deterministically ordered list of :class:`ScanFinding` objects sorted
        by ``(candidate.start, candidate.end, candidate.pii_type)``.

    Raises:
        TypeError: If ``text`` is not a ``str``.
    """
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")
    if not text:
        return []

    raw_candidates: list[PIICandidate] = [
        *detect_aadhaar_candidates(text),
        *detect_credit_card_candidates(text),
        *detect_email_candidates(text),
        *detect_indian_mobile_candidates(text),
    ]

    seen_keys: set[tuple[str, int, int]] = set()
    findings: list[ScanFinding] = []
    for candidate in raw_candidates:
        key = (candidate.pii_type, candidate.start, candidate.end)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        findings.append(
            ScanFinding(
                candidate=candidate,
                checksum_valid=_evaluate_checksum(candidate),
            )
        )

    findings.sort(
        key=lambda f: (f.candidate.start, f.candidate.end, f.candidate.pii_type)
    )
    return findings
