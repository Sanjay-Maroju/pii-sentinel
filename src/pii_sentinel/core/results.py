"""Structured scan result models for PII Sentinel."""

from __future__ import annotations

from dataclasses import dataclass

from pii_sentinel.core.models import PIICandidate


@dataclass(frozen=True)
class ScanFinding:
    """Immutable finding combining a detected candidate with checksum status.

    Attributes:
        candidate: Standardized :class:`PIICandidate` extracted from text.
        checksum_valid: Mathematical checksum outcome: ``True`` if valid,
            ``False`` if invalid, or ``None`` when checksum validation is not
            applicable to ``candidate.pii_type`` (e.g., email or mobile).
            Checksum validity indicates mathematical structure only and never
            proves genuine issuance, active status, or ownership.
    """

    candidate: PIICandidate
    checksum_valid: bool | None
