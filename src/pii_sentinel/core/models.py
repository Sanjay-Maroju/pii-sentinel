"""Standardized data models for PII Sentinel."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PIICandidate:
    """Immutable representation of a detected PII candidate.

    Attributes:
        pii_type: Canonical identifier category (e.g., ``"aadhaar"``,
            ``"credit_card"``, ``"email"``, ``"indian_mobile"``).
        raw_value: Exact substring matched in the input text.
        normalized_value: Normalized form prepared for downstream validation.
        start: Zero-based inclusive start offset in the original text.
        end: Zero-based exclusive end offset in the original text.
    """

    pii_type: str
    raw_value: str
    normalized_value: str
    start: int
    end: int
