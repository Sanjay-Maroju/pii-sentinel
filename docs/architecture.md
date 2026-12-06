# PII Sentinel — Architecture

## 1. Overall Project Architecture

PII Sentinel is a modular, privacy-focused Python application designed to detect, validate, classify, mask, and report Personally Identifiable Information (PII) candidates in text.

System layers (implemented incrementally across phases):

1. **Algorithms Layer (`pii_sentinel.algorithms`)** *(Phase 1 — Implemented)*
   Pure, stateless checksum validation functions (Verhoeff, Luhn) operating on strict ASCII digit strings.
2. **Core Models & Normalization Layer (`pii_sentinel.core`)** *(Phase 2 — Implemented)*
   Standardized `PIICandidate` dataclass and deterministic, type-aware `normalize_candidate` utility.
3. **Detection Layer (`pii_sentinel.detectors`)** *(Phase 2 — Implemented)*
   Independent regex-based candidate extractors for Aadhaar, credit card, email, and Indian mobile formats.
4. **Unified Scanning Engine (`pii_sentinel.core.scanner`, `pii_sentinel.core.results`)** *(Phase 3 — Implemented)*
   Integrates all four detectors with Phase 1 checksums to produce deterministically ordered `ScanFinding` records.
5. **Risk Classification & Masking Layer** *(Future Phase)*
   Assigns severity/confidence levels and redacts sensitive identifiers prior to logging or output.
6. **Reporting & Interfaces Layer (`main.py`, JSON/CSV, Streamlit UI)** *(Future Phase)*
   Exports sanitized findings under `reports/` and provides CLI and Streamlit interfaces.

## 2. Phase 3 Unified Scanning Architecture

- **`ScanFinding` (`pii_sentinel.core.results`)**: Frozen dataclass pairing `candidate: PIICandidate` with `checksum_valid: bool | None`.
  - `aadhaar`: `True` or `False` via `validate_verhoeff(candidate.normalized_value)`
  - `credit_card`: `True` or `False` via `validate_luhn(candidate.normalized_value)`
  - `email` and `indian_mobile`: `None` (checksum validation not applicable)
- **`scan_text(text: str) -> list[ScanFinding]` (`pii_sentinel.core.scanner`)**:
  1. Validates `isinstance(text, str)` (raises `TypeError` otherwise).
  2. Invokes all four Phase 2 detectors.
  3. Deduplicates identical `(pii_type, start, end)` entries.
  4. Evaluates applicable Phase 1 checksums without suppressing checksum-invalid detections.
  5. Sorts findings deterministically by `(candidate.start, candidate.end, candidate.pii_type)`.

## 3. Overlap Handling & Checksum Limitations

- **Overlapping classifications:** Independent detectors may match the same span under different `pii_type` labels (e.g., a 12-digit number starting with `91` such as `919876543210` matches both `aadhaar` and `indian_mobile`). `scan_text` preserves both findings and orders them deterministically rather than discarding either match.
- **Checksum limitations:** Passing Verhoeff or Luhn verifies mathematical structure only; it never proves genuine Aadhaar issuance, active payment card status, or ownership.

## 4. Dependency Rules

- `pii_sentinel.algorithms` has **zero** internal dependencies.
- `pii_sentinel.detectors` depends only on `pii_sentinel.core.models` and `pii_sentinel.core.normalizer` (never `pii_sentinel.algorithms`).
- `pii_sentinel.core.scanner` is the integration point that depends on `pii_sentinel.detectors`, `pii_sentinel.algorithms`, and `pii_sentinel.core.results`.
