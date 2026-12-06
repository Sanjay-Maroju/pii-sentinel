# PII Sentinel

**Privacy-Focused Personally Identifiable Information Detection and Validation Engine**

## Objectives

PII Sentinel is a modular Python application being built incrementally to:

1. Detect potential PII candidates in text.
2. Validate supported identifier candidates using mathematical checksum algorithms (Verhoeff and Luhn).
3. Classify security risks.
4. Mask sensitive information before output or storage.
5. Generate sanitized JSON and CSV reports.
6. Provide CLI and Streamlit interfaces.

> **Disclaimer:** Passing a Verhoeff or Luhn checksum only verifies mathematical validity of a digit sequence. It does **not** prove genuine Aadhaar issuance, active payment card status, or identifier ownership.

## Technology Stack

- Python 3.11+
- Regular Expressions (future phases)
- Verhoeff & Luhn checksum algorithms
- Pytest
- JSON and CSV (future phases)
- Streamlit (future phases)

## Current Development Status

**Phase 1 (Complete):**
- `src/`-layout Python package (`pii_sentinel`)
- `validate_verhoeff(number: str) -> bool`
- `validate_luhn(number: str) -> bool`
- Unit test suite for both checksum algorithms
- Architecture and project documentation

**Phase 2 (Complete):**
- Standardized `PIICandidate` dataclass (`pii_sentinel.core.models`)
- Deterministic, type-aware `normalize_candidate` (`pii_sentinel.core.normalizer`)
- Independent regex-based detectors (`pii_sentinel.detectors`) for `aadhaar`, `credit_card`, `email`, and `indian_mobile`
- Unit tests for all detectors and the normalizer

**Phase 3 (Complete / In Verification):**
- Unified `scan_text(text: str) -> list[ScanFinding]` scanning engine (`pii_sentinel.core.scanner`)
- Immutable `ScanFinding` result model (`pii_sentinel.core.results`)
- Integration of Verhoeff (for `aadhaar`) and Luhn (for `credit_card`) checksums, deterministic ordering, and overlap preservation
- Integration tests in `tests/test_scanner.py`

Future phases (risk classification, masking, reporting, CLI/Streamlit UI) are not yet implemented.

## Installation

Create and activate a virtual environment, then install dependencies and the package in editable mode:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

## Running Tests

Run individual test modules or the full suite:

```powershell
python -m pytest tests/test_verhoeff.py -v
python -m pytest tests/test_luhn.py -v
python -m pytest -v
```
