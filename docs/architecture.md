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
4. **Validation Integration, Risk Classification & Masking Layer** *(Future Phase)*
   Combines detector outputs with Phase 1 checksums, assigns severity/confidence levels, and redacts sensitive identifiers prior to logging or output.
5. **Reporting & Interfaces Layer (`main.py`, JSON/CSV, Streamlit UI)** *(Future Phase)*
   Exports sanitized findings under `reports/` and provides CLI and Streamlit interfaces.

## 2. Phase 2 Architecture

Phase 2 adds two independent layers without modifying Phase 1 algorithms:

- **`pii_sentinel.core.models.PIICandidate`**: Frozen dataclass (`pii_type`, `raw_value`, `normalized_value`, `start`, `end`) using zero-based inclusive `start` and exclusive `end` indices (`text[start:end] == raw_value`).
- **`pii_sentinel.core.normalizer.normalize_candidate(pii_type, raw_value)`**: Deterministic, type-aware normalizer that strips spaces/hyphens for numeric identifiers, preserves leading zeros, canonicalizes Indian mobile prefixes (`+91`, `91`, `0`) to 10-digit national numbers, and preserves email casing/characters.
- **`pii_sentinel.detectors`**:
  - `detect_aadhaar_candidates(text: str) -> list[PIICandidate]`
  - `detect_credit_card_candidates(text: str) -> list[PIICandidate]`
  - `detect_email_candidates(text: str) -> list[PIICandidate]`
  - `detect_indian_mobile_candidates(text: str) -> list[PIICandidate]`

## 3. Regex Design Decisions & Boundary Handling

- **ASCII-only numeric classes (`[0-9]`)**: Avoids accidental matching of non-ASCII Unicode digits.
- **Compound numeric boundaries (`(?<![0-9])(?<![0-9][ -]) ... (?![0-9])(?![ -][0-9])`)**: Prevents matching 12-digit Aadhaar or 10-digit mobile fragments inside longer contiguous or space/hyphen-separated numbers (such as 16-digit payment cards).
- **Email grammar**: Uses a practical, maintainable regex supporting alphanumeric local parts, dots, underscores, hyphens, `%`, and `+` addressing, plus multi-label domains, while excluding trailing punctuation.

## 4. False-Positive & False-Negative Limitations

- **Detection is not validation**: Detectors intentionally return candidates even when Verhoeff or Luhn checksums fail.
- **Aadhaar / Mobile**: Any 12-digit sequence (or 10-digit `[6-9]`-prefixed sequence) matching the format in text—such as an order ID or synthetic reference number—will be returned as a candidate.
- **Credit Card**: Any 13–19-digit sequence matching the grouped/contiguous pattern is returned; non-standard grouping (e.g., 2-digit chunks) is not matched.
- **Email**: Quoted local parts, comments, IP-literal domains, and internationalized Unicode domains are outside the Phase 2 regex scope.

## 5. Separation Between Detection & Validation (Dependency Rules)

- `pii_sentinel.algorithms` has **zero** dependencies on `pii_sentinel.core` or `pii_sentinel.detectors`.
- `pii_sentinel.detectors` depends only on `pii_sentinel.core` (`models` and `normalizer`) and **never** imports `pii_sentinel.algorithms`.
- Future Phase 3+ orchestration/validation modules will consume `PIICandidate.normalized_value` from detectors and pass it to `validate_verhoeff` or `validate_luhn`.
