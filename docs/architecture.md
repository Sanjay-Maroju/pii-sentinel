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
5. **Risk Classification & Privacy Masking Layer (`pii_sentinel.core.risk`, `pii_sentinel.core.masking`, `pii_sentinel.core.safe_results`)** *(Phase 4 — Implemented)*
   Assigns application-defined risk levels, masks sensitive identifiers, and produces raw-free `SafeFinding` records.
6. **Reporting & Interfaces Layer (`main.py`, JSON/CSV, Streamlit UI)** *(Future Phase)*
   Exports sanitized findings under `reports/` and provides CLI and Streamlit interfaces.

## 2. Phase 4 Risk Classification Policy

`classify_risk(finding: ScanFinding) -> RiskLevel` maps each PII category deterministically:

- `aadhaar` → `RiskLevel.HIGH`
- `credit_card` → `RiskLevel.HIGH`
- `indian_mobile` → `RiskLevel.MEDIUM`
- `email` → `RiskLevel.MEDIUM`

**Checksum Independence:** Checksum failure (`checksum_valid=False`) never lowers privacy risk, because a failed checksum does not prove that the candidate contains no sensitive data. These levels represent application-defined policies, not regulatory certifications.

## 3. Masking Policy & Masking vs. Anonymization

- **Aadhaar / Credit Card / Indian Mobile:** Masks all ASCII digits except the final four using `*`, preserving separators (`" "`, `"-"`, and leading `+` on international mobile prefixes) without integer conversion.
- **Email:** Preserves the domain; masks the local part (`1` char → `*`, `2+` chars → first character + `*` for remaining characters).
- **Masking vs. Anonymization:** Masking is a display-level privacy technique to reduce accidental exposure in UIs, logs, and reports. It does **not** provide cryptographic protection or formal anonymization.

## 4. SafeFinding Model

`SafeFinding` (`pii_sentinel.core.safe_results`) is an immutable dataclass containing `pii_type`, `masked_value`, `start`, `end`, `checksum_valid`, `risk_level`, and `risk_reason`. It intentionally excludes `raw_value`, `normalized_value`, `PIICandidate`, and `ScanFinding` so raw identifiers cannot leak through attributes, `repr()`, or downstream serialization.

## 5. Dependency Rules

- `pii_sentinel.algorithms` has **zero** internal dependencies.
- `pii_sentinel.detectors` depends only on `pii_sentinel.core.models` and `pii_sentinel.core.normalizer`.
- `pii_sentinel.core.scanner` integrates `pii_sentinel.detectors`, `pii_sentinel.algorithms`, and `pii_sentinel.core.results`.
- `pii_sentinel.core.safe_results` integrates `pii_sentinel.core.risk` and `pii_sentinel.core.masking` over `ScanFinding`.
