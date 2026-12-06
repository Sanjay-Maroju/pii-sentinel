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
6. **Sanitized Reporting Layer (`pii_sentinel.reporting`)** *(Phase 5 — Implemented)*
   Generates summary statistics (`ScanSummary`), JSON reports, and CSV reports exclusively from `SafeFinding` objects, with bounded UTF-8 file writing under `reports/`.
7. **Command-Line Interface Layer (`pii_sentinel.cli`, `pii_sentinel.__main__`)** *(Phase 6 — Implemented)*
   Provides an `argparse` CLI (`python -m pii_sentinel` / `pii-sentinel`) over the core and reporting pipelines without duplicating detection, validation, masking, or serialization logic.
8. **Streamlit Dashboard Layer (`app.py`, `pii_sentinel.dashboard`)** *(Phase 7 — Implemented)*
   Provides an interactive web UI over the core and reporting engines. `pii_sentinel.dashboard` remains pure Python so the core package and CLI stay independent of Streamlit.

## 2. Phase 7 Dashboard Execution Flow

```text
User Input (Text Area or UTF-8 .txt Upload <= 1 MB)
  → Streamlit UI (app.py) / Helpers (pii_sentinel.dashboard)
    → scan_text()
      → create_safe_results()
        → Summary & Charts + Masked Findings + JSON/CSV Download
```

## 2. Phase 6 CLI Execution Flow

```text
Input (stdin or UTF-8 --input-file)
  → CLI (pii_sentinel.cli)
    → Unified Scanner (scan_text)
      → Safe Results (create_safe_results)
        → Terminal Summary / JSON / CSV Output (stdout or reports/)
```

The CLI is strictly an interface layer: it does not implement regex detection, checksum validation, masking, or custom JSON/CSV serialization independently. Raw sensitive text is never accepted as a positional CLI argument, and all output passes through `SafeFinding` before presentation or file writing.

## 2. Phase 5 Reporting Architecture & SafeFinding-Only Boundary

- **Strict Input Boundary (`validate_safe_findings`)**: Every reporting function (`generate_summary`, `generate_json_report`, `generate_csv_report`) accepts `list[SafeFinding]` only and raises `TypeError` if passed raw `ScanFinding` or `PIICandidate` objects.
- **Explicit Field Serialization**: JSON and CSV generators construct output explicitly from the 7 permitted `SafeFinding` fields (`pii_type`, `masked_value`, `start`, `end`, `checksum_valid`, `risk_level`, `risk_reason`) without unrestricted `asdict()` serialization.
- **Summary Statistics (`ScanSummary`)**: Deterministic counts across `total_findings`, per-type counts (`aadhaar_count`, `credit_card_count`, `email_count`, `indian_mobile_count`), risk counts (`high_risk_count`, `medium_risk_count`), and checksum counts (`checksum_valid_count`, `checksum_invalid_count`, `checksum_not_applicable_count`).
- **JSON Schema**: Contains `report_metadata` (`application`, `report_version`, timezone-aware ISO-8601 UTC `generated_at`), `summary`, and `findings`.
- **CSV Columns**: `pii_type,masked_value,start,end,checksum_valid,risk_level,risk_reason` with lowercase `"true"` / `"false"` / `""` (empty) for `checksum_valid`.
- **Safe File Writing**: `write_json_report` and `write_csv_report` enforce path containment within `reports/` (default), UTF-8 encoding, and exclusive file creation (`open("x")`) to prevent overwriting existing reports (`FileExistsError`).

## 3. SafeFinding Trust Boundary & Privacy Guarantees

- **Supported Pipeline**: `scan_text()` → `create_safe_results()` → JSON/CSV reporting.
- **Sanitized Reporting Input Model**: `SafeFinding` is the required input model for `pii_sentinel.reporting`. Callers must construct `SafeFinding` instances through `create_safe_finding()` or `create_safe_results()`.
- **Internal Trust-Boundary Assumption**: Python dataclass type validation (`isinstance(item, SafeFinding)`) enforces schema type only; it cannot cryptographically or structurally prove that a manually constructed `SafeFinding` contains masked data. This is an internal trust-boundary assumption, not a cryptographic guarantee.
- **Explicit Allowlist Serialization**: JSON and CSV generators explicitly serialize only the 7 permitted `SafeFinding` fields without unrestricted `asdict()`.
- Original scanned text, `raw_value`, and `normalized_value` are never accepted or serialized by `pii_sentinel.reporting`.
- Reporting functions remain independent of CLI and Streamlit UI layers.
- Masking reduces display exposure in reports but is not cryptographic anonymization.

## 4. Dependency Rules

- `pii_sentinel.algorithms` has **zero** internal dependencies.
- `pii_sentinel.detectors` depends only on `pii_sentinel.core.models` and `pii_sentinel.core.normalizer`.
- `pii_sentinel.core.scanner` integrates `pii_sentinel.detectors`, `pii_sentinel.algorithms`, and `pii_sentinel.core.results`.
- `pii_sentinel.core.safe_results` integrates `pii_sentinel.core.risk` and `pii_sentinel.core.masking` over `ScanFinding`.
- `pii_sentinel.reporting` depends only on `pii_sentinel.core.safe_results` and `pii_sentinel.core.risk`.
