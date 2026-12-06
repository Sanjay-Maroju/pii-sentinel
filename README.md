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

> **Disclaimer:** Passing a Verhoeff or Luhn checksum only verifies mathematical validity of a digit sequence. It does **not** prove genuine Aadhaar issuance, active payment card status, or identifier ownership. Masking is a display-level privacy technique, not cryptographic anonymization.

## Technology Stack

- Python 3.11+
- Regular Expressions
- Verhoeff & Luhn checksum algorithms
- Pytest
- JSON and CSV
- Streamlit

## Project Structure

```text
pii-sentinel/
├── app.py                      # Streamlit dashboard entry point
├── main.py                     # Minimal status entry point
├── pyproject.toml              # Package metadata, console script, pytest config
├── requirements.txt            # Core dependencies
├── docs/                       # Architecture and verification documentation
├── reports/                    # Default sanitized report output directory (.gitkeep)
├── sample_data/                # Strictly synthetic test samples
├── src/pii_sentinel/
│   ├── algorithms/             # Independent Verhoeff and Luhn validators
│   ├── detectors/              # Aadhaar, credit card, email, and mobile regex detectors
│   ├── core/                   # Models, normalizer, scanner, risk, masking, safe results
│   ├── reporting/              # Summary, JSON/CSV serializers, safe file writers
│   ├── cli.py                  # argparse CLI (python -m pii_sentinel / pii-sentinel)
│   └── dashboard.py            # Pure-Python dashboard helpers
└── tests/                      # Unit, integration, CLI, dashboard, and security tests
```

## Detection vs. Checksum Validation

- **Detection** extracts format-matching candidates from text and normalizes separators/prefixes without rejecting checksum failures.
- **Verhoeff** validates 12-digit Aadhaar-format candidates right-to-left using the dihedral group $D_5$ multiplication, permutation, and inverse tables (detecting all single-digit and adjacent-transposition errors).
- **Luhn (Mod-10)** validates 13–19-digit credit-card-format candidates right-to-left by doubling every second digit from the right.
- Synthetic sample fixtures are provided in `sample_data/synthetic_samples.txt` for safe local testing.

## Current Development Status

- **Phase 1 (Complete):** Checksum algorithms (`validate_verhoeff`, `validate_luhn`) and unit tests.
- **Phase 2 (Complete):** `PIICandidate` model, `normalize_candidate`, and four regex detectors (`aadhaar`, `credit_card`, `email`, `indian_mobile`).
- **Phase 3 (Complete):** Unified scanning engine (`scan_text`, `ScanFinding`) with deterministic ordering and overlap preservation.
- **Phase 4 (Complete):** Risk classification (`classify_risk`, `RiskLevel`), masking utilities, and raw-free `SafeFinding` results.
- **Phase 5 (Complete):** Sanitized summary, JSON/CSV report generation, and hardened `reports/` file writing.
- **Phase 6 (Complete):** `argparse`-based CLI (`python -m pii_sentinel` / `pii-sentinel`).
- **Phase 7 (Complete / In Verification):** Streamlit security dashboard (`app.py` + `pii_sentinel.dashboard`).

## Installation

Create and activate a virtual environment, then install dependencies and the package in editable mode:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

## CLI Usage

```powershell
# Show help and available options
python -m pii_sentinel --help

# Scan from standard input (default terminal summary)
echo "Contact: sunny@example.com" | python -m pii_sentinel

# Scan a UTF-8 input file
python -m pii_sentinel --input-file sample_data/synthetic_samples.txt

# Output sanitized JSON or CSV to stdout
python -m pii_sentinel -i sample_data/synthetic_samples.txt --format json
python -m pii_sentinel -i sample_data/synthetic_samples.txt --format csv

# Save sanitized reports inside reports/ (never overwrites existing files)
python -m pii_sentinel -i sample_data/synthetic_samples.txt --output reports/example.json
python -m pii_sentinel -i sample_data/synthetic_samples.txt --output reports/example.csv
```

### CLI Exit Codes

- `0`: Successful scan (including zero findings).
- `1`: Unexpected application error.
- `2`: Invalid CLI arguments, input file errors, or invalid/existing report output path.

## Streamlit Dashboard

Launch the local Streamlit security dashboard from the activated virtual environment:

```powershell
streamlit run app.py
```

### Dashboard Features & Privacy Behavior

- **Input options:** Paste text into the text area **or** upload a UTF-8 `.txt` file (maximum size: **1 MB** / `1,048,576` bytes; providing both simultaneously is rejected to prevent accidental mixing).
- **Sanitized display:** Shows scan summary metrics, risk/category bar charts, and masked findings only (`SafeFinding`). Raw and normalized identifiers are never displayed.
- **Downloads:** Download sanitized JSON and CSV reports generated by `generate_json_report()` and `generate_csv_report()`.
- **Privacy behavior:** Input is processed locally in memory without persistence, telemetry, or external API calls. Masking is a display-level privacy technique, and checksum validity does not prove genuine issuance or active status.

## Privacy and Security Limitations

- Raw sensitive text is never accepted as a positional CLI argument (use stdin or `--input-file`).
- Terminal output, JSON reports, CSV reports, and error messages never print or log raw or normalized PII values.
- Passing a checksum does not prove genuine issuance or active status; masking is not cryptographic anonymization.

## Running Tests

```powershell
python -m pytest -v
```
