"""PII Sentinel package.

Privacy-focused Personally Identifiable Information detection and validation engine.
"""

from pii_sentinel.algorithms import validate_luhn, validate_verhoeff
from pii_sentinel.core import (
    RiskLevel,
    SafeFinding,
    ScanFinding,
    classify_risk,
    create_safe_finding,
    create_safe_results,
    mask_value,
    scan_text,
)
from pii_sentinel.reporting import (
    ReportMetadata,
    ScanSummary,
    generate_csv_report,
    generate_json_report,
    generate_summary,
    write_csv_report,
    write_json_report,
)

__version__ = "0.1.0"

__all__ = [
    "ReportMetadata",
    "RiskLevel",
    "SafeFinding",
    "ScanFinding",
    "ScanSummary",
    "__version__",
    "classify_risk",
    "create_safe_finding",
    "create_safe_results",
    "generate_csv_report",
    "generate_json_report",
    "generate_summary",
    "mask_value",
    "scan_text",
    "validate_luhn",
    "validate_verhoeff",
    "write_csv_report",
    "write_json_report",
]
