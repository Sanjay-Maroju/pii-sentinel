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

__version__ = "0.1.0"

__all__ = [
    "RiskLevel",
    "SafeFinding",
    "ScanFinding",
    "__version__",
    "classify_risk",
    "create_safe_finding",
    "create_safe_results",
    "mask_value",
    "scan_text",
    "validate_luhn",
    "validate_verhoeff",
]
