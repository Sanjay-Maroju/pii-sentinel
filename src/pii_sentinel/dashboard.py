"""Reusable, UI-agnostic helper functions for the PII Sentinel Streamlit dashboard.

This module intentionally avoids importing ``streamlit`` so the core package
and CLI remain independent of Streamlit. All scanning, risk classification,
masking, and reporting delegate directly to existing PII Sentinel APIs.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pii_sentinel.core.safe_results import SafeFinding, create_safe_results
from pii_sentinel.core.scanner import scan_text
from pii_sentinel.reporting.csv_report import generate_csv_report
from pii_sentinel.reporting.json_report import generate_json_report
from pii_sentinel.reporting.models import ScanSummary
from pii_sentinel.reporting.summary import generate_summary

MAX_UPLOAD_BYTES = 1_048_576  # 1 MB upload size limit


class DashboardInputError(Exception):
    """Raised when dashboard input text or uploaded files fail validation."""


@dataclass(frozen=True)
class DashboardScanResult:
    """Sanitized scan bundle for dashboard rendering and report downloads.

    Contains only ``SafeFinding`` records, aggregate ``ScanSummary`` counts,
    and sanitized JSON/CSV report strings—never raw input text or raw PII.
    """

    safe_findings: list[SafeFinding]
    summary: ScanSummary
    json_report: str
    csv_report: str


def decode_uploaded_txt(
    filename: str,
    payload: bytes,
    *,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> str:
    """Validate and decode an uploaded ``.txt`` file as UTF-8.

    Raises:
        TypeError: If ``filename`` is not ``str`` or ``payload`` is not ``bytes``.
        DashboardInputError: If the extension is not ``.txt``, size exceeds
            ``max_bytes``, payload is empty, or bytes are not valid UTF-8.
    """
    if not isinstance(filename, str) or not isinstance(payload, (bytes, bytearray)):
        raise TypeError("filename must be a str and payload must be bytes.")

    if Path(filename).suffix.lower() != ".txt":
        raise DashboardInputError("Unsupported file type. Please upload a .txt file.")

    if len(payload) > max_bytes:
        raise DashboardInputError(
            f"Uploaded file exceeds the {max_bytes // 1024} KB ({max_bytes} bytes) limit."
        )

    if len(payload) == 0:
        raise DashboardInputError("Uploaded file is empty.")

    try:
        text = bytes(payload).decode("utf-8")
    except UnicodeDecodeError:
        raise DashboardInputError("Uploaded file is not valid UTF-8.") from None

    if not text.strip():
        raise DashboardInputError("Uploaded file contains no scannable text.")
    return text


def select_scan_input(text_input: str, uploaded_text: str | None) -> str:
    """Select either pasted text or uploaded text without combining them.

    Raises:
        TypeError: If ``text_input`` is not a ``str`` or ``uploaded_text`` is
            neither ``str`` nor ``None``.
        DashboardInputError: If both inputs are provided or neither is non-empty.
    """
    if not isinstance(text_input, str):
        raise TypeError("text_input must be a string.")
    if uploaded_text is not None and not isinstance(uploaded_text, str):
        raise TypeError("uploaded_text must be a string or None.")

    has_text = bool(text_input.strip())
    has_upload = uploaded_text is not None

    if has_text and has_upload:
        raise DashboardInputError(
            "Provide either pasted text or an uploaded .txt file, not both."
        )
    if has_upload:
        if not uploaded_text.strip():  # type: ignore[union-attr]
            raise DashboardInputError("Uploaded file contains no scannable text.")
        return uploaded_text  # type: ignore[return-value]
    if not has_text:
        raise DashboardInputError("Please enter text or upload a .txt file to scan.")
    return text_input


def format_checksum_status(checksum_valid: bool | None) -> str:
    """Return a clear checksum status label without implying authenticity."""
    if checksum_valid is True:
        return "Valid (mathematical only)"
    if checksum_valid is False:
        return "Invalid"
    return "Not Applicable"


def run_dashboard_scan(text: str) -> DashboardScanResult:
    """Execute the full sanitized PII Sentinel pipeline on ``text``."""
    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")

    scan_findings = scan_text(text)
    safe_findings = create_safe_results(scan_findings)
    summary = generate_summary(safe_findings)
    json_report = generate_json_report(safe_findings)
    csv_report = generate_csv_report(safe_findings)

    return DashboardScanResult(
        safe_findings=safe_findings,
        summary=summary,
        json_report=json_report,
        csv_report=csv_report,
    )


def build_display_rows(safe_findings: list[SafeFinding]) -> list[dict[str, str | int]]:
    """Build display-safe table rows from :class:`SafeFinding` instances."""
    return [
        {
            "PII Type": finding.pii_type,
            "Masked Value": finding.masked_value,
            "Start": finding.start,
            "End": finding.end,
            "Checksum Status": format_checksum_status(finding.checksum_valid),
            "Risk Level": finding.risk_level.value,
            "Risk Explanation": finding.risk_reason,
        }
        for finding in safe_findings
    ]


def build_chart_counts(summary: ScanSummary) -> tuple[dict[str, int], dict[str, int]]:
    """Return ``(risk_counts, type_counts)`` dictionaries for dashboard charts."""
    risk_counts = {
        "HIGH": summary.high_risk_count,
        "MEDIUM": summary.medium_risk_count,
    }
    type_counts = {
        "aadhaar": summary.aadhaar_count,
        "credit_card": summary.credit_card_count,
        "email": summary.email_count,
        "indian_mobile": summary.indian_mobile_count,
    }
    return risk_counts, type_counts
