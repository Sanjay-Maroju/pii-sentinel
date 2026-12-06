"""Sanitized JSON report generator and safe file writer."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.models import (
    DEFAULT_REPORTS_DIR,
    ReportMetadata,
    validate_safe_findings,
    write_report_safely,
)
from pii_sentinel.reporting.summary import generate_summary


def _resolve_utc_timestamp(generated_at: datetime | None) -> str:
    """Return an ISO-8601 UTC timestamp string from an optional aware datetime."""
    if generated_at is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(generated_at, datetime):
        raise TypeError("generated_at must be a datetime instance or None.")
    if generated_at.tzinfo is None or generated_at.utcoffset() is None:
        raise ValueError("generated_at must be a timezone-aware datetime.")
    return generated_at.astimezone(timezone.utc).isoformat()


def generate_json_report(
    findings: list[SafeFinding],
    *,
    generated_at: datetime | None = None,
) -> str:
    """Serialize sanitized :class:`SafeFinding` records into a JSON report string.

    Explicitly constructs the output schema from permitted fields only; never
    exports ``raw_value``, ``normalized_value``, or original scanned text.
    """
    validate_safe_findings(findings)
    timestamp_iso = _resolve_utc_timestamp(generated_at)
    metadata = ReportMetadata(generated_at=timestamp_iso)
    summary = generate_summary(findings)

    payload = {
        "report_metadata": {
            "application": metadata.application,
            "report_version": metadata.report_version,
            "generated_at": metadata.generated_at,
        },
        "summary": {
            "total_findings": summary.total_findings,
            "aadhaar_count": summary.aadhaar_count,
            "credit_card_count": summary.credit_card_count,
            "email_count": summary.email_count,
            "indian_mobile_count": summary.indian_mobile_count,
            "high_risk_count": summary.high_risk_count,
            "medium_risk_count": summary.medium_risk_count,
            "checksum_valid_count": summary.checksum_valid_count,
            "checksum_invalid_count": summary.checksum_invalid_count,
            "checksum_not_applicable_count": summary.checksum_not_applicable_count,
        },
        "findings": [
            {
                "pii_type": finding.pii_type,
                "masked_value": finding.masked_value,
                "start": finding.start,
                "end": finding.end,
                "checksum_valid": finding.checksum_valid,
                "risk_level": finding.risk_level.value,
                "risk_reason": finding.risk_reason,
            }
            for finding in findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def write_json_report(
    report: str,
    output_path: Path,
    *,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Write a serialized JSON report to ``output_path`` inside ``reports_dir``."""
    return write_report_safely(report, output_path, reports_dir=reports_dir)
