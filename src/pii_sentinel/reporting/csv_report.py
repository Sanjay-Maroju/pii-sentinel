"""Sanitized CSV report generator and safe file writer."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.models import (
    DEFAULT_REPORTS_DIR,
    validate_safe_findings,
    write_report_safely,
)

CSV_COLUMNS: tuple[str, ...] = (
    "pii_type",
    "masked_value",
    "start",
    "end",
    "checksum_valid",
    "risk_level",
    "risk_reason",
)


def _format_checksum_bool(value: bool | None) -> str:
    """Format checksum status as ``'true'``, ``'false'``, or ``''`` for None."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    return ""


def generate_csv_report(findings: list[SafeFinding]) -> str:
    """Serialize sanitized :class:`SafeFinding` records into a CSV report string.

    Always includes the header row even when ``findings`` is empty.
    Explicitly writes only permitted ``SafeFinding`` fields.
    """
    validate_safe_findings(findings)

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    for finding in findings:
        writer.writerow(
            [
                finding.pii_type,
                finding.masked_value,
                finding.start,
                finding.end,
                _format_checksum_bool(finding.checksum_valid),
                finding.risk_level.value,
                finding.risk_reason,
            ]
        )
    return buffer.getvalue()


def write_csv_report(
    report: str,
    output_path: Path,
    *,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Write a serialized CSV report to ``output_path`` inside ``reports_dir``."""
    return write_report_safely(report, output_path, reports_dir=reports_dir)
