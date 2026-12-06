"""Unit tests for sanitized CSV report generation and safe file writing."""

import csv
import io
from pathlib import Path

import pytest

from pii_sentinel.core.risk import RiskLevel
from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.csv_report import (
    CSV_COLUMNS,
    generate_csv_report,
    write_csv_report,
)


class TestGenerateCsvReport:
    """Tests for CSV headers, boolean formatting, escaping, and Unicode."""

    def test_empty_findings_includes_header_only(self) -> None:
        output = generate_csv_report([])
        rows = list(csv.reader(io.StringIO(output)))
        assert rows == [list(CSV_COLUMNS)]

    def test_boolean_and_none_formatting_and_escaping(self) -> None:
        findings = [
            SafeFinding(
                pii_type="aadhaar",
                masked_value="********9010",
                start=0,
                end=12,
                checksum_valid=True,
                risk_level=RiskLevel.HIGH,
                risk_reason='Policy, "HIGH"\nline2 — unicode',
            ),
            SafeFinding(
                pii_type="credit_card",
                masked_value="************0366",
                start=15,
                end=31,
                checksum_valid=False,
                risk_level=RiskLevel.HIGH,
                risk_reason="Payment card format.",
            ),
            SafeFinding(
                pii_type="email",
                masked_value="s****@example.com",
                start=35,
                end=52,
                checksum_valid=None,
                risk_level=RiskLevel.MEDIUM,
                risk_reason="Email format.",
            ),
        ]

        output = generate_csv_report(findings)
        rows = list(csv.reader(io.StringIO(output)))
        assert len(rows) == 4
        assert rows[0] == list(CSV_COLUMNS)
        assert rows[1] == [
            "aadhaar",
            "********9010",
            "0",
            "12",
            "true",
            "HIGH",
            'Policy, "HIGH"\nline2 — unicode',
        ]
        assert rows[2][4] == "false"
        assert rows[3][4] == ""


class TestWriteCsvReport:
    """Tests for safe CSV file writing inside a bounded reports directory."""

    def test_writes_utf8_csv_and_blocks_traversal(self, tmp_path: Path) -> None:
        report = generate_csv_report([])
        written = write_csv_report(report, Path("scan.csv"), reports_dir=tmp_path)
        assert written.read_text(encoding="utf-8") == report

        with pytest.raises(ValueError):
            write_csv_report(report, Path("../escape.csv"), reports_dir=tmp_path)
