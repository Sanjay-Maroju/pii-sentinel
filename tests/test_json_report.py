"""Unit tests for sanitized JSON report generation and safe file writing."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pii_sentinel.core.risk import RiskLevel
from pii_sentinel.core.safe_results import SafeFinding
from pii_sentinel.reporting.json_report import generate_json_report, write_json_report


class TestGenerateJsonReport:
    """Tests for JSON report schema, metadata, Unicode, and determinism."""

    def test_empty_findings_produces_valid_json_report(self) -> None:
        fixed_ts = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
        raw_json = generate_json_report([], generated_at=fixed_ts)
        parsed = json.loads(raw_json)

        assert parsed["report_metadata"] == {
            "application": "PII Sentinel",
            "report_version": "1.0",
            "generated_at": "2026-12-06T10:00:00+00:00",
        }
        assert parsed["summary"]["total_findings"] == 0
        assert parsed["findings"] == []

    def test_populated_report_with_timezone_conversion_and_unicode(self) -> None:
        ist = timezone(timedelta(hours=5, minutes=30))
        fixed_ts = datetime(2026, 12, 6, 15, 30, 0, tzinfo=ist)
        findings = [
            SafeFinding(
                pii_type="email",
                masked_value="s****@example.com",
                start=4,
                end=21,
                checksum_valid=None,
                risk_level=RiskLevel.MEDIUM,
                risk_reason="Personal contact email format — policy: MEDIUM.",
            )
        ]
        raw_json = generate_json_report(findings, generated_at=fixed_ts)
        assert "—" in raw_json  # Unicode preserved without \u2014 escaping

        parsed = json.loads(raw_json)
        assert parsed["report_metadata"]["generated_at"] == "2026-12-06T10:00:00+00:00"
        assert parsed["summary"]["total_findings"] == 1
        assert parsed["summary"]["email_count"] == 1
        assert parsed["summary"]["checksum_not_applicable_count"] == 1
        assert parsed["findings"] == [
            {
                "pii_type": "email",
                "masked_value": "s****@example.com",
                "start": 4,
                "end": 21,
                "checksum_valid": None,
                "risk_level": "MEDIUM",
                "risk_reason": "Personal contact email format — policy: MEDIUM.",
            }
        ]

    def test_default_timestamp_is_utc_aware(self) -> None:
        parsed = json.loads(generate_json_report([]))
        ts = datetime.fromisoformat(parsed["report_metadata"]["generated_at"])
        assert ts.tzinfo is not None
        assert ts.utcoffset() == timedelta(0)

    def test_naive_timestamp_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            generate_json_report([], generated_at=datetime(2026, 12, 6, 10, 0, 0))


class TestWriteJsonReport:
    """Tests for safe JSON file writing inside a bounded reports directory."""

    def test_writes_utf8_report_and_refuses_overwrite(self, tmp_path: Path) -> None:
        report = generate_json_report([])
        written = write_json_report(report, Path("scan.json"), reports_dir=tmp_path)
        assert written == (tmp_path / "scan.json").resolve()
        assert written.read_text(encoding="utf-8") == report

        with pytest.raises(FileExistsError):
            write_json_report(report, Path("scan.json"), reports_dir=tmp_path)

    def test_path_traversal_outside_reports_dir_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            write_json_report("{}", Path("../escape.json"), reports_dir=tmp_path)
