"""Unit and integration tests for PII Sentinel dashboard helpers."""

import csv
import io
import json

import pytest

from pii_sentinel.dashboard import (
    MAX_UPLOAD_BYTES,
    DashboardInputError,
    build_chart_counts,
    build_display_rows,
    decode_uploaded_txt,
    run_dashboard_scan,
    select_scan_input,
)


class TestDashboardScanningAndPrivacy:
    """Tests for scanning all PII types, overlaps, and zero raw-PII leakage."""

    def test_scan_all_pii_types_and_verify_no_raw_pii_leakage(self) -> None:
        raw_aadhaar = "1234 5678 9010"
        raw_card = "4532-0151-1283-0366"
        raw_email = "sunny@example.com"
        raw_mobile = "+91 98765 43210"
        text = (
            f"Aadhaar {raw_aadhaar}, card {raw_card}, "
            f"email {raw_email}, mobile {raw_mobile}."
        )

        result = run_dashboard_scan(text)
        assert result.summary.total_findings == 4
        assert result.summary.aadhaar_count == 1
        assert result.summary.credit_card_count == 1
        assert result.summary.email_count == 1
        assert result.summary.indian_mobile_count == 1
        assert result.summary.high_risk_count == 2
        assert result.summary.medium_risk_count == 2

        rows = build_display_rows(result.safe_findings)
        assert len(rows) == 4
        serialized_rows = json.dumps(rows)

        for sensitive in (
            raw_aadhaar,
            "123456789010",
            raw_card,
            "4532015112830366",
            raw_email,
            raw_mobile,
            "9876543210",
        ):
            assert sensitive not in serialized_rows
            assert sensitive not in result.json_report
            assert sensitive not in result.csv_report

        risk_counts, type_counts = build_chart_counts(result.summary)
        assert risk_counts == {"HIGH": 2, "MEDIUM": 2}
        assert type_counts == {
            "aadhaar": 1,
            "credit_card": 1,
            "email": 1,
            "indian_mobile": 1,
        }

    def test_overlapping_aadhaar_and_mobile_preserved(self) -> None:
        result = run_dashboard_scan("ID: 919876543210")
        assert result.summary.total_findings == 2
        assert [f.pii_type for f in result.safe_findings] == [
            "aadhaar",
            "indian_mobile",
        ]
        assert "919876543210" not in result.json_report
        assert "919876543210" not in result.csv_report

    def test_zero_findings_produces_valid_empty_reports_and_charts(self) -> None:
        result = run_dashboard_scan("No sensitive identifiers in this text.")
        assert result.summary.total_findings == 0
        assert build_display_rows(result.safe_findings) == []

        parsed_json = json.loads(result.json_report)
        assert parsed_json["summary"]["total_findings"] == 0
        assert parsed_json["findings"] == []

        csv_rows = list(csv.reader(io.StringIO(result.csv_report)))
        assert len(csv_rows) == 1  # Header row only

        risk_counts, type_counts = build_chart_counts(result.summary)
        assert risk_counts == {"HIGH": 0, "MEDIUM": 0}
        assert type_counts == {
            "aadhaar": 0,
            "credit_card": 0,
            "email": 0,
            "indian_mobile": 0,
        }


class TestDashboardFileAndInputValidation:
    """Tests for uploaded .txt decoding, size limits, and input conflict rules."""

    def test_valid_utf8_upload(self) -> None:
        decoded = decode_uploaded_txt("sample.txt", b"Email: sunny@example.com")
        assert decoded == "Email: sunny@example.com"

    def test_invalid_utf8_upload_does_not_expose_bytes(self) -> None:
        with pytest.raises(DashboardInputError) as exc:
            decode_uploaded_txt("bad.txt", b"\xff\xfe\x00\x80secret999")
        assert "UTF-8" in str(exc.value)
        assert "secret999" not in str(exc.value)

    def test_empty_upload_and_whitespace_upload_rejected(self) -> None:
        with pytest.raises(DashboardInputError):
            decode_uploaded_txt("empty.txt", b"")
        with pytest.raises(DashboardInputError):
            decode_uploaded_txt("blank.txt", b"   \n  ")

    def test_unsupported_file_extension_rejected(self) -> None:
        with pytest.raises(DashboardInputError):
            decode_uploaded_txt("report.pdf", b"sunny@example.com")

    def test_file_size_limit_enforced(self) -> None:
        oversized = b"a" * (MAX_UPLOAD_BYTES + 1)
        with pytest.raises(DashboardInputError):
            decode_uploaded_txt("large.txt", oversized)

    def test_select_scan_input_rules(self) -> None:
        assert select_scan_input("hello", None) == "hello"
        assert select_scan_input("", "from file") == "from file"

        with pytest.raises(DashboardInputError):
            select_scan_input("   ", None)
        with pytest.raises(DashboardInputError):
            select_scan_input("pasted", "uploaded")


class TestDashboardIntegration:
    """Verify dashboard delegates to existing scanner, safe results, and reporting."""

    def test_run_dashboard_scan_delegates_to_core_and_reporting(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []

        import pii_sentinel.dashboard as dash

        orig_scan = dash.scan_text
        orig_safe = dash.create_safe_results
        orig_json = dash.generate_json_report
        orig_csv = dash.generate_csv_report

        monkeypatch.setattr(
            dash,
            "scan_text",
            lambda t: (calls.append("scan_text"), orig_scan(t))[1],
        )
        monkeypatch.setattr(
            dash,
            "create_safe_results",
            lambda f: (calls.append("create_safe_results"), orig_safe(f))[1],
        )
        monkeypatch.setattr(
            dash,
            "generate_json_report",
            lambda s: (calls.append("generate_json_report"), orig_json(s))[1],
        )
        monkeypatch.setattr(
            dash,
            "generate_csv_report",
            lambda s: (calls.append("generate_csv_report"), orig_csv(s))[1],
        )

        run_dashboard_scan("Email: sunny@example.com")
        assert calls == [
            "scan_text",
            "create_safe_results",
            "generate_json_report",
            "generate_csv_report",
        ]
