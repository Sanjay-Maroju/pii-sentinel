"""Security tests ensuring reporting never accepts or leaks raw PII."""

import json

import pytest

from pii_sentinel import create_safe_results, scan_text
from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.results import ScanFinding
from pii_sentinel.reporting.csv_report import generate_csv_report
from pii_sentinel.reporting.json_report import generate_json_report
from pii_sentinel.reporting.summary import generate_summary


class TestReportingSecurityBoundary:
    """Verify SafeFinding-only enforcement and zero raw/normalized leakage."""

    def test_end_to_end_reports_never_contain_raw_or_normalized_values(self) -> None:
        raw_text = (
            "Synthetic Aadhaar 1234 5678 9010, card 4532-0151-1283-0366, "
            "mobile +91 98765 43210, email sunny@example.com."
        )
        scan_findings = scan_text(raw_text)
        safe_findings = create_safe_results(scan_findings)

        json_output = generate_json_report(safe_findings)
        csv_output = generate_csv_report(safe_findings)

        for finding in scan_findings:
            assert finding.candidate.raw_value not in json_output
            assert finding.candidate.normalized_value not in json_output
            assert finding.candidate.raw_value not in csv_output
            assert finding.candidate.normalized_value not in csv_output

        # Verify only explicitly allowed finding keys exist in JSON
        parsed = json.loads(json_output)
        allowed_keys = {
            "pii_type",
            "masked_value",
            "start",
            "end",
            "checksum_valid",
            "risk_level",
            "risk_reason",
        }
        for item in parsed["findings"]:
            assert set(item.keys()) == allowed_keys

    def test_raw_scan_finding_and_candidate_rejected_by_all_reporters(self) -> None:
        candidate = PIICandidate(
            pii_type="aadhaar",
            raw_value="123456789010",
            normalized_value="123456789010",
            start=0,
            end=12,
        )
        scan_finding = ScanFinding(candidate=candidate, checksum_valid=True)

        for bad_items in ([scan_finding], [candidate]):
            with pytest.raises(TypeError) as exc_summary:
                generate_summary(bad_items)  # type: ignore[arg-type]
            assert "123456789010" not in str(exc_summary.value)

            with pytest.raises(TypeError) as exc_json:
                generate_json_report(bad_items)  # type: ignore[arg-type]
            assert "123456789010" not in str(exc_json.value)

            with pytest.raises(TypeError) as exc_csv:
                generate_csv_report(bad_items)  # type: ignore[arg-type]
            assert "123456789010" not in str(exc_csv.value)
