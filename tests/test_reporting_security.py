"""Security tests ensuring reporting never accepts or leaks raw PII."""

import json
import os
from pathlib import Path

import pytest

from pii_sentinel import create_safe_results, scan_text
from pii_sentinel.core.models import PIICandidate
from pii_sentinel.core.results import ScanFinding
from pii_sentinel.reporting.csv_report import generate_csv_report
from pii_sentinel.reporting.json_report import generate_json_report
from pii_sentinel.reporting.models import write_report_safely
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


class TestReportFileCreationSecurity:
    """Verify exclusive file creation, path containment, and symlink checks."""

    def test_creates_new_report_and_refuses_overwrite_without_modifying_original(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        written = write_report_safely(
            "initial-report", Path("report.json"), reports_dir=reports_dir
        )
        assert written.read_text(encoding="utf-8") == "initial-report"

        with pytest.raises(FileExistsError):
            write_report_safely(
                "overwrite-attempt", Path("report.json"), reports_dir=reports_dir
            )

        assert written.read_text(encoding="utf-8") == "initial-report"

    def test_path_traversal_and_absolute_outside_path_rejected(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        outside_abs = (tmp_path / "outside.json").resolve()

        with pytest.raises(ValueError):
            write_report_safely("{}", Path("../outside.json"), reports_dir=reports_dir)

        with pytest.raises(ValueError):
            write_report_safely("{}", outside_abs, reports_dir=reports_dir)

    def test_symlink_pointing_outside_reports_dir_rejected(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        outside_file = tmp_path / "outside.json"
        outside_file.write_text("original", encoding="utf-8")
        symlink_path = reports_dir / "escape.json"

        try:
            os.symlink(outside_file, symlink_path)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Symlink creation not permitted in this environment: {exc}")

        with pytest.raises(ValueError):
            write_report_safely(
                "injected", Path("escape.json"), reports_dir=reports_dir
            )
        assert outside_file.read_text(encoding="utf-8") == "original"

    def test_symlinked_subdirectory_pointing_outside_reports_dir_rejected(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        symlink_subdir = reports_dir / "linked_sub"

        try:
            os.symlink(outside_dir, symlink_subdir, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Directory symlink creation not permitted: {exc}")

        with pytest.raises(ValueError):
            write_report_safely(
                "injected", Path("linked_sub/report.json"), reports_dir=reports_dir
            )
        assert not (outside_dir / "report.json").exists()
