"""Unit and integration tests for the PII Sentinel CLI."""

import csv
import io
import json
from pathlib import Path

import pytest

from pii_sentinel.cli import main


class TestCLIHelpAndArgumentParsing:
    """Tests for CLI help, version, and argument validation."""

    def test_help_flag_displays_usage_and_examples(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        exit_code = main(["--help"])
        captured = capsys.readouterr()
        assert exit_code == 0
        assert "pii-sentinel" in captured.out
        assert "--input-file" in captured.out
        assert "--format" in captured.out
        assert "--output" in captured.out
        assert "Examples:" in captured.out

    def test_invalid_format_returns_exit_code_2(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        exit_code = main(["--format", "xml"])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "invalid choice" in captured.err


class TestCLIScanningAndPrivacy:
    """Tests for stdin scanning, all PII categories, and zero raw-PII leakage."""

    def test_stdin_scan_masks_all_pii_types_in_terminal_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        raw_aadhaar = "1234 5678 9010"
        raw_card = "4532-0151-1283-0366"
        raw_email = "sunny@example.com"
        raw_mobile = "+91 98765 43210"
        sample_text = (
            f"Aadhaar {raw_aadhaar}, card {raw_card}, "
            f"email {raw_email}, mobile {raw_mobile}."
        )
        monkeypatch.setattr("sys.stdin", io.StringIO(sample_text))

        exit_code = main([])
        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Total findings: 4" in captured.out
        assert "**** **** 9010" in captured.out
        assert "****-****-****-0366" in captured.out
        assert "s****@example.com" in captured.out
        assert "+** ***** *3210" in captured.out
        assert "does not prove authenticity" in captured.out

        # Raw and normalized identifiers must never appear in terminal output
        for sensitive in (
            raw_aadhaar,
            "123456789010",
            raw_card,
            "4532015112830366",
            raw_email,
            raw_mobile,
            "9876543210",
        ):
            assert sensitive not in captured.out

    def test_overlapping_aadhaar_and_mobile_both_reported(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("ID: 919876543210"))
        exit_code = main(["--format", "json"])
        captured = capsys.readouterr()
        assert exit_code == 0
        parsed = json.loads(captured.out)
        assert parsed["summary"]["total_findings"] == 2
        assert [f["pii_type"] for f in parsed["findings"]] == [
            "aadhaar",
            "indian_mobile",
        ]
        assert "919876543210" not in captured.out

    @pytest.mark.parametrize("text", ["", "No sensitive identifiers here."])
    def test_empty_and_no_findings_inputs(
        self,
        text: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        exit_code = main([])
        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Total findings: 0" in captured.out
        assert "No PII candidates detected." in captured.out


class TestCLIFormatsAndFileIO:
    """Tests for --input-file, JSON/CSV stdout, and safe report file saving."""

    def test_input_file_json_stdout(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        input_file = tmp_path / "input.txt"
        input_file.write_text("Email: sunny@example.com", encoding="utf-8")

        exit_code = main(["--input-file", str(input_file), "--format", "json"])
        captured = capsys.readouterr()
        assert exit_code == 0
        parsed = json.loads(captured.out)
        assert parsed["summary"]["email_count"] == 1
        assert parsed["findings"][0]["masked_value"] == "s****@example.com"
        assert "sunny@example.com" not in captured.out

    def test_input_file_csv_stdout(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        input_file = tmp_path / "input.txt"
        input_file.write_text("Card: 4532015112830366", encoding="utf-8")

        exit_code = main(["--input-file", str(input_file), "--format", "csv"])
        captured = capsys.readouterr()
        assert exit_code == 0
        rows = list(csv.reader(io.StringIO(captured.out)))
        assert len(rows) == 2
        assert rows[1][0] == "credit_card"
        assert rows[1][1] == "************0366"
        assert "4532015112830366" not in captured.out

    def test_save_json_and_csv_reports_and_refuse_overwrite(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "reports").mkdir()
        input_file = tmp_path / "sample.txt"
        input_file.write_text("Aadhaar: 123456789010", encoding="utf-8")

        # Save JSON using reports/ prefix
        assert main(["-i", str(input_file), "-o", "reports/out.json"]) == 0
        json_out = tmp_path / "reports" / "out.json"
        assert json_out.exists()
        assert "123456789010" not in json_out.read_text(encoding="utf-8")

        # Save CSV without reports/ prefix
        assert main(["-i", str(input_file), "-o", "out.csv"]) == 0
        csv_out = tmp_path / "reports" / "out.csv"
        assert csv_out.exists()
        assert "123456789010" not in csv_out.read_text(encoding="utf-8")

        # Refuses overwriting existing report
        capsys.readouterr()
        exit_code = main(["-i", str(input_file), "-o", "reports/out.json"])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "Error:" in captured.err


class TestCLIErrorHandlingAndExitCodes:
    """Tests for file errors, invalid arguments, traversal, and broken pipe."""

    def test_missing_input_file_returns_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        exit_code = main(["--input-file", str(tmp_path / "missing.txt")])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "does not exist" in captured.err

    def test_directory_as_input_file_returns_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        exit_code = main(["--input-file", str(tmp_path)])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "directory" in captured.err

    def test_invalid_utf8_input_file_returns_2_without_exposing_bytes(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad_file = tmp_path / "bad.txt"
        bad_file.write_bytes(b"\xff\xfe\x00\x80secret123")
        exit_code = main(["--input-file", str(bad_file)])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "UTF-8" in captured.err
        assert "secret123" not in captured.err

    def test_invalid_output_extension_and_format_mismatch_return_2(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("sunny@example.com"))
        assert main(["--output", "reports/out.txt"]) == 2
        assert "Unsupported output file extension" in capsys.readouterr().err

        monkeypatch.setattr("sys.stdin", io.StringIO("sunny@example.com"))
        assert main(["--format", "csv", "--output", "reports/out.json"]) == 2
        assert "does not match file extension" in capsys.readouterr().err

    def test_output_path_traversal_rejected_with_exit_code_2(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "reports").mkdir()
        monkeypatch.setattr("sys.stdin", io.StringIO("sunny@example.com"))
        exit_code = main(["--output", "../escape.json"])
        captured = capsys.readouterr()
        assert exit_code == 2
        assert "reports_dir" in captured.err
        assert not (tmp_path / "escape.json").exists()

    def test_unexpected_exception_returns_exit_code_1(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("sunny@example.com"))

        def _boom(_text: str) -> list[object]:
            raise RuntimeError("sensitive-internal-detail")

        monkeypatch.setattr("pii_sentinel.cli.scan_text", _boom)
        exit_code = main([])
        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Unexpected application failure" in captured.err
        assert "sensitive-internal-detail" not in captured.err

    def test_broken_pipe_returns_0(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("sunny@example.com"))

        def _broken_print(*_args: object, **_kwargs: object) -> None:
            raise BrokenPipeError()

        monkeypatch.setattr("builtins.print", _broken_print)
        assert main([]) == 0
