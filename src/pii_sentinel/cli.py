"""Command-line interface for PII Sentinel.

This module provides an ``argparse``-based CLI over the existing scanning,
risk classification, masking, and sanitized reporting pipelines. It never
accepts raw sensitive text as a positional CLI argument and never prints or
logs raw PII values.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pii_sentinel import __version__
from pii_sentinel.core.safe_results import SafeFinding, create_safe_results
from pii_sentinel.core.scanner import scan_text
from pii_sentinel.reporting.csv_report import generate_csv_report, write_csv_report
from pii_sentinel.reporting.json_report import generate_json_report, write_json_report
from pii_sentinel.reporting.summary import generate_summary

_SUPPORTED_FORMATS = ("text", "json", "csv")
_SUPPORTED_EXTENSIONS = {".json": "json", ".csv": "csv"}


class CLIInputError(Exception):
    """Raised when CLI input arguments, files, or output paths are invalid."""


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``argparse`` parser for PII Sentinel."""
    examples = (
        "Examples:\n"
        '  echo "Contact: sunny@example.com" | python -m pii_sentinel\n'
        "  python -m pii_sentinel --input-file sample_data/synthetic_samples.txt\n"
        "  python -m pii_sentinel -i sample_data/synthetic_samples.txt --format json\n"
        "  python -m pii_sentinel -i sample_data/synthetic_samples.txt --format csv\n"
        "  python -m pii_sentinel -i sample_data/synthetic_samples.txt --output reports/scan.json\n"
        "  python -m pii_sentinel -i sample_data/synthetic_samples.txt --output reports/scan.csv"
    )
    parser = argparse.ArgumentParser(
        prog="pii-sentinel",
        description=(
            "PII Sentinel: privacy-focused PII candidate detection, checksum "
            "validation, risk classification, and sanitized reporting."
        ),
        epilog=examples,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-i",
        "--input-file",
        type=Path,
        default=None,
        help="Path to a UTF-8 text file to scan. Reads from stdin when omitted.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=_SUPPORTED_FORMATS,
        default="text",
        help="Output format: text (default), json, or csv.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help=(
            "Destination path inside reports/ (.json or .csv) to save a "
            "sanitized report instead of writing to stdout."
        ),
    )
    return parser


def _read_input_text(input_file: Path | None) -> str:
    """Read UTF-8 text from ``input_file`` or ``sys.stdin``."""
    if input_file is None:
        return sys.stdin.read()

    if not input_file.exists():
        raise CLIInputError("Input file does not exist.")
    if input_file.is_dir():
        raise CLIInputError("Input path is a directory; expected a UTF-8 text file.")

    try:
        return input_file.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise CLIInputError("Input file is not valid UTF-8.") from None
    except OSError:
        raise CLIInputError("Unable to read input file.") from None


def _resolve_output_format(
    requested_format: str, output_path: Path | None
) -> str:
    """Validate and resolve the effective output format."""
    if output_path is None:
        return requested_format

    suffix = output_path.suffix.lower()
    ext_format = _SUPPORTED_EXTENSIONS.get(suffix)
    if ext_format is None:
        raise CLIInputError(
            "Unsupported output file extension; expected .json or .csv."
        )

    if requested_format != "text" and requested_format != ext_format:
        raise CLIInputError(
            f"Output format '{requested_format}' does not match file extension '{suffix}'."
        )
    return ext_format


def _format_checksum_label(checksum_valid: bool | None) -> str:
    """Return a human-readable checksum status without implying authenticity."""
    if checksum_valid is True:
        return "valid (mathematical checksum only; does not prove authenticity)"
    if checksum_valid is False:
        return "invalid"
    return "not applicable"


def format_terminal_output(safe_findings: list[SafeFinding]) -> str:
    """Format sanitized findings and summary statistics for terminal display."""
    summary = generate_summary(safe_findings)
    lines: list[str] = [
        "PII Sentinel Scan Summary",
        "-------------------------",
        f"Total findings: {summary.total_findings}",
        (
            "By type: "
            f"aadhaar={summary.aadhaar_count}, "
            f"credit_card={summary.credit_card_count}, "
            f"email={summary.email_count}, "
            f"indian_mobile={summary.indian_mobile_count}"
        ),
        (
            "By risk: "
            f"HIGH={summary.high_risk_count}, "
            f"MEDIUM={summary.medium_risk_count}"
        ),
    ]

    if not safe_findings:
        lines.append("")
        lines.append("No PII candidates detected.")
        return "\n".join(lines)

    lines.append("")
    lines.append("Findings (sanitized):")
    for idx, finding in enumerate(safe_findings, start=1):
        lines.append(
            f"[{idx}] type={finding.pii_type} | "
            f"masked={finding.masked_value} | "
            f"span={finding.start}:{finding.end} | "
            f"checksum={_format_checksum_label(finding.checksum_valid)} | "
            f"risk={finding.risk_level.value}"
        )
        lines.append(f"    reason: {finding.risk_reason}")
    return "\n".join(lines)


def _render_output(safe_findings: list[SafeFinding], output_format: str) -> str:
    """Render sanitized findings in the requested output format."""
    if output_format == "json":
        return generate_json_report(safe_findings)
    if output_format == "csv":
        return generate_csv_report(safe_findings)
    return format_terminal_output(safe_findings)


def _normalize_cli_output_path(output_path: Path) -> Path:
    """Strip a leading ``reports/`` segment so both ``reports/x.json`` and ``x.json`` resolve inside ``reports/``."""
    if (
        not output_path.is_absolute()
        and len(output_path.parts) >= 2
        and output_path.parts[0] == "reports"
    ):
        return Path(*output_path.parts[1:])
    return output_path


def _save_report(
    serialized: str,
    output_format: str,
    output_path: Path,
) -> Path:
    """Persist a serialized sanitized report using the safe reporting writers."""
    normalized_path = _normalize_cli_output_path(output_path)
    try:
        if output_format == "json":
            return write_json_report(serialized, normalized_path)
        return write_csv_report(serialized, normalized_path)
    except (ValueError, FileExistsError, OSError) as exc:
        raise CLIInputError(str(exc)) from None


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a standard process exit code (0, 1, or 2)."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 2

    try:
        output_format = _resolve_output_format(args.format, args.output)
        text = _read_input_text(args.input_file)
        scan_findings = scan_text(text)
        safe_findings = create_safe_results(scan_findings)
        rendered = _render_output(safe_findings, output_format)

        if args.output is not None:
            saved_path = _save_report(rendered, output_format, args.output)
            print(f"Sanitized {output_format.upper()} report saved to: {saved_path}")
        elif output_format == "csv":
            print(rendered, end="")
        else:
            print(rendered)
        return 0
    except BrokenPipeError:
        return 0
    except CLIInputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("Error: Unexpected application failure.", file=sys.stderr)
        return 1
