"""Immutable data models and shared validation for sanitized reporting."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pii_sentinel.core.safe_results import SafeFinding

DEFAULT_REPORTS_DIR = Path("reports")


@dataclass(frozen=True)
class ReportMetadata:
    """Metadata header for generated PII Sentinel reports."""

    generated_at: str
    application: str = "PII Sentinel"
    report_version: str = "1.0"


@dataclass(frozen=True)
class ScanSummary:
    """Deterministic aggregate counts derived exclusively from SafeFinding objects."""

    total_findings: int
    aadhaar_count: int
    credit_card_count: int
    email_count: int
    indian_mobile_count: int
    high_risk_count: int
    medium_risk_count: int
    checksum_valid_count: int
    checksum_invalid_count: int
    checksum_not_applicable_count: int


def validate_safe_findings(findings: list[SafeFinding]) -> None:
    """Ensure ``findings`` is a list containing only :class:`SafeFinding` objects.

    Raises:
        TypeError: If ``findings`` is not a ``list`` or any element is not a
            :class:`SafeFinding` (e.g., raw ``ScanFinding`` or ``PIICandidate``).
    """
    if not isinstance(findings, list):
        raise TypeError("findings must be a list of SafeFinding instances.")
    for item in findings:
        if not isinstance(item, SafeFinding):
            raise TypeError("All report items must be SafeFinding instances.")


def write_report_safely(
    content: str,
    output_path: Path,
    *,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Safely write a serialized report string inside ``reports_dir``.

    Enforces path containment within ``reports_dir`` and refuses to overwrite
    existing files. Does not log report contents.

    Raises:
        TypeError: If ``content`` is not a ``str`` or ``output_path`` is not a ``Path``.
        ValueError: If ``output_path`` resolves outside ``reports_dir``.
        FileExistsError: If the target file already exists.
    """
    if not isinstance(content, str):
        raise TypeError("Report content must be a string.")
    if not isinstance(output_path, Path):
        raise TypeError("output_path must be a pathlib.Path instance.")
    if not isinstance(reports_dir, Path):
        raise TypeError("reports_dir must be a pathlib.Path instance.")

    base_dir = reports_dir.resolve()
    candidate_path = (
        output_path if output_path.is_absolute() else (base_dir / output_path)
    ).resolve()

    if not candidate_path.is_relative_to(base_dir) or candidate_path == base_dir:
        raise ValueError("Report output_path must resolve to a file inside reports_dir.")

    base_dir.mkdir(parents=True, exist_ok=True)
    try:
        with candidate_path.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError:
        raise FileExistsError("Refusing to overwrite an existing report file.") from None
    return candidate_path
