"""Entry point for PII Sentinel.

Phase 1 implements the project foundation and checksum validation algorithms.
CLI and Streamlit interfaces will be added in future phases.
"""

from pii_sentinel import __version__


def main() -> None:
    """Display current Phase 1 application status."""
    print(f"PII Sentinel v{__version__} - Phase 1 foundation ready.")


if __name__ == "__main__":
    main()
