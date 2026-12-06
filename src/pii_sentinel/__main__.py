"""Module entry point for ``python -m pii_sentinel``."""

from __future__ import annotations

import sys

from pii_sentinel.cli import main

if __name__ == "__main__":
    sys.exit(main())
