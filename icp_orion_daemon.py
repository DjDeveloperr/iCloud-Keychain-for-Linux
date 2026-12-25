#!/usr/bin/env python3
"""Standalone launcher for the persistent iCloud Keychain Orion Unix-socket daemon."""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure the icp package from this repo is importable regardless of cwd.
_REPO_DIR = Path(__file__).resolve().parent
if str(_REPO_DIR) not in sys.path:
    sys.path.insert(0, str(_REPO_DIR))

from icp.daemon import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
