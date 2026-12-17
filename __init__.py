"""Hermes plugin entry point for kpxc-courier."""
from pathlib import Path
import sys

_PACKAGE = Path(__file__).resolve().parent / "kpxc-courier"
if str(_PACKAGE) not in sys.path:
    sys.path.insert(0, str(_PACKAGE))
from courier import register  # noqa: E402,F401
