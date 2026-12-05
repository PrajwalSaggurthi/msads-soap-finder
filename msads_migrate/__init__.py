"""Microsoft Advertising SOAP-to-REST migration scanner."""

from __future__ import annotations

from .models import FileError, Finding, ScanResult
from .rules import RULES, RuleMeta
from .scanner import scan_path

__version__ = "1.0.0"

__all__ = [
    "FileError",
    "Finding",
    "RULES",
    "RuleMeta",
    "ScanResult",
    "__version__",
    "scan_path",
]
