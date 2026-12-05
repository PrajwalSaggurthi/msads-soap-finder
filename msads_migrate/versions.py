"""Numeric SDK version parsing and threshold comparison."""

from __future__ import annotations

import re
from typing import Optional, Tuple

SDK_REST_THRESHOLD: Tuple[int, int, int, int] = (13, 0, 22, 0)
_EXACT_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def parse_exact_version(raw: str) -> Optional[Tuple[int, int, int, int]]:
    """Parse a 2-to-4-part numeric version string into a 4-tuple.

    Returns None for floating versions (e.g. '13.*'), ranges ('[13.0,13.0.22)'),
    unresolved variables ('$(BingAdsVersion)', '${bingads.version}'), or blanks.
    """
    cleaned = raw.strip()
    if not _EXACT_VERSION_RE.match(cleaned):
        return None
    parts = [int(p) for p in cleaned.split(".")]
    while len(parts) < 4:
        parts.append(0)
    return (parts[0], parts[1], parts[2], parts[3])


def classify_sdk_version(raw: Optional[str]) -> str:
    """Classify a .NET/Java Bing Ads SDK version string as blocker, ok, or review."""
    if not raw or not raw.strip():
        return "review"
    parsed = parse_exact_version(raw)
    if parsed is None:
        return "review"
    if parsed < SDK_REST_THRESHOLD:
        return "blocker"
    return "ok"
