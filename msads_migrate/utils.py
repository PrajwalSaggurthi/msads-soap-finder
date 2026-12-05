"""Shared text utilities: secret masking, snippet formatting, and suppression checks."""

from __future__ import annotations

import re
from typing import Optional, Sequence

SUPPRESSION_MARKER = "msads-migrate: ignore"

_SECRET_RE = re.compile(
    r"""(?i)((?:developer_token|client_secret|refresh_token|access_token|token|secret|password)["']?\s*[:=]\s*)(?:(["'])([^"'\r\n]+)\2|([^\s"',;)}\]]+))"""
)


def mask_secrets(text: str) -> str:
    """Mask secret values following sensitive keys + '=' or ':' to first 4 chars + '...'."""

    def _repl(match: re.Match[str]) -> str:
        prefix = match.group(1)
        quote = match.group(2)
        quoted_val = match.group(3)
        unquoted_val = match.group(4)
        if quoted_val is not None:
            return f"{prefix}{quote}{quoted_val[:4]}...{quote}"
        return f"{prefix}{unquoted_val[:4]}..."

    return _SECRET_RE.sub(_repl, text)


def format_snippet(text: str, max_len: int = 160) -> str:
    """Strip, normalize multiline whitespace, mask secrets, and cap length at max_len."""
    collapsed = " ".join(part.strip() for part in text.splitlines() if part.strip())
    if not collapsed:
        collapsed = text.strip()
    masked = mask_secrets(collapsed)
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def is_suppressed(
    raw_lines: Sequence[str],
    line_start: int,
    line_end: Optional[int] = None,
) -> bool:
    """Return True if any 1-based line in [line_start, line_end] has an ignore marker."""
    end = line_end if line_end is not None else line_start
    total = len(raw_lines)
    for lineno in range(max(1, line_start), min(total, end) + 1):
        if SUPPRESSION_MARKER in raw_lines[lineno - 1]:
            return True
    return False
