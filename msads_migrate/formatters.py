"""Output formatters (text, JSON) for msads-soap-finder (lite edition)."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

from .models import ScanResult
FULL_KIT_URL = "https://payhip.com/b/arQy8"

from .rules import DOC_OVERVIEW, LANGUAGE_LABELS, RULE_LIST

DEPRECATION_DATE = date(2027, 1, 31)

_SARIF_LEVELS: Dict[str, str] = {
    "blocker": "error",
    "fix": "warning",
    "review": "note",
}

_SEVERITY_ORDER_LIST: List[str] = ["blocker", "fix", "review", "ok"]


def days_until_deprecation(today: Optional[date] = None) -> int:
    ref = today if today is not None else date.today()
    return (DEPRECATION_DATE - ref).days


def _days_left_label(days_left: int) -> str:
    if days_left > 0:
        return f"{days_left} days left until 2027-01-31"
    if days_left == 0:
        return "0 days left (deprecation date 2027-01-31 is today)"
    return f"{abs(days_left)} days past 2027-01-31 deprecation date"


def format_text(result: ScanResult, today: Optional[date] = None) -> str:
    lines: List[str] = []
    lines.append(f"msads-migrate scan: {result.target}")
    lines.append("-" * 60)

    if not result.findings:
        lines.append("No Microsoft Advertising SOAP/REST patterns found.")
    else:
        for finding in result.findings:
            sev_tag = finding.severity.upper()
            lines.append(
                f"[{sev_tag}] {finding.file}:{finding.line} "
                f"{finding.rule_id} ({finding.language}): {finding.message}"
            )
            if finding.snippet:
                lines.append(f"  code: {finding.snippet}")
            lines.append(f"  fix:  {finding.fix}")
            lines.append(f"  doc:  {finding.doc}")

    if result.errors:
        lines.append("")
        lines.append(f"Read/parse errors ({len(result.errors)}):")
        for err in result.errors:
            lines.append(f"  [ERROR] {err.file}: {err.error}")

    counts = result.counts_by_severity()
    days_left = days_until_deprecation(today)
    lines.append("")
    lines.append("Summary")
    lines.append("-" * 60)
    lines.append(
        f"Severity counts: blocker={counts['blocker']}, fix={counts['fix']}, "
        f"review={counts['review']}, ok={counts['ok']}"
    )
    lines.append(
        f"Files affected: {result.files_affected()} (files scanned: {result.files_scanned})"
    )
    lines.append(f"Timeline: {_days_left_label(days_left)}")
    lines.append(f"Verdict: {result.verdict()}")
    lines.append("")
    lines.append("Lite edition: dependency and raw-endpoint checks only. The full kit adds code-level")
    lines.append("checks (suds, ArrayOf wrappers, keyword calls, silent timeouts, PHP/.NET/Java patterns),")
    lines.append("SARIF + CI workflow and a migration guide: " + FULL_KIT_URL)
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult, today: Optional[date] = None) -> str:
    ref = today if today is not None else date.today()
    days_left = days_until_deprecation(ref)
    payload: Dict[str, Any] = {
        "tool": "msads-migrate",
        "target": result.target,
        "today": ref.isoformat(),
        "deprecation_date": DEPRECATION_DATE.isoformat(),
        "days_left": days_left,
        "verdict": result.verdict(),
        "summary": {
            "counts": result.counts_by_severity(),
            "files_affected": result.files_affected(),
            "files_scanned": result.files_scanned,
            "error_count": len(result.errors),
        },
        "findings": [f.to_dict() for f in result.findings],
        "errors": [e.to_dict() for e in result.errors],
    }
    return json.dumps(payload, indent=2) + "\n"
