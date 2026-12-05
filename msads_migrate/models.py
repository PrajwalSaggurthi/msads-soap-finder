"""Data models for msads-migrate scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List

SEVERITY_ORDER: Dict[str, int] = {
    "ok": 0,
    "review": 1,
    "fix": 2,
    "blocker": 3,
}

FAIL_ON_THRESHOLDS: Dict[str, int] = {
    "review": 1,
    "fix": 2,
    "blocker": 3,
    "never": 99,
}


@dataclass(frozen=True)
class Finding:
    """A single migration finding reported by the scanner."""

    rule_id: str
    severity: str
    language: str
    file: str
    line: int
    snippet: str
    message: str
    fix: str
    doc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FileError:
    """A non-fatal error encountered while reading or parsing a file."""

    file: str
    error: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Aggregated findings, errors, and metadata for a scan run."""

    target: str
    findings: List[Finding]
    errors: List[FileError]
    files_scanned: int

    def counts_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {
            "blocker": 0,
            "fix": 0,
            "review": 0,
            "ok": 0,
        }
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def files_affected(self) -> int:
        return len({f.file for f in self.findings if f.severity != "ok"})

    def verdict(self) -> str:
        blockers = self.counts_by_severity()["blocker"]
        if blockers > 0:
            noun = "thing" if blockers == 1 else "things"
            verb = "stops" if blockers == 1 else "stop"
            return f"BLOCKED: {blockers} {noun} {verb} working on 31 Jan 2027"
        return "No SOAP blockers found"

    def should_fail(self, fail_on: str) -> bool:
        threshold = FAIL_ON_THRESHOLDS.get(fail_on, 3)
        for finding in self.findings:
            if SEVERITY_ORDER.get(finding.severity, 0) >= threshold:
                return True
        return False
