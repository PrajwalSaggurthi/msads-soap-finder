"""Filesystem walker and rule engine for msads-migrate."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat as stat_mod
from pathlib import Path
from typing import List, Optional, Sequence, Set, Tuple

from .deps import scan_dependencies
from .models import FileError, Finding, ScanResult
from .rules import LINE_RULES, RULES, LineRule
from .utils import SUPPRESSION_MARKER, format_snippet, is_suppressed

SKIP_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "site-packages",
    "vendor",
    "bin",
    "obj",
    "target",
    "build",
    "dist",
    "__pycache__",
}

BINARY_EXTENSIONS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".ico",
    ".webp",
    ".svgz",
    ".pdf",
    ".zip",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".tar",
    ".jar",
    ".war",
    ".ear",
    ".class",
    ".dll",
    ".exe",
    ".pdb",
    ".so",
    ".dylib",
    ".a",
    ".lib",
    ".o",
    ".obj",
    ".pyc",
    ".pyo",
    ".pyd",
    ".whl",
    ".egg",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".wav",
    ".avi",
    ".mov",
    ".sqlite",
    ".db",
    ".bin",
}

_SERVICE_CLIENT_RE = re.compile(r"\bServiceClient\s*\(")
_SUDS_OPT_KW_RE = re.compile(r"\b(?:timeout|cache)\s*=")


def _is_excluded(rel_posix: str, name: str, excludes: Sequence[str]) -> bool:
    for raw_pat in excludes:
        pat = raw_pat.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if "/" in pat:
            if fnmatch.fnmatch(rel_posix, pat):
                return True
            if pat.endswith("/**"):
                prefix = pat[:-3].rstrip("/")
                if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                    return True
        else:
            if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
                return True
    return False


def _extract_ipynb_code_lines(
    content: str, raw_lines: Sequence[str]
) -> List[Tuple[int, str]]:
    """Extract (1-based file line, unescaped python line) pairs from Jupyter code cells."""
    try:
        nb = json.loads(content)
    except Exception:
        return [(idx + 1, line) for idx, line in enumerate(raw_lines)]

    cells = nb.get("cells") if isinstance(nb, dict) else None
    if not isinstance(cells, list):
        return [(idx + 1, line) for idx, line in enumerate(raw_lines)]

    results: List[Tuple[int, str]] = []
    search_cursor = 0
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", [])
        if isinstance(source, str):
            cell_lines = source.splitlines()
        elif isinstance(source, list):
            joined = "".join(str(item) for item in source)
            cell_lines = joined.splitlines()
        else:
            continue

        for code_line in cell_lines:
            needle = code_line.strip()
            matched_lineno: Optional[int] = None
            if needle:
                encoded_fragment = json.dumps(needle)[1:-1]
                for idx in range(search_cursor, len(raw_lines)):
                    if encoded_fragment in raw_lines[idx] or needle in raw_lines[idx]:
                        matched_lineno = idx + 1
                        search_cursor = idx + 1
                        break
            if matched_lineno is None:
                matched_lineno = min(len(raw_lines), search_cursor + 1) if raw_lines else 1
            results.append((matched_lineno, code_line))
    return results


def _file_contains_check(
    content: str, content_lower: str, rule: LineRule
) -> bool:
    if rule.file_contains is None:
        return True
    needle, case_insensitive = rule.file_contains
    # "a|b|c" means: the file must contain at least one of a, b or c.
    needles = needle.split("|")
    if case_insensitive:
        return any(n.lower() in content_lower for n in needles)
    return any(n in content for n in needles)


def scan_file(
    path: Path, rel_path: str, max_bytes: int
) -> Tuple[List[Finding], Optional[FileError], bool]:
    """Scan a single file. Returns (findings, error_or_none, was_scanned)."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return [], None, False

    try:
        st = path.lstat()
    except OSError as exc:
        return [], FileError(rel_path, str(exc)), False

    # Only regular files: never follow symlinks (they can point outside the
    # scanned tree) and never open FIFOs/devices (they can block or never end).
    if not stat_mod.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return [], None, False

    try:
        with open(path, "rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)  # enforce the cap while reading
    except OSError as exc:
        return [], FileError(rel_path, str(exc)), False
    if len(raw_bytes) > max_bytes:
        return [], None, False

    if b"\x00" in raw_bytes[:8192]:
        return [], None, False

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        content = raw_bytes.decode("latin-1")

    raw_lines = content.splitlines()
    ext = path.suffix.lower()
    content_lower = content.lower()
    findings: List[Finding] = []
    file_error: Optional[FileError] = None

    # 1. Dependency rules
    dep_findings, dep_err = scan_dependencies(path, rel_path, content, raw_lines)
    if dep_err is not None:
        file_error = dep_err
    for df in dep_findings:
        if not is_suppressed(raw_lines, df.line):
            findings.append(df)

    # 2. Prepare Python lines if .py or .ipynb
    py_indexed_lines: Optional[List[Tuple[int, str]]] = None
    if ext == ".py":
        py_indexed_lines = [(idx + 1, line) for idx, line in enumerate(raw_lines)]
    elif ext == ".ipynb":
        py_indexed_lines = _extract_ipynb_code_lines(content, raw_lines)

    # 3. Table-driven line rules
    for rule in LINE_RULES:
        if rule.extensions is not None and ext not in rule.extensions:
            continue
        if not _file_contains_check(content, content_lower, rule):
            continue

        if rule.language == "python" and py_indexed_lines is not None:
            target_lines = py_indexed_lines
        else:
            target_lines = [(idx + 1, line) for idx, line in enumerate(raw_lines)]

        for lineno, line_text in target_lines:
            if SUPPRESSION_MARKER in line_text or is_suppressed(raw_lines, lineno):
                continue
            if rule.pattern.search(line_text):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        language=rule.language,
                        file=rel_path,
                        line=lineno,
                        snippet=format_snippet(line_text),
                        message=rule.message,
                        fix=rule.fix,
                        doc=rule.doc,
                    )
                )

    # Deduplicate exact (rule_id, file, line) while preserving order
    seen: Set[Tuple[str, str, int]] = set()
    unique_findings: List[Finding] = []
    for item in findings:
        key = (item.rule_id, item.file, item.line)
        if key not in seen:
            seen.add(key)
            unique_findings.append(item)

    return unique_findings, file_error, True


def scan_path(
    target: str | Path,
    excludes: Sequence[str] = (),
    max_file_mb: float = 2.0,
) -> ScanResult:
    """Walk target path and run all Microsoft Advertising SOAP-to-REST rules."""
    root = Path(target)
    max_bytes = max(0, int(max_file_mb * 1024 * 1024))
    all_findings: List[Finding] = []
    all_errors: List[FileError] = []
    files_scanned = 0

    if not root.exists():
        all_errors.append(FileError(str(target), f"Path does not exist: {target}"))
        return ScanResult(
            target=str(target),
            findings=[],
            errors=all_errors,
            files_scanned=0,
        )

    if root.is_file():
        findings, err, scanned = scan_file(root, root.name, max_bytes)
        if scanned:
            files_scanned += 1
        if err is not None:
            all_errors.append(err)
        all_findings.extend(findings)
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir_path = Path(dirpath).relative_to(root)
            rel_dir_posix = "." if str(rel_dir_path) == "." else rel_dir_path.as_posix()

            kept_dirs: List[str] = []
            for dname in sorted(dirnames):
                if dname in SKIP_DIRS:
                    continue
                child_rel = dname if rel_dir_posix == "." else f"{rel_dir_posix}/{dname}"
                if _is_excluded(child_rel, dname, excludes) or _is_excluded(
                    child_rel + "/", dname, excludes
                ):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                rel_file = fname if rel_dir_posix == "." else f"{rel_dir_posix}/{fname}"
                if _is_excluded(rel_file, fname, excludes):
                    continue
                full_path = Path(dirpath) / fname
                findings, err, scanned = scan_file(full_path, rel_file, max_bytes)
                if scanned:
                    files_scanned += 1
                if err is not None:
                    all_errors.append(err)
                all_findings.extend(findings)

    all_findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return ScanResult(
        target=str(target),
        findings=all_findings,
        errors=all_errors,
        files_scanned=files_scanned,
    )
