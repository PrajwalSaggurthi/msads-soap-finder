"""Dependency file parsers for Python, .NET, Java, and PHP."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

from .models import FileError, Finding
from .rules import DOC_CSHARP, DOC_JAVA, DOC_PHP, RULES
from .utils import format_snippet
from .versions import classify_sdk_version

_PY_PKG_RULES: Dict[str, str] = {
    "bingads": "DEP-PY-BINGADS",
    "msads": "DEP-PY-MSADS",
    "suds": "DEP-PY-SUDS",
    "suds-jurko": "DEP-PY-SUDS",
    "suds-community": "DEP-PY-SUDS",
}

_PEP508_NAME_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:$|[\[\]=<>!~;@,\s])"
)
_REQ_TXT_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)


def _normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _extract_pep508_name(spec: str) -> Optional[str]:
    cleaned = spec.strip()
    if not cleaned or cleaned.startswith("-"):
        return None
    match = _PEP508_NAME_RE.match(cleaned)
    if not match:
        return None
    return _normalize_py_name(match.group(1))


def _make_py_finding(
    rule_id: str, rel_path: str, lineno: int, raw_line: str
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta.default_severity,
        language=meta.language,
        file=rel_path,
        line=lineno,
        snippet=format_snippet(raw_line),
        message=meta.message,
        fix=meta.fix,
        doc=meta.doc,
    )


def _strip_toml_comment(line: str) -> str:
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _extract_quoted_strings(text: str) -> List[str]:
    results: List[str] = []
    for match in re.finditer(r"""(["'])(.*?)\1""", text):
        results.append(match.group(2))
    return results


def _has_closing_bracket(text: str) -> bool:
    in_quote: Optional[str] = None
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "]" and in_quote is None:
            return True
    return False


def _scan_requirements_lines(
    raw_lines: Sequence[str], rel_path: str
) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, raw_line in enumerate(raw_lines, start=1):
        no_comment = raw_line.split("#", 1)[0].strip()
        if not no_comment or no_comment.startswith("-"):
            continue
        pkg = _extract_pep508_name(no_comment)
        if pkg and pkg in _PY_PKG_RULES:
            findings.append(
                _make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line)
            )
    return findings


def _pyproject_tomllib_packages(content: str) -> Optional[set[str]]:
    if tomllib is None:
        return None
    try:
        data = tomllib.loads(content)
    except Exception:
        return None
    pkgs: set[str] = set()
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, str):
                    name = _extract_pep508_name(item)
                    if name:
                        pkgs.add(name)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for items in opt_deps.values():
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, str):
                            name = _extract_pep508_name(item)
                            if name:
                                pkgs.add(name)
    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        p_deps = poetry.get("dependencies")
        if isinstance(p_deps, dict):
            for key in p_deps.keys():
                pkgs.add(_normalize_py_name(str(key)))
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_data in groups.values():
                if isinstance(group_data, dict) and isinstance(group_data.get("dependencies"), dict):
                    for key in group_data["dependencies"].keys():
                        pkgs.add(_normalize_py_name(str(key)))
    return pkgs


def _scan_pyproject_toml(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> List[Finding]:
    confirmed_pkgs = _pyproject_tomllib_packages(content)
    findings: List[Finding] = []
    current_section = ""
    in_array_deps = False

    for lineno, raw_line in enumerate(raw_lines, start=1):
        code = _strip_toml_comment(raw_line).strip()
        if not code:
            continue

        sec_match = re.match(r"^\[([^\[\]]+)\]$", code)
        if sec_match:
            current_section = sec_match.group(1).strip()
            in_array_deps = False
            continue

        if current_section == "project":
            dep_start = re.match(r"^dependencies\s*=\s*\[(.*)$", code)
            if dep_start:
                rest = dep_start.group(1)
                for spec in _extract_quoted_strings(rest):
                    pkg = _extract_pep508_name(spec)
                    if pkg and pkg in _PY_PKG_RULES and (confirmed_pkgs is None or pkg in confirmed_pkgs):
                        findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
                in_array_deps = not _has_closing_bracket(rest)
                continue
        elif current_section == "project.optional-dependencies":
            opt_start = re.match(r"^[A-Za-z0-9._-]+\s*=\s*\[(.*)$", code)
            if opt_start:
                rest = opt_start.group(1)
                for spec in _extract_quoted_strings(rest):
                    pkg = _extract_pep508_name(spec)
                    if pkg and pkg in _PY_PKG_RULES and (confirmed_pkgs is None or pkg in confirmed_pkgs):
                        findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
                in_array_deps = not _has_closing_bracket(rest)
                continue

        if in_array_deps:
            for spec in _extract_quoted_strings(code):
                pkg = _extract_pep508_name(spec)
                if pkg and pkg in _PY_PKG_RULES and (confirmed_pkgs is None or pkg in confirmed_pkgs):
                    findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
            if _has_closing_bracket(code):
                in_array_deps = False
            continue

        if current_section == "tool.poetry.dependencies" or re.match(
            r"^tool\.poetry\.group\.[A-Za-z0-9._-]+\.dependencies$", current_section
        ):
            key_match = re.match(r"""^["']?([A-Za-z0-9._-]+)["']?\s*=""", code)
            if key_match:
                pkg = _normalize_py_name(key_match.group(1))
                if pkg in _PY_PKG_RULES and (confirmed_pkgs is None or pkg in confirmed_pkgs):
                    findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))

    return findings


def _scan_setup_py(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> List[Finding]:
    findings: List[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        for block in re.finditer(r"install_requires\s*=\s*[\[\(](.*?)[\]\)]", content, re.DOTALL):
            base_offset = block.start(1)
            for qm in re.finditer(r"""(["'])(.*?)\1""", block.group(1)):
                pkg = _extract_pep508_name(qm.group(2))
                if pkg and pkg in _PY_PKG_RULES:
                    lineno = content[: base_offset + qm.start()].count("\n") + 1
                    raw_line = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else qm.group(0)
                    findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
        return findings

    def _inspect_seq(node: ast.AST) -> None:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    pkg = _extract_pep508_name(elt.value)
                    if pkg and pkg in _PY_PKG_RULES:
                        lineno = getattr(elt, "lineno", 1)
                        raw_line = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else elt.value
                        findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))

    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "install_requires":
            _inspect_seq(node.value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "install_requires":
                    _inspect_seq(node.value)
    return findings


def _scan_setup_cfg(raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    section = ""
    in_deps = False

    for lineno, raw_line in enumerate(raw_lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        sec_match = re.match(r"^\[([^\[\]]+)\]$", stripped)
        if sec_match:
            section = sec_match.group(1).strip().lower()
            in_deps = False
            continue

        if raw_line[0].isspace() and in_deps:
            spec = stripped.split("#", 1)[0].strip()
            pkg = _extract_pep508_name(spec)
            if pkg and pkg in _PY_PKG_RULES:
                findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
            continue

        in_deps = False
        if section == "options":
            m = re.match(r"^install_requires\s*=\s*(.*)$", stripped)
            if m:
                in_deps = True
                rhs = m.group(1).split("#", 1)[0].strip()
                if rhs:
                    pkg = _extract_pep508_name(rhs)
                    if pkg and pkg in _PY_PKG_RULES:
                        findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
        elif section == "options.extras_require":
            m = re.match(r"^[A-Za-z0-9._-]+\s*=\s*(.*)$", stripped)
            if m:
                in_deps = True
                rhs = m.group(1).split("#", 1)[0].strip()
                if rhs:
                    pkg = _extract_pep508_name(rhs)
                    if pkg and pkg in _PY_PKG_RULES:
                        findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
    return findings


def _scan_pipfile(raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    section = ""
    for lineno, raw_line in enumerate(raw_lines, start=1):
        code = _strip_toml_comment(raw_line).strip()
        if not code:
            continue
        sec_match = re.match(r"^\[([^\[\]]+)\]$", code)
        if sec_match:
            section = sec_match.group(1).strip().lower()
            continue
        if section in ("packages", "dev-packages"):
            key_match = re.match(r"""^["']?([A-Za-z0-9._-]+)["']?\s*=""", code)
            if key_match:
                pkg = _normalize_py_name(key_match.group(1))
                if pkg in _PY_PKG_RULES:
                    findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
    return findings


def _find_json_key_line(raw_lines: Sequence[str], key: str, start_idx: int = 0) -> Tuple[int, str]:
    pattern = re.compile(rf'^\s*"{re.escape(key)}"\s*:')
    for idx in range(start_idx, len(raw_lines)):
        if pattern.search(raw_lines[idx]):
            return idx + 1, raw_lines[idx]
    for idx, line in enumerate(raw_lines):
        if f'"{key}"' in line:
            return idx + 1, line
    return 1, raw_lines[0] if raw_lines else key


def _scan_pipfile_lock(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> Tuple[List[Finding], Optional[FileError]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        return [], FileError(rel_path, f"Invalid JSON in Pipfile.lock: {exc}")

    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings, None
    for section_name in ("default", "develop"):
        section = data.get(section_name)
        if not isinstance(section, dict):
            continue
        for raw_key in section.keys():
            pkg = _normalize_py_name(str(raw_key))
            if pkg in _PY_PKG_RULES:
                lineno, line_txt = _find_json_key_line(raw_lines, str(raw_key))
                findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, line_txt))
    return findings, None


def _scan_lock_toml_packages(raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    """Scan poetry.lock / uv.lock [[package]] entries."""
    findings: List[Finding] = []
    in_package = False
    for lineno, raw_line in enumerate(raw_lines, start=1):
        code = _strip_toml_comment(raw_line).strip()
        if not code:
            continue
        if code == "[[package]]":
            in_package = True
            continue
        if code.startswith("["):
            in_package = False
            continue
        if in_package:
            m = re.match(r"""^name\s*=\s*["']([^"']+)["']$""", code)
            if m:
                pkg = _normalize_py_name(m.group(1))
                if pkg in _PY_PKG_RULES:
                    findings.append(_make_py_finding(_PY_PKG_RULES[pkg], rel_path, lineno, raw_line))
    return findings


# ---- PHP dependency scanners ----

def _make_php_finding(rule_id: str, rel_path: str, lineno: int, raw_line: str) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta.default_severity,
        language="php",
        file=rel_path,
        line=lineno,
        snippet=format_snippet(raw_line),
        message=meta.message,
        fix=meta.fix,
        doc=DOC_PHP,
    )


def _scan_composer_json(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> Tuple[List[Finding], Optional[FileError]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        return [], FileError(rel_path, f"Invalid JSON in composer.json: {exc}")

    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings, None

    pkg_map = {
        "microsoft/bingads": "DEP-PHP-BINGADS",
        "microsoft/msads": "DEP-PHP-MSADS",
    }
    for section_name in ("require", "require-dev"):
        section = data.get(section_name)
        if not isinstance(section, dict):
            continue
        for raw_key in section.keys():
            norm = str(raw_key).lower()
            if norm in pkg_map:
                lineno, line_txt = _find_json_key_line(raw_lines, str(raw_key))
                findings.append(_make_php_finding(pkg_map[norm], rel_path, lineno, line_txt))
    return findings, None


def _scan_composer_lock(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> Tuple[List[Finding], Optional[FileError]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        return [], FileError(rel_path, f"Invalid JSON in composer.lock: {exc}")

    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings, None

    pkg_map = {
        "microsoft/bingads": "DEP-PHP-BINGADS",
        "microsoft/msads": "DEP-PHP-MSADS",
    }
    search_idx = 0
    for section_name in ("packages", "packages-dev"):
        entries = data.get(section_name)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "")).lower()
            if name in pkg_map:
                pattern = re.compile(rf'"name"\s*:\s*"{re.escape(name)}"', re.IGNORECASE)
                lineno = 1
                line_txt = name
                for idx in range(search_idx, len(raw_lines)):
                    if pattern.search(raw_lines[idx]):
                        lineno = idx + 1
                        line_txt = raw_lines[idx]
                        search_idx = idx + 1
                        break
                findings.append(_make_php_finding(pkg_map[name], rel_path, lineno, line_txt))
    return findings, None


# ---- .NET dependency scanners ----

def _strip_xml_comments_preserve_lines(content: str) -> str:
    return re.sub(
        r"<!--.*?-->",
        lambda m: "\n" * m.group(0).count("\n"),
        content,
        flags=re.DOTALL,
    )


def _parse_xml_attrs(attr_text: str) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    for match in re.finditer(r"""([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*(["'])(.*?)\2""", attr_text):
        attrs[match.group(1).lower()] = match.group(3).strip()
    return attrs


def _make_net_finding(
    rel_path: str, lineno: int, snippet_raw: str, raw_version: Optional[str], resolved_version: Optional[str]
) -> Finding:
    severity = classify_sdk_version(resolved_version)
    if severity == "blocker":
        message = f"Microsoft.BingAds.SDK {resolved_version} uses SOAP (< 13.0.22)."
        fix = "Upgrade Microsoft.BingAds.SDK to 13.0.22 or later (latest 13.0.31)."
    elif severity == "ok":
        message = f"Microsoft.BingAds.SDK {resolved_version} uses REST (>= 13.0.22)."
        fix = "No package upgrade needed; verify no WCF/System.ServiceModel references remain."
    else:
        shown = raw_version if raw_version else "unspecified"
        message = f"Microsoft.BingAds.SDK version '{shown}' is floating, a range, or unresolved."
        fix = "Verify resolved Microsoft.BingAds.SDK version is >= 13.0.22 (latest 13.0.31)."

    return Finding(
        rule_id="DEP-NET-SDK",
        severity=severity,
        language="dotnet",
        file=rel_path,
        line=lineno,
        snippet=format_snippet(snippet_raw),
        message=message,
        fix=fix,
        doc=DOC_CSHARP,
    )


def _scan_msbuild_xml(content: str, raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    cleaned = _strip_xml_comments_preserve_lines(content)
    props: Dict[str, str] = {}
    for pg in re.finditer(r"<PropertyGroup\b[^>]*>(.*?)</PropertyGroup>", cleaned, re.DOTALL | re.IGNORECASE):
        for prop in re.finditer(r"<([A-Za-z_][A-Za-z0-9_.-]*)\b[^>]*>([^<]*)</\1>", pg.group(1)):
            props[prop.group(1).lower()] = prop.group(2).strip()

    findings: List[Finding] = []
    pkg_re = re.compile(
        r"<(PackageReference|PackageVersion)\b([^>]*?)(?:/>|>(.*?)</\1>)",
        re.DOTALL | re.IGNORECASE,
    )
    for match in pkg_re.finditer(cleaned):
        attrs = _parse_xml_attrs(match.group(2))
        pkg_id = attrs.get("include") or attrs.get("update") or ""
        if pkg_id.lower() != "microsoft.bingads.sdk":
            continue

        raw_ver: Optional[str] = attrs.get("version")
        report_offset = match.start()
        body = match.group(3) or ""
        if raw_ver is None and body:
            ver_m = re.search(r"<Version\b[^>]*>(.*?)</Version>", body, re.IGNORECASE | re.DOTALL)
            if ver_m:
                raw_ver = ver_m.group(1).strip()
                report_offset = match.start(3) + ver_m.start()

        resolved_ver = raw_ver
        if resolved_ver is not None:
            resolved_ver = re.sub(
                r"\$\(([^)]+)\)",
                lambda pm: props.get(pm.group(1).strip().lower(), pm.group(0)),
                resolved_ver,
            )

        lineno = cleaned[:report_offset].count("\n") + 1
        snippet_raw = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else match.group(0)
        findings.append(_make_net_finding(rel_path, lineno, snippet_raw, raw_ver, resolved_ver))
    return findings


def _scan_packages_config(content: str, raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    cleaned = _strip_xml_comments_preserve_lines(content)
    findings: List[Finding] = []
    for match in re.finditer(r"<package\b([^>]*?)/?>", cleaned, re.IGNORECASE | re.DOTALL):
        attrs = _parse_xml_attrs(match.group(1))
        if attrs.get("id", "").lower() != "microsoft.bingads.sdk":
            continue
        raw_ver = attrs.get("version")
        lineno = cleaned[: match.start()].count("\n") + 1
        snippet_raw = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else match.group(0)
        findings.append(_make_net_finding(rel_path, lineno, snippet_raw, raw_ver, raw_ver))
    return findings


def _scan_paket_dependencies(raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, raw_line in enumerate(raw_lines, start=1):
        code = re.split(r"(?:#|//)", raw_line, maxsplit=1)[0].strip()
        m = re.match(r"^nuget\s+Microsoft\.BingAds\.SDK(?:\s+(.*))?$", code, re.IGNORECASE)
        if not m:
            continue
        constraint = (m.group(1) or "").strip()
        # Strip Paket group/options after comma or spaces if exact version
        token = constraint.split(",")[0].strip()
        if token.startswith("="):
            token = token[1:].strip()
        # If multiple space-separated tokens (e.g., "~> 13.0"), leave as-is -> review
        findings.append(_make_net_finding(rel_path, lineno, raw_line, constraint or None, token or None))
    return findings


def _scan_paket_lock(raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, raw_line in enumerate(raw_lines, start=1):
        m = re.match(r"^\s*Microsoft\.BingAds\.SDK\s*\(([^)]+)\)", raw_line, re.IGNORECASE)
        if not m:
            continue
        raw_ver = m.group(1).strip()
        cleaned_ver = raw_ver[1:].strip() if raw_ver.startswith("=") else raw_ver
        findings.append(_make_net_finding(rel_path, lineno, raw_line, raw_ver, cleaned_ver))
    return findings


# ---- Java dependency scanners ----

def _make_java_finding(
    rel_path: str, lineno: int, snippet_raw: str, raw_version: Optional[str], resolved_version: Optional[str]
) -> Finding:
    severity = classify_sdk_version(resolved_version)
    if severity == "blocker":
        message = f"com.microsoft.bingads:microsoft.bingads {resolved_version} uses SOAP (< 13.0.22)."
        fix = "Upgrade com.microsoft.bingads:microsoft.bingads to 13.0.22 or later (latest 13.0.31)."
    elif severity == "ok":
        message = f"com.microsoft.bingads:microsoft.bingads {resolved_version} uses REST (>= 13.0.22)."
        fix = "No dependency upgrade needed; verify BindingProvider casts and getContext() usage."
    else:
        shown = raw_version if raw_version else "unspecified"
        message = f"com.microsoft.bingads:microsoft.bingads version '{shown}' is dynamic, a range, or unresolved."
        fix = "Verify resolved com.microsoft.bingads:microsoft.bingads version is >= 13.0.22 (latest 13.0.31)."

    return Finding(
        rule_id="DEP-JAVA-SDK",
        severity=severity,
        language="java",
        file=rel_path,
        line=lineno,
        snippet=format_snippet(snippet_raw),
        message=message,
        fix=fix,
        doc=DOC_JAVA,
    )


def _scan_pom_xml(content: str, raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    cleaned = _strip_xml_comments_preserve_lines(content)
    props: Dict[str, str] = {}
    for props_m in re.finditer(r"<properties\b[^>]*>(.*?)</properties>", cleaned, re.DOTALL | re.IGNORECASE):
        for p_m in re.finditer(r"<([A-Za-z0-9_.-]+)>([^<]*)</\1>", props_m.group(1)):
            props[p_m.group(1).strip()] = p_m.group(2).strip()

    findings: List[Finding] = []
    for dep_m in re.finditer(r"<dependency\b[^>]*>(.*?)</dependency>", cleaned, re.DOTALL | re.IGNORECASE):
        body = dep_m.group(1)
        g_m = re.search(r"<groupId\b[^>]*>\s*([^<\s]+)\s*</groupId>", body, re.IGNORECASE)
        a_m = re.search(r"<artifactId\b[^>]*>\s*([^<\s]+)\s*</artifactId>", body, re.IGNORECASE)
        if not g_m or not a_m:
            continue
        if g_m.group(1) != "com.microsoft.bingads" or a_m.group(1) != "microsoft.bingads":
            continue

        v_m = re.search(r"<version\b[^>]*>(.*?)</version>", body, re.IGNORECASE | re.DOTALL)
        if v_m:
            raw_ver: Optional[str] = v_m.group(1).strip()
            resolved_ver = re.sub(
                r"\$\{([^}]+)\}",
                lambda pm: props.get(pm.group(1).strip(), pm.group(0)),
                raw_ver,
            )
            offset = dep_m.start(1) + v_m.start()
        else:
            raw_ver = None
            resolved_ver = None
            offset = dep_m.start(1) + a_m.start()

        lineno = cleaned[:offset].count("\n") + 1
        snippet_raw = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else dep_m.group(0)
        findings.append(_make_java_finding(rel_path, lineno, snippet_raw, raw_ver, resolved_ver))
    return findings


def _strip_gradle_comments_preserve_lines(content: str) -> str:
    no_block = re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        content,
        flags=re.DOTALL,
    )
    return re.sub(r"(?m)(?:^|(?<=\s))//.*$", "", no_block)


def _resolve_gradle_var(raw_ver: Optional[str], local_vars: Dict[str, str]) -> Optional[str]:
    if raw_ver is None:
        return None
    stripped = raw_ver.strip()
    m = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", stripped)
    if m and m.group(1) in local_vars:
        return local_vars[m.group(1)]
    return stripped


def _scan_gradle(content: str, raw_lines: Sequence[str], rel_path: str) -> List[Finding]:
    cleaned = _strip_gradle_comments_preserve_lines(content)
    local_vars: Dict[str, str] = {}
    for var_m in re.finditer(
        r"""(?:^|[\s;{])(?:def|val|var|ext\.)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']([^"'\r\n]+)["']""",
        cleaned,
    ):
        local_vars[var_m.group(1)] = var_m.group(2).strip()

    findings: List[Finding] = []
    matched_lines: set[int] = set()

    coord_re = re.compile(
        r"""["']com\.microsoft\.bingads:microsoft\.bingads(?::([^"'\r\n]+))?["']"""
    )
    for m in coord_re.finditer(cleaned):
        raw_ver = m.group(1)
        resolved = _resolve_gradle_var(raw_ver, local_vars)
        lineno = cleaned[: m.start()].count("\n") + 1
        matched_lines.add(lineno)
        snippet_raw = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else m.group(0)
        findings.append(_make_java_finding(rel_path, lineno, snippet_raw, raw_ver, resolved))

    map_re = re.compile(
        r"""group\s*[:=]\s*["']com\.microsoft\.bingads["'][^;\r\n)]*?name\s*[:=]\s*["']microsoft\.bingads["'](?:[^;\r\n)]*?version\s*[:=]\s*["']([^"'\r\n]+)["'])?"""
    )
    for m in map_re.finditer(cleaned):
        lineno = cleaned[: m.start()].count("\n") + 1
        if lineno in matched_lines:
            continue
        raw_ver = m.group(1)
        resolved = _resolve_gradle_var(raw_ver, local_vars)
        snippet_raw = raw_lines[lineno - 1] if 0 < lineno <= len(raw_lines) else m.group(0)
        findings.append(_make_java_finding(rel_path, lineno, snippet_raw, raw_ver, resolved))

    return findings


def _scan_libs_versions_toml(
    content: str, raw_lines: Sequence[str], rel_path: str
) -> List[Finding]:
    versions: Dict[str, str] = {}
    section = ""
    findings: List[Finding] = []

    # First pass: gather [versions]
    for raw_line in raw_lines:
        code = _strip_toml_comment(raw_line).strip()
        if not code:
            continue
        sec_m = re.match(r"^\[([^\[\]]+)\]$", code)
        if sec_m:
            section = sec_m.group(1).strip()
            continue
        if section == "versions":
            kv_m = re.match(r"""^([A-Za-z0-9._-]+)\s*=\s*["']([^"']+)["']$""", code)
            if kv_m:
                versions[kv_m.group(1)] = kv_m.group(2).strip()

    # Second pass: scan [libraries]
    section = ""
    current_lib_lines: List[Tuple[int, str, str]] = []

    def _flush_subtable() -> None:
        if not current_lib_lines:
            return
        joined = "\n".join(c for _, c, _ in current_lib_lines)
        is_target = (
            re.search(r"""module\s*=\s*["']com\.microsoft\.bingads:microsoft\.bingads["']""", joined)
            or (
                re.search(r"""group\s*=\s*["']com\.microsoft\.bingads["']""", joined)
                and re.search(r"""name\s*=\s*["']microsoft\.bingads["']""", joined)
            )
        )
        if not is_target:
            return
        ver_ref_m = re.search(r"""version\.ref\s*=\s*["']([^"']+)["']""", joined)
        ver_m = re.search(r"""\bversion\s*=\s*["']([^"']+)["']""", joined)
        raw_ver: Optional[str] = None
        resolved: Optional[str] = None
        if ver_ref_m:
            raw_ver = ver_ref_m.group(1)
            resolved = versions.get(raw_ver)
        elif ver_m:
            raw_ver = ver_m.group(1)
            resolved = raw_ver
        first_lineno, _, first_raw = current_lib_lines[0]
        findings.append(_make_java_finding(rel_path, first_lineno, first_raw, raw_ver, resolved))

    for lineno, raw_line in enumerate(raw_lines, start=1):
        code = _strip_toml_comment(raw_line).strip()
        if not code:
            continue
        sec_m = re.match(r"^\[([^\[\]]+)\]$", code)
        if sec_m:
            _flush_subtable()
            current_lib_lines = []
            section = sec_m.group(1).strip()
            continue
        if section == "libraries":
            if "com.microsoft.bingads" in code and "microsoft.bingads" in code:
                ver_ref_m = re.search(r"""version\.ref\s*=\s*["']([^"']+)["']""", code)
                ver_m = re.search(r"""\bversion\s*=\s*["']([^"']+)["']""", code)
                raw_ver = None
                resolved = None
                if ver_ref_m:
                    raw_ver = ver_ref_m.group(1)
                    resolved = versions.get(raw_ver)
                elif ver_m:
                    raw_ver = ver_m.group(1)
                    resolved = raw_ver
                else:
                    coord_m = re.search(r"""com\.microsoft\.bingads:microsoft\.bingads:([^"'\s,}]+)""", code)
                    if coord_m:
                        raw_ver = coord_m.group(1)
                        resolved = raw_ver
                findings.append(_make_java_finding(rel_path, lineno, raw_line, raw_ver, resolved))
        elif section.startswith("libraries."):
            current_lib_lines.append((lineno, code, raw_line))

    _flush_subtable()
    return findings


def scan_dependencies(
    path: Path, rel_path: str, content: str, raw_lines: Sequence[str]
) -> Tuple[List[Finding], Optional[FileError]]:
    """Run dependency-file rules if path matches a known manifest/lockfile."""
    name = path.name
    name_lower = name.lower()
    suffix_lower = path.suffix.lower()

    # Python
    if _REQ_TXT_RE.match(name_lower) or suffix_lower == ".in":
        return _scan_requirements_lines(raw_lines, rel_path), None
    if name_lower == "pyproject.toml":
        return _scan_pyproject_toml(content, raw_lines, rel_path), None
    if name_lower == "setup.py":
        return _scan_setup_py(content, raw_lines, rel_path), None
    if name_lower == "setup.cfg":
        return _scan_setup_cfg(raw_lines, rel_path), None
    if name_lower == "pipfile":
        return _scan_pipfile(raw_lines, rel_path), None
    if name_lower == "pipfile.lock":
        return _scan_pipfile_lock(content, raw_lines, rel_path)
    if name_lower in ("poetry.lock", "uv.lock"):
        return _scan_lock_toml_packages(raw_lines, rel_path), None

    # PHP
    if name_lower == "composer.json":
        return _scan_composer_json(content, raw_lines, rel_path)
    if name_lower == "composer.lock":
        return _scan_composer_lock(content, raw_lines, rel_path)

    # .NET
    if suffix_lower in (".csproj", ".fsproj", ".vbproj") or name_lower == "directory.packages.props":
        return _scan_msbuild_xml(content, raw_lines, rel_path), None
    if name_lower == "packages.config":
        return _scan_packages_config(content, raw_lines, rel_path), None
    if name_lower == "paket.dependencies":
        return _scan_paket_dependencies(raw_lines, rel_path), None
    if name_lower == "paket.lock":
        return _scan_paket_lock(raw_lines, rel_path), None

    # Java
    if name_lower == "pom.xml":
        return _scan_pom_xml(content, raw_lines, rel_path), None
    if name_lower in ("build.gradle", "build.gradle.kts"):
        return _scan_gradle(content, raw_lines, rel_path), None
    if name_lower == "libs.versions.toml":
        return _scan_libs_versions_toml(content, raw_lines, rel_path), None

    return [], None
