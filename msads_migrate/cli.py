"""Command-line interface for msads-migrate (msm.py)."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path
from typing import Optional, Sequence

from .formatters import format_json, format_text
from .scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msm.py",
        description=(
            "Scan repositories for Microsoft Advertising (Bing Ads) v13 SOAP "
            "dependencies and code patterns ahead of the January 31, 2027 deprecation."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a file or repository for Microsoft Advertising SOAP dependencies and code.",
    )
    scan_parser.add_argument(
        "path",
        help="Path to the repository directory or file to scan.",
    )
    scan_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output report format (default: text).",
    )
    scan_parser.add_argument(
        "--out",
        default=None,
        help="Write report output to FILE instead of stdout.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["blocker", "fix", "review", "never"],
        default="blocker",
        help="Minimum severity that causes exit code 1 (default: blocker).",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern to exclude (repeatable).",
    )
    scan_parser.add_argument(
        "--max-file-mb",
        type=float,
        default=2.0,
        help="Skip files larger than this size in MB (default: 2).",
    )

    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    today: Optional[date] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        result = scan_path(
            args.path,
            excludes=args.exclude,
            max_file_mb=args.max_file_mb,
        )

        if args.format == "text":
            rendered = format_text(result, today=today)
        elif args.format == "json":
            rendered = format_json(result, today=today)
        else:  # pragma: no cover
            rendered = format_text(result, today=today)

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        if result.errors:
            for err in result.errors:
                sys.stderr.write(f"msads-migrate: error reading {err.file}: {err.error}\n")

        return 1 if result.should_fail(args.fail_on) else 0

    return 0  # pragma: no cover
