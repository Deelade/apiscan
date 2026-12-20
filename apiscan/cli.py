"""Command line interface for apiscan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import scan_path
from .formats import FORMATS, format_rules_text, render
from .models import ApiSpecError, SEVERITIES, SEVERITY_RANK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apiscan",
        description=(
            "Security auditor for OpenAPI 3.x and Swagger 2.0 specification "
            "JSON files."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"apiscan {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan", help="audit an OpenAPI 3.x or Swagger 2.0 JSON spec file"
    )
    scan.add_argument("spec", nargs="?", help="spec .json file to scan")
    scan.add_argument(
        "--spec",
        dest="spec_option",
        metavar="FILE",
        help="spec .json file to scan (alternative to the positional path)",
    )
    scan.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    scan.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    scan.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "scan":
        if args.spec and args.spec_option:
            parser.error("give either a positional spec file or --spec, not both")
        target = args.spec_option or args.spec
        if not target:
            parser.error("a spec file is required (positional or --spec)")

        try:
            result = scan_path(target)
        except ApiSpecError as exc:
            print(f"apiscan: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"apiscan: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
