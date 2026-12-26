"""Command-line interface: ``webaudit scan <target>`` and ``webaudit gui``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from typing import Any

from webaudit import __version__

DISCLAIMER = "Only scan sites you own or have written permission to test."


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webaudit",
        description="Basic website security audit. " + DISCLAIMER,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="verbose logging (-vv for debug)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a website")
    scan.add_argument("target", help="domain or URL, for example example.com")
    scan.add_argument(
        "--advanced",
        action="store_true",
        help="also run the advanced checks (XSS, open redirect, sensitive files, ...)",
    )
    scan.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "html", "pdf", "txt"),
        default="text",
        help="output format (default: text summary on stdout)",
    )
    scan.add_argument("-o", "--output", help="write the report to this file")

    sub.add_parser("gui", help="open the desktop app (needs the [gui] extra)")
    return parser


def _print_summary(result: dict[str, Any]) -> None:
    print(f"URL:            {result['url']}")
    print(f"HTTP:           {result['http_code']} ({result['response_time']} ms)")
    print(f"HTTPS:          {'yes' if result['https'] else 'no'}")
    print(f"Security score: {result['score']}/100")
    print("Security headers:")
    for name, value in result["headers"].items():
        print(f"  [{'x' if value else ' '}] {name}")
    if result["directory_listing"]:
        print("Directory listings:")
        for url in result["directory_listing"]:
            print(f"  - {url}")
    print("Warnings:")
    for warning in result["warnings"]:
        print(f"  {warning}")
    if result["recommendations"]:
        print("Recommendations:")
        for rec in result["recommendations"]:
            print(f"  {rec}")
    advanced = result.get("advanced")
    if advanced:
        print("Advanced:")
        for key in ("common_vulns", "xss_vulnerabilities", "open_redirects", "directory_listing"):
            print(f"  {key}: {len(advanced.get(key, []))}")


def _cmd_scan(args: argparse.Namespace) -> int:
    from webaudit.core.scan import ScanError, run_basic_scan

    try:
        result = run_basic_scan(args.target)
    except ScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.advanced:
        from webaudit.core.advanced import AdvancedScanner

        result["advanced"] = AdvancedScanner(result["url"]).scan_all()

    if args.format == "text" and not args.output:
        _print_summary(result)
        return 0
    if args.format == "json" and not args.output:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0

    from webaudit.reporting.exporter import ExportError, ReportExporter

    if not args.output:
        print(f"Format {args.format} needs --output <file>.", file=sys.stderr)
        return 2
    file_type = "txt" if args.format == "text" else args.format
    try:
        ReportExporter(result).export_report(args.output, file_type)
    except ExportError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Report written: {args.output}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")

    if args.command == "gui":
        from webaudit.gui.app import main as gui_main

        return gui_main()
    return _cmd_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
