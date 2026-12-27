"""Command-line interface: ``webaudit scan``, ``webaudit templates`` and ``webaudit gui``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from typing import Any

from webaudit import __version__

DISCLAIMER = "Only scan sites you own or have written permission to test."
FORMATS = ("text", "json", "html", "pdf", "txt", "sarif")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webaudit",
        description="Website security audit. " + DISCLAIMER,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="verbose logging (-vv for debug)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="scan a website",
        description="Scan a website. " + DISCLAIMER,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    scan.add_argument("target", help="domain or URL, for example example.com")
    scan.add_argument(
        "-p",
        "--profile",
        choices=("quick", "standard", "full"),
        default="quick",
        help="quick: passive checks, cookies, TLS; standard: + crawl and templates; "
        "full: + active probes (XSS, open redirect, SQL error signatures...)",
    )
    scan.add_argument(
        "--advanced", action="store_true", help="add the active probes to any profile"
    )

    crawl = scan.add_argument_group("crawling")
    crawl.add_argument("--crawl", action="store_true", help="crawl the site (on in standard/full)")
    crawl.add_argument("--depth", type=int, default=2, help="links to follow from the start page")
    crawl.add_argument("--max-pages", type=int, default=50, help="maximum pages to request")
    crawl.add_argument("--delay", type=float, default=0.0, help="seconds between crawl requests")
    crawl.add_argument(
        "--ignore-robots", action="store_true", help="crawl paths that robots.txt disallows"
    )

    auth = scan.add_argument_group("authenticated scanning")
    auth.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="'NAME: VALUE'",
        help="send this header to the target (repeatable), e.g. 'Authorization: Bearer ...'",
    )
    auth.add_argument(
        "-b",
        "--cookie",
        action="append",
        default=[],
        metavar="'NAME=VALUE'",
        help="send this cookie to the target (repeatable, or 'a=1; b=2')",
    )

    tpl = scan.add_argument_group("detection templates")
    tpl.add_argument(
        "--templates", action="store_true", help="run detection templates (on in standard/full)"
    )
    tpl.add_argument(
        "-t",
        "--template-dir",
        action="append",
        default=[],
        metavar="DIR",
        help="also load templates from this folder (repeatable; implies --templates)",
    )

    checks = scan.add_argument_group("other checks")
    checks.add_argument("--no-tls", action="store_true", help="skip the TLS checks")
    checks.add_argument("--no-cookies", action="store_true", help="skip the cookie checks")

    out = scan.add_argument_group("output")
    out.add_argument(
        "-f", "--format", choices=FORMATS, default="text", help="text prints a summary"
    )
    out.add_argument("-o", "--output", help="write the report to this file")
    out.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "info", "never"),
        default="never",
        help="exit with code 3 if a finding of this severity or worse is found (for CI)",
    )

    templates = sub.add_parser("templates", help="list or validate detection templates")
    tsub = templates.add_subparsers(dest="templates_command", required=True)
    tlist = tsub.add_parser("list", help="list built-in templates (and those in --dir)")
    tlist.add_argument("-t", "--template-dir", action="append", default=[], metavar="DIR")
    tval = tsub.add_parser("validate", help="check template files for errors")
    tval.add_argument("paths", nargs="+", help="template files or folders")

    sub.add_parser("owasp", help="show what each OWASP Top 10:2025 category checks")
    sub.add_parser("gui", help="open the desktop app (needs the [gui] extra)")
    return parser


def _cmd_owasp() -> int:
    from webaudit.core import owasp

    print(f"OWASP Top 10:{owasp.EDITION} coverage in webaudit-kit")
    print("A black-box scan sees only what a site exposes over HTTP; confirm findings manually.")
    for category in owasp.CATEGORIES:
        print()
        print(f"{category.label}")
        print(f"  Checks : {category.coverage}")
        print(f"  Limits : {category.limits}")
        print(f"  More   : {category.url}")
    return 0


def _print_summary(result: dict[str, Any]) -> None:
    from webaudit.core import owasp
    from webaudit.core.findings import collect_findings, severity_counts

    findings = collect_findings(result)
    counts = severity_counts(findings)
    print(f"URL:            {result['url']}")
    print(f"HTTP:           {result['http_code']} ({result['response_time']} ms)")
    print(f"HTTPS:          {'yes' if result['https'] else 'no'}")
    tls = result.get("tls") or {}
    if tls.get("reachable"):
        print(
            f"TLS:            {tls.get('protocol')}, trusted: {'yes' if tls.get('verified') else 'no'}"
        )
    pages = (result.get("crawl") or {}).get("pages")
    if pages is not None:
        print(f"Pages crawled:  {len(pages)}")
    if result.get("templates_run"):
        print(f"Templates run:  {result['templates_run']}")
    print(f"Security score: {result['score']}/100")
    print(
        "Findings:       " + ", ".join(f"{n} {level.value.lower()}" for level, n in counts.items())
    )
    print()
    print(f"OWASP Top 10:{owasp.EDITION}")
    for row in owasp.summarise(findings):
        worst = f"worst: {row.worst.value.lower()}" if row.worst else ""
        print(f"  {row.category.code}  {row.category.name:<40} {row.count:>3}  {worst}")
    print()
    for f in findings:
        code = f.owasp or "--"
        print(f"  [{f.severity.value.upper():<6}] {code}  {f.title}  ({f.location})")


def _options(args: argparse.Namespace) -> Any:
    from webaudit.core.http import parse_cookies, parse_headers
    from webaudit.core.runner import ScanOptions

    options = ScanOptions.profile(args.profile)
    options.crawl = options.crawl or args.crawl
    options.max_depth = args.depth
    options.max_pages = args.max_pages
    options.crawl_delay = args.delay
    options.respect_robots = not args.ignore_robots
    options.templates = options.templates or args.templates or bool(args.template_dir)
    options.template_dirs = list(args.template_dir)
    if args.advanced:
        options.advanced = ("all",)
    options.tls = not args.no_tls
    options.cookies = not args.no_cookies
    options.auth_headers = parse_headers(args.header)
    options.auth_cookies = parse_cookies(args.cookie)
    return options


def _cmd_scan(args: argparse.Namespace) -> int:
    from webaudit.core.findings import Severity, collect_findings
    from webaudit.core.runner import run_scan
    from webaudit.core.scan import ScanError
    from webaudit.core.templates import TemplateError

    try:
        options = _options(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        result = run_scan(args.target, options)
    except (ScanError, TemplateError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "text" and not args.output:
        _print_summary(result)
    elif args.format == "json" and not args.output:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    elif args.format == "sarif" and not args.output:
        from webaudit.reporting.sarif import to_sarif

        print(json.dumps(to_sarif(result), ensure_ascii=False, indent=2))
    else:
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
        print(f"Report written: {args.output}", file=sys.stderr)

    if args.fail_on != "never":
        threshold = Severity(args.fail_on.capitalize()).rank
        if any(f.severity.rank <= threshold for f in collect_findings(result)):
            return 3
    return 0


def _cmd_templates(args: argparse.Namespace) -> int:
    from pathlib import Path

    from webaudit.core.templates import TemplateError, load_file, load_templates

    if args.templates_command == "list":
        try:
            templates = load_templates(args.template_dir)
        except TemplateError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        for t in sorted(templates, key=lambda t: (t.severity, t.id)):
            print(f"{t.severity:<7} {t.id:<28} {t.name}")
        print(f"{len(templates)} template(s)")
        return 0

    files: list[Path] = []
    for item in map(Path, args.paths):
        files += sorted([*item.glob("*.yaml"), *item.glob("*.yml")]) if item.is_dir() else [item]
    errors = 0
    for path in files:
        try:
            template = load_file(path)
        except (TemplateError, OSError) as exc:
            errors += 1
            print(f"FAIL {exc}")
        else:
            print(f"ok   {path} ({template.id})")
    print(f"{len(files) - errors} valid, {errors} invalid")
    return 1 if errors or not files else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")

    if args.command == "gui":
        from webaudit.gui.app import main as gui_main

        return gui_main()
    if args.command == "templates":
        return _cmd_templates(args)
    if args.command == "owasp":
        return _cmd_owasp()
    return _cmd_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
