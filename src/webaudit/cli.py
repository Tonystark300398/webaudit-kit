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
FORMATS = ("text", "json", "html", "pdf", "txt", "sarif", "csv")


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
    safety = scan.add_argument_group("safety")
    safety.add_argument(
        "--allow-form-submission",
        action="store_true",
        help="let active probes submit POST forms (can create records or lock accounts; "
        "use on test systems)",
    )
    safety.add_argument(
        "--rate",
        type=float,
        default=10.0,
        help="maximum requests per second (0 = unlimited); slows down further on 429/503",
    )
    safety.add_argument(
        "--scope",
        action="append",
        default=[],
        metavar="HOST",
        help="only send requests to these hosts (example.com, *.example.com, 10.0.0.0/24); "
        "repeatable",
    )
    safety.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="do not ask for confirmation before submitting forms",
    )

    crawl = scan.add_argument_group("crawling")
    crawl.add_argument("--crawl", action="store_true", help="crawl the site (on in standard/full)")
    crawl.add_argument("--depth", type=int, default=2, help="links to follow from the start page")
    crawl.add_argument("--max-pages", type=int, default=50, help="maximum pages to request")
    crawl.add_argument("--delay", type=float, default=0.0, help="seconds between crawl requests")
    crawl.add_argument(
        "--render-js",
        action="store_true",
        help="crawl with headless Chromium to find links built by JavaScript "
        "(needs the [browser] extra)",
    )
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

    recon = scan.add_argument_group("recon and content discovery")
    recon.add_argument(
        "--no-recon",
        action="store_true",
        help="skip technology / outdated-library / WAF fingerprinting",
    )
    recon.add_argument(
        "--waf-probe",
        action="store_true",
        help="send one inert attack-like request to see if a WAF blocks it (on in full)",
    )
    recon.add_argument(
        "--discovery",
        action="store_true",
        help="look for unlinked files and folders (on in standard/full)",
    )
    recon.add_argument("--no-discovery", action="store_true", help="turn content discovery off")
    recon.add_argument(
        "--wordlist", metavar="FILE", help="wordlist for discovery (one path per line)"
    )
    recon.add_argument(
        "--extensions",
        default="",
        metavar="LIST",
        help="comma-separated extensions to try on each word, e.g. php,bak",
    )
    recon.add_argument(
        "--max-words", type=int, default=5000, help="maximum discovery requests (default 5000)"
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
        "--no-evidence",
        action="store_true",
        help="do not keep request/response pairs as evidence in the report",
    )
    out.add_argument(
        "--notify-webhook",
        metavar="URL",
        help="post a summary to a Slack / Discord / Teams / JSON webhook when the scan ends",
    )
    out.add_argument(
        "--notify-on",
        choices=("always", "findings", "new"),
        default="findings",
        help="when to post: always, when there are findings, or only new ones vs --baseline",
    )
    out.add_argument(
        "--baseline",
        metavar="REPORT.json",
        help="compare with an earlier JSON report; only new findings count for --fail-on",
    )
    out.add_argument(
        "--triage",
        metavar="FILE",
        help="triage file with findings marked false positive or accepted; they are hidden",
    )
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
    recon = result.get("recon") or {}
    if recon.get("technologies"):
        techs = ", ".join(f"{t['name']} {t['version']}".strip() for t in recon["technologies"][:8])
        print(f"Technologies:   {techs}")
    waf = (recon.get("waf") or {}).get("detected") or []
    if recon:
        print(f"WAF / CDN:      {', '.join(w['product'] for w in waf) or 'none seen'}")
    discovery = result.get("discovery") or {}
    if discovery:
        print(
            f"Discovery:      {len(discovery.get('hits') or [])} path(s) found "
            f"from {discovery.get('words_tried', 0)} tried"
        )
    print(f"Risk score:     {result['score']}/100")
    if result.get("requests_sent"):
        rate = result.get("rate_limit")
        limit = f", max {rate:g}/s" if rate else ""
        print(f"Requests sent:  {result['requests_sent']}{limit}")
    skipped = [w for w in (result.get("advanced") or {}).get("warnings", []) if "not tested" in w]
    for warning in skipped:
        print(f"Note:           {warning}")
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
    options.allow_form_submission = args.allow_form_submission
    options.render_js = args.render_js
    if args.rate < 0:
        raise ValueError("--rate must be 0 (unlimited) or more")
    options.rate = args.rate or None
    options.scope = list(args.scope)
    options.recon = not args.no_recon
    options.waf_probe = options.waf_probe or args.waf_probe
    options.discovery = (options.discovery or args.discovery or bool(args.wordlist)) and not (
        args.no_discovery
    )
    options.wordlist = args.wordlist or ""
    options.extensions = [e.strip() for e in args.extensions.split(",") if e.strip()]
    if args.max_words < 1:
        raise ValueError("--max-words must be at least 1")
    options.max_words = args.max_words
    options.evidence = not args.no_evidence
    if args.notify_on == "new" and not args.baseline:
        raise ValueError("--notify-on new needs --baseline")
    return options


def _confirm_forms(args: argparse.Namespace, options: Any) -> bool:
    if not (options.advanced and options.allow_form_submission) or args.yes:
        return True
    print(
        "Form submission is on: active probes will submit POST forms on "
        f"{args.target}. This can create records, send messages or lock accounts.",
        file=sys.stderr,
    )
    if not sys.stdin.isatty():
        print("Refusing without a terminal; add --yes to confirm.", file=sys.stderr)
        return False
    try:
        return input("Continue? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:  # stdin is a null device that still reports a terminal (Windows NUL)
        print("\nNo answer; add --yes to confirm.", file=sys.stderr)
        return False


def _cmd_scan(args: argparse.Namespace) -> int:
    from webaudit.core import baseline, triage
    from webaudit.core.browser import BrowserUnavailable
    from webaudit.core.findings import Severity, collect_findings
    from webaudit.core.runner import ScanCancelled, run_scan
    from webaudit.core.scan import ScanError
    from webaudit.core.templates import TemplateError

    try:
        options = _options(args)
        old = baseline.load_baseline(args.baseline) if args.baseline else None
        decisions = triage.TriageStore(args.triage) if args.triage else None
    except (ValueError, triage.TriageError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not _confirm_forms(args, options):
        return 2
    try:
        result = run_scan(args.target, options)
    except (ScanError, TemplateError, BrowserUnavailable) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, ScanCancelled):
        print("Scan stopped.", file=sys.stderr)
        return 130
    if decisions is not None:
        from webaudit.core.scoring import risk_score

        result["triage"] = decisions.as_dict()
        result["score"] = risk_score(collect_findings(result))
    findings = collect_findings(result)
    if old is not None:
        comparison = baseline.compare(findings, old)
        result["baseline"] = {"file": args.baseline, **comparison.to_dict()}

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

    if args.notify_webhook:
        _notify(args, result, findings)

    if old is not None:
        new_ids = set(result["baseline"]["new"])
        print(
            f"Baseline: {len(new_ids)} new, {result['baseline']['unchanged']} unchanged, "
            f"{len(result['baseline']['fixed'])} fixed",
            file=sys.stderr,
        )
    if args.fail_on != "never":
        from webaudit.core.scoring import fingerprint

        threshold = Severity(args.fail_on.capitalize()).rank
        counted = collect_findings(result)
        if old is not None:
            counted = [f for f in counted if fingerprint(f) in new_ids]
        if any(f.severity.rank <= threshold for f in counted):
            return 3
    return 0


def _notify(args: argparse.Namespace, result: dict[str, Any], findings: list[Any]) -> None:
    from webaudit.core.notify import NotifyError, build_message, send_webhook
    from webaudit.core.scoring import fingerprint

    listed = findings
    if args.notify_on == "new":
        new_ids = set((result.get("baseline") or {}).get("new") or [])
        listed = [f for f in findings if fingerprint(f) in new_ids]
    if args.notify_on != "always" and not listed:
        return
    try:
        send_webhook(
            args.notify_webhook, build_message(result, listed, new_only=args.notify_on == "new")
        )
        print("Webhook notified.", file=sys.stderr)
    except NotifyError as exc:
        print(f"Warning: {exc}", file=sys.stderr)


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
