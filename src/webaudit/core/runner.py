"""One entry point that runs every enabled check and returns a single result dict.

The CLI and the desktop app both call :func:`run_scan`; each step's output goes
under its own key (``page``, ``recon``, ``crawl``, ``discovery``, ``cookies``,
``tls``, ``templates``, ``advanced``) next to the basic scan fields. Request and
response pairs that back up a finding are kept under ``exchanges``. Every request passes through the
scan controls in :mod:`webaudit.core.http` (rate limit, allow-list, stop).
"""

from __future__ import annotations

import contextlib
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from webaudit.core import http, scan
from webaudit.core.cookies import analyse_set_cookies, check_cookies
from webaudit.core.crawler import crawl
from webaudit.core.discovery import BUILTIN_WORDLIST, discover, load_wordlist
from webaudit.core.findings import collect_findings
from webaudit.core.page_checks import check_page
from webaudit.core.recon import analyse as recon_analyse
from webaudit.core.scoring import risk_score
from webaudit.core.templates import load_templates, run_templates
from webaudit.core.tls import check_tls

log = logging.getLogger(__name__)

ADVANCED_CHECKS = (
    "common_vulnerabilities_scan",
    "basic_xss_scan",
    "open_redirect_scan",
    "directory_listing_scan",
)
DEFAULT_RATE = 10.0  # requests per second


class ScanCancelled(Exception):
    """The scan was stopped before it finished."""


@dataclass
class ScanOptions:
    """What to run and how carefully. The defaults are the passive *quick* scan."""

    cookies: bool = True
    page: bool = True
    tls: bool = True
    crawl: bool = False
    max_depth: int = 2
    max_pages: int = 50
    respect_robots: bool = True
    crawl_delay: float = 0.0
    render_js: bool = False
    templates: bool = False
    template_dirs: list[str] = field(default_factory=list)
    advanced: tuple[str, ...] = ()  # names from ADVANCED_CHECKS, or ("all",)
    allow_form_submission: bool = False
    auth_headers: dict[str, str] = field(default_factory=dict)
    auth_cookies: dict[str, str] = field(default_factory=dict)
    rate: float | None = DEFAULT_RATE
    scope: list[str] = field(default_factory=list)
    recon: bool = True  # technologies, outdated JS libraries, WAF / CDN (one request)
    waf_probe: bool = False  # one extra inert attack-like request to see if a WAF blocks it
    discovery: bool = False  # look for unlinked files and folders from a wordlist
    wordlist: str = ""  # file with one path per line; empty = built-in list
    extensions: list[str] = field(default_factory=list)
    max_words: int = 5000
    evidence: bool = True  # keep redacted request/response pairs for findings

    @classmethod
    def profile(cls, name: str, **overrides: Any) -> ScanOptions:
        """``quick`` (passive), ``standard`` (+ crawl and templates) or ``full`` (+ active probes)."""
        presets: dict[str, dict[str, Any]] = {
            "quick": {},
            "standard": {"crawl": True, "templates": True, "discovery": True},
            "full": {
                "crawl": True,
                "templates": True,
                "discovery": True,
                "waf_probe": True,
                "advanced": ("all",),
            },
        }
        if name not in presets:
            raise ValueError(f"unknown profile {name!r}; choose quick, standard or full")
        return cls(**{**presets[name], **overrides})


Progress = Callable[[str], None]


def _target_host(target: str) -> str:
    text = target.strip()
    return (urlparse(text if "//" in text else f"//{text}").hostname or "").lower()


def run_scan(
    target: str,
    options: ScanOptions | None = None,
    progress: Progress | None = None,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    """Scan ``target`` with ``options`` and return the combined result.

    Raises:
        webaudit.core.scan.ScanError: the target is unreachable or outside ``options.scope``.
        webaudit.core.templates.TemplateError: a template folder holds an invalid file.
        webaudit.core.browser.BrowserUnavailable: ``render_js`` without Playwright.
        ScanCancelled: ``cancel`` was set.
    """
    options = options or ScanOptions()
    say = progress or (lambda _msg: None)
    if options.scope and not http.host_allowed(_target_host(target), options.scope):
        raise scan.ScanError(f"{target} is outside the allowed scope ({', '.join(options.scope)})")
    templates = load_templates(options.template_dirs) if options.templates else []
    words = load_wordlist(options.wordlist) if options.discovery and options.wordlist else None
    controls = http.Controls(
        rate=options.rate,
        scope=tuple(options.scope),
        cancel=cancel,
        capture=options.evidence,
        secret_headers=tuple(options.auth_headers),
    )

    def step(message: str) -> None:
        if controls.cancelled:
            raise ScanCancelled("scan stopped")
        say(message)

    with (
        http.controlled(controls),
        http.authenticated(options.auth_headers, options.auth_cookies) as auth,
    ):
        step("Running passive checks...")
        try:
            result = scan.run_basic_scan(target)
        except scan.ScanError:
            if controls.cancelled:
                raise ScanCancelled("scan stopped") from None
            raise
        url = result["url"]
        result["authenticated"] = auth is not None
        set_cookies: list[tuple[str, str]] = []
        crawled_urls: list[str] = []

        if options.page:
            step("Analysing the start page...")
            result["page"] = check_page(url).to_dict()

        if options.recon:
            step("Fingerprinting technologies and WAF / CDN...")
            try:
                result["recon"] = recon_analyse(url, probe_waf=options.waf_probe)
            except http.RequestCancelled:
                raise ScanCancelled("scan stopped") from None
            except Exception as exc:
                log.warning("recon failed: %s", exc)

        if options.crawl:
            step(
                "Crawling the site"
                + (" with a headless browser..." if options.render_js else "...")
            )
            with contextlib.ExitStack() as stack:
                renderer = None
                if options.render_js:
                    from webaudit.core.browser import BrowserRenderer

                    renderer = stack.enter_context(
                        BrowserRenderer(headers=options.auth_headers, cookies=options.auth_cookies)
                    )
                crawled = crawl(
                    url,
                    max_depth=options.max_depth,
                    max_pages=options.max_pages,
                    respect_robots=options.respect_robots,
                    delay=options.crawl_delay,
                    renderer=renderer,
                )
            result["crawl"] = crawled.to_dict()
            result["crawl"]["rendered_js"] = options.render_js
            set_cookies.extend(crawled.set_cookies)
            crawled_urls = [
                p.url for p in getattr(crawled, "pages", []) if "html" in (p.content_type or "")
            ]

        if options.discovery:
            count = len(words) if words is not None else len(BUILTIN_WORDLIST)
            step(f"Looking for unlinked files and folders ({count} words)...")
            result["discovery"] = discover(
                url, words, extensions=options.extensions, max_words=options.max_words
            )
            result["discovery"]["wordlist"] = options.wordlist or "built-in"

        if options.cookies:
            step("Checking cookies...")
            cookies = check_cookies(url) if not set_cookies else analyse_set_cookies(set_cookies)
            result["cookies"] = [c.to_dict() for c in cookies]

        if options.tls:
            step("Checking TLS...")
            result["tls"] = check_tls(url)

        if templates:
            step(f"Running {len(templates)} detection templates...")
            result["templates"] = run_templates(url, templates)
            result["templates_run"] = len(templates)

        if options.advanced:
            from webaudit.core.advanced import AdvancedScanner

            step(
                "Running active probes"
                + (" (form submission on)..." if options.allow_form_submission else "...")
            )
            scanner = AdvancedScanner(
                url,
                allow_forms=options.allow_form_submission,
                pages=crawled_urls,
                endpoints=list(getattr(crawled, "endpoints", []) or []),
            )
            if "all" in options.advanced:
                result["advanced"] = scanner.scan_all()
            else:
                for name in options.advanced:
                    if name not in ADVANCED_CHECKS:
                        raise ValueError(f"unknown advanced check {name!r}")
                    getattr(scanner, name)()
                result["advanced"] = scanner.results
            result["advanced"]["form_submission"] = options.allow_form_submission
            result["advanced"]["pages_probed"] = len(scanner._page_cache or [])

        if controls.cancelled:
            raise ScanCancelled("scan stopped")

    result["requests_sent"] = controls.requests_sent
    result["rate_limit"] = options.rate
    result["scope"] = list(options.scope)
    result["basic_score"] = result.get("score", 0)
    if options.evidence:
        # Keep only the exchanges a finding points at, so reports stay small.
        locations = {f.location for f in collect_findings(dict(result, exchanges={}))}
        locations |= {loc.rstrip("/") for loc in locations}
        result["exchanges"] = {u: r for u, r in controls.exchanges.items() if u in locations}
    result["score"] = risk_score(collect_findings(result))
    return result
