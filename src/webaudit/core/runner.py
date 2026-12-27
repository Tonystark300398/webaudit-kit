"""One entry point that runs every enabled check and returns a single result dict.

The CLI and the desktop app both call :func:`run_scan`; each step's output goes
under its own key (``cookies``, ``tls``, ``crawl``, ``templates``, ``advanced``)
next to the basic scan fields.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from webaudit.core import http, scan
from webaudit.core.cookies import analyse_set_cookies, check_cookies
from webaudit.core.crawler import crawl
from webaudit.core.page_checks import check_page
from webaudit.core.templates import load_templates, run_templates
from webaudit.core.tls import check_tls

log = logging.getLogger(__name__)

ADVANCED_CHECKS = (
    "common_vulnerabilities_scan",
    "basic_xss_scan",
    "open_redirect_scan",
    "directory_listing_scan",
)


@dataclass
class ScanOptions:
    """What to run. The defaults are the passive *quick* scan."""

    cookies: bool = True
    page: bool = True
    tls: bool = True
    crawl: bool = False
    max_depth: int = 2
    max_pages: int = 50
    respect_robots: bool = True
    crawl_delay: float = 0.0
    templates: bool = False
    template_dirs: list[str] = field(default_factory=list)
    advanced: tuple[str, ...] = ()  # names from ADVANCED_CHECKS, or ("all",)
    auth_headers: dict[str, str] = field(default_factory=dict)
    auth_cookies: dict[str, str] = field(default_factory=dict)

    @classmethod
    def profile(cls, name: str, **overrides: Any) -> ScanOptions:
        """``quick`` (passive), ``standard`` (+ crawl and templates) or ``full`` (+ active probes)."""
        presets: dict[str, dict[str, Any]] = {
            "quick": {},
            "standard": {"crawl": True, "templates": True},
            "full": {"crawl": True, "templates": True, "advanced": ("all",)},
        }
        if name not in presets:
            raise ValueError(f"unknown profile {name!r}; choose quick, standard or full")
        return cls(**{**presets[name], **overrides})


Progress = Callable[[str], None]


def run_scan(
    target: str, options: ScanOptions | None = None, progress: Progress | None = None
) -> dict[str, Any]:
    """Scan ``target`` with ``options`` and return the combined result.

    Raises:
        webaudit.core.scan.ScanError: the target is unreachable.
        webaudit.core.templates.TemplateError: a template folder holds an invalid file.
    """
    options = options or ScanOptions()
    say = progress or (lambda _msg: None)
    templates = load_templates(options.template_dirs) if options.templates else []

    with http.authenticated(options.auth_headers, options.auth_cookies) as auth:
        say("Running passive checks...")
        result = scan.run_basic_scan(target)
        url = result["url"]
        result["authenticated"] = auth is not None
        set_cookies: list[tuple[str, str]] = []

        if options.page:
            say("Analysing the start page...")
            result["page"] = check_page(url).to_dict()

        if options.crawl:
            say("Crawling the site...")
            crawled = crawl(
                url,
                max_depth=options.max_depth,
                max_pages=options.max_pages,
                respect_robots=options.respect_robots,
                delay=options.crawl_delay,
            )
            result["crawl"] = crawled.to_dict()
            set_cookies.extend(crawled.set_cookies)

        if options.cookies:
            say("Checking cookies...")
            cookies = check_cookies(url) if not set_cookies else analyse_set_cookies(set_cookies)
            result["cookies"] = [c.to_dict() for c in cookies]

        if options.tls:
            say("Checking TLS...")
            result["tls"] = check_tls(url)

        if templates:
            say(f"Running {len(templates)} detection templates...")
            result["templates"] = run_templates(url, templates)
            result["templates_run"] = len(templates)

        if options.advanced:
            from webaudit.core.advanced import AdvancedScanner

            say("Running active probes...")
            scanner = AdvancedScanner(url)
            if "all" in options.advanced:
                result["advanced"] = scanner.scan_all()
            else:
                for name in options.advanced:
                    if name not in ADVANCED_CHECKS:
                        raise ValueError(f"unknown advanced check {name!r}")
                    getattr(scanner, name)()
                result["advanced"] = scanner.results
    return result
