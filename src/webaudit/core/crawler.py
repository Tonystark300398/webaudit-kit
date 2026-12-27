"""Breadth-first crawler that maps a site within limits.

Stays on the start URL's origin (scheme, host and port), follows only HTML pages,
honours robots.txt by default, and stops at ``max_depth`` links from the start
page or after ``max_pages`` requests. It records each page's status, title, forms
and query parameters, and the ``Set-Cookie`` headers it sees, for the cookie checks.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

from webaudit.core import http

log = logging.getLogger(__name__)

SKIP_EXTENSIONS = frozenset(
    [
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".ico",
        ".bmp",
        ".tif",
        ".tiff",
        ".avif",
        ".css",
        ".js",
        ".mjs",
        ".map",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".rar",
        ".7z",
        ".tar",
        ".exe",
        ".dmg",
        ".msi",
        ".apk",
        ".iso",
        ".mp3",
        ".mp4",
        ".m4a",
        ".avi",
        ".mov",
        ".webm",
        ".ogg",
        ".wav",
        ".flac",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".csv",
    ]
)
LOGOUT_WORDS = ("logout", "log-out", "signout", "sign-out", "logoff")


@dataclass
class FormInfo:
    action: str
    method: str
    inputs: list[str]
    has_password: bool
    has_csrf_token: bool
    js_handled: bool = False  # no method and no action: submitted by JavaScript


@dataclass
class PageInfo:
    url: str
    depth: int
    status: int
    content_type: str
    title: str = ""
    params: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)


@dataclass
class CrawlResult:
    start_url: str
    pages: list[PageInfo] = field(default_factory=list)
    set_cookies: list[tuple[str, str]] = field(default_factory=list)  # (page url, header)
    endpoints: list[str] = field(default_factory=list)  # API URLs seen in rendered pages
    offsite_redirects: list[str] = field(default_factory=list)  # not followed
    skipped_by_robots: int = 0
    errors: int = 0
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["set_cookies"] = [list(item) for item in self.set_cookies]
        return data


_CSRF_HINTS = ("csrf", "xsrf", "token", "nonce", "authenticity", "__requestverification")


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


def _normalise(url: str, keep_routes: bool = False) -> str:
    """Drop the fragment, except single-page-app routes (``#/...``) when ``keep_routes``."""
    url, fragment = urldefrag(url)
    parsed = urlparse(url)
    path = parsed.path or "/"
    url = parsed._replace(path=path, params="").geturl()
    if keep_routes and fragment.startswith("/") and len(fragment) > 1:
        url += "#" + fragment
    return url


MAX_REDIRECTS = 5


def _get_same_origin(session: requests.Session, url: str, timeout: float) -> tuple[Any, str | None]:
    """GET ``url``, following redirects only while they stay on its origin.

    Returns ``(response, offsite_location)``; ``offsite_location`` is set when the
    chain left the origin, in which case the redirect is not followed.
    """
    for _ in range(MAX_REDIRECTS + 1):
        response = session.get(url, timeout=timeout, allow_redirects=False)
        location = response.headers.get("Location")
        if not (response.is_redirect and location):
            return response, None
        target = urljoin(url, location)
        if not _same_origin(target, url):
            return response, target
        url = target
    return response, None


def _wanted(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    path = parsed.path.lower()
    if any(path.endswith(ext) for ext in SKIP_EXTENSIONS):
        return False
    return not any(word in path for word in LOGOUT_WORDS)


def _set_cookie_headers(response: Any) -> list[str]:
    raw = getattr(getattr(response, "raw", None), "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def _parse_forms(soup: BeautifulSoup, page_url: str) -> list[FormInfo]:
    forms = []
    for form in soup.find_all("form"):
        inputs = [
            str(field.get("name"))
            for field in form.find_all(["input", "textarea", "select"])
            if field.get("name")
        ]
        types = [str(field.get("type", "")).lower() for field in form.find_all("input")]
        forms.append(
            FormInfo(
                action=urljoin(page_url, str(form.get("action") or page_url)),
                method=str(form.get("method") or "get").upper(),
                inputs=inputs,
                has_password="password" in types,
                has_csrf_token=any(hint in name.lower() for name in inputs for hint in _CSRF_HINTS),
                js_handled=not form.get("method") and not form.get("action"),
            )
        )
    return forms


def _links(soup: BeautifulSoup, page_url: str) -> list[str]:
    found = []
    for tag, attr in (("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src")):
        for element in soup.find_all(tag):
            value = element.get(attr)
            if value:
                found.append(urljoin(page_url, str(value).strip()))
    for form in soup.find_all("form"):
        if str(form.get("method") or "get").lower() == "get" and form.get("action"):
            found.append(urljoin(page_url, str(form.get("action"))))
    return found


def _robots(session: requests.Session, start_url: str, timeout: float) -> RobotFileParser | None:
    robots_url = urljoin(start_url, "/robots.txt")
    parser = RobotFileParser(robots_url)
    try:
        response = session.get(robots_url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.RequestException:
        return None
    if response.status_code != 200:
        return None
    parser.parse(response.text.splitlines())
    return parser


def crawl(
    start_url: str,
    max_depth: int = 2,
    max_pages: int = 50,
    respect_robots: bool = True,
    delay: float = 0.0,
    timeout: float = 10.0,
    renderer: Callable[[str], Any] | None = None,
) -> CrawlResult:
    """Crawl ``start_url`` breadth-first and return what was found.

    Args:
        start_url: first page; only URLs on the same origin are followed.
        max_depth: how many links away from the start page to go (0 = start page only).
        max_pages: upper bound on pages requested.
        respect_robots: skip URLs that robots.txt disallows for any user agent.
        delay: seconds to wait between requests.
        renderer: optional callable (for example :class:`webaudit.core.browser.BrowserRenderer`)
            that returns a rendered page with ``url``, ``status``, ``content_type`` and ``html``;
            used instead of a plain GET so links built by JavaScript are found.
    """
    if max_depth < 0 or max_pages < 1:
        raise ValueError("max_depth must be >= 0 and max_pages >= 1")
    session = http.new_session()
    start_url = _normalise(start_url)
    result = CrawlResult(start_url=start_url)
    robots = _robots(session, start_url, timeout) if respect_robots else None

    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    seen = {start_url}
    while queue:
        if len(result.pages) >= max_pages:
            result.truncated = True
            break
        url, depth = queue.popleft()
        if robots is not None and not robots.can_fetch(http.USER_AGENT, url):
            result.skipped_by_robots += 1
            continue
        if delay and result.pages:
            time.sleep(delay)
        keep = renderer is not None
        try:
            # Plain requests resolve redirects first (scope-checked at every hop), so the
            # browser never follows a redirect off the target.
            response, offsite = _get_same_origin(session, urldefrag(url)[0], timeout)
            result.set_cookies.extend((url, h) for h in _set_cookie_headers(response))
            if offsite:
                log.info("not following redirect off the site: %s -> %s", url, offsite)
                result.offsite_redirects.append(f"{url} -> {offsite}")
                continue
            final_url = _normalise(response.url, keep)
            if keep and "#" in url:
                final_url = _normalise(final_url.split("#")[0] + "#" + url.split("#", 1)[1], keep)
            status = response.status_code
            content_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
            body = response.text if "html" in content_type else ""
            if renderer is not None and "html" in content_type:
                rendered = renderer(final_url)
                if not _same_origin(rendered.url, start_url):
                    log.info("page navigated off the site in the browser: %s", rendered.url)
                    result.offsite_redirects.append(f"{final_url} -> {rendered.url}")
                    continue
                final_url, body = _normalise(rendered.url, keep), rendered.html
                status = rendered.status or status
                for endpoint in getattr(rendered, "endpoints", []):
                    if endpoint not in result.endpoints:
                        result.endpoints.append(endpoint)
        except http.RequestCancelled:
            raise
        except Exception as exc:  # requests or browser errors: skip the page
            log.debug("crawl request failed for %s: %s", url, exc)
            result.errors += 1
            continue

        page = PageInfo(
            url=final_url,
            depth=depth,
            status=status,
            content_type=content_type,
            params=sorted({p.split("=")[0] for p in urlparse(final_url).query.split("&") if p}),
        )
        result.pages.append(page)
        log.info("crawled [%s] %s", status, final_url)

        if "html" not in content_type or not _same_origin(final_url, start_url):
            continue
        soup = BeautifulSoup(body, "html.parser")
        page.title = soup.title.get_text(strip=True)[:200] if soup.title else ""
        page.forms = _parse_forms(soup, final_url)
        if depth >= max_depth:
            continue
        for link in _links(soup, final_url):
            link = _normalise(link, keep)
            if link not in seen and _same_origin(link, start_url) and _wanted(link):
                seen.add(link)
                queue.append((link, depth + 1))

    log.info(
        "crawl finished: %d page(s), %d skipped by robots.txt, %d error(s)",
        len(result.pages),
        result.skipped_by_robots,
        result.errors,
    )
    return result
