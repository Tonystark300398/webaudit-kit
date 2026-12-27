"""Optional headless-browser page renderer for the crawler (``pip install webaudit-kit[browser]``).

Single-page apps build links with JavaScript, so a plain HTML crawl misses them.
:class:`BrowserRenderer` loads each page in headless Chromium through Playwright
and hands the rendered HTML to the crawler. Every page load goes through the
scan controls (rate limit, allow-list, cancel). When an allow-list is set,
requests the page makes to other hosts are blocked too. The crawler resolves
redirects with plain requests first, so the browser only opens pages that stay on
the target. Same-origin XHR/fetch GET requests the page makes are reported as
``endpoints`` so the active probes can test API parameters.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any
from urllib.parse import urlparse

from webaudit.core import http

log = logging.getLogger(__name__)

INSTALL_HINT = 'pip install "webaudit-kit[browser]" && python -m playwright install chromium'


class BrowserUnavailable(RuntimeError):
    """Playwright or its Chromium build is not installed."""


@dataclass
class RenderedPage:
    url: str
    status: int
    content_type: str
    html: str
    endpoints: list[str] = field(default_factory=list)  # same-origin XHR/fetch GET URLs


class BrowserRenderer:
    """Context manager; call the instance with a URL to get a :class:`RenderedPage`."""

    def __init__(
        self,
        timeout: float = 20.0,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> None:
        self.timeout_ms = int(timeout * 1000)
        self.headers = dict(headers or {})
        self.cookies = dict(cookies or {})
        self._pw: Any = None
        self._browser: Any = None
        self._page: Any = None
        self._cookie_host: str | None = None
        self._requests: list[tuple[str, str, str]] = []  # (resource type, method, url)

    def __enter__(self) -> BrowserRenderer:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable(
                f"JavaScript crawling needs Playwright: {INSTALL_HINT}"
            ) from exc
        try:
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
        except Exception as exc:  # Playwright raises its own Error type
            if self._pw is not None:
                self._pw.stop()
            raise BrowserUnavailable(
                f"Could not start headless Chromium ({exc}). {INSTALL_HINT}"
            ) from exc
        context = self._browser.new_context(
            user_agent=http.USER_AGENT, extra_http_headers=self.headers, ignore_https_errors=True
        )
        controls = http.current_controls()
        if controls is not None and controls.scope:
            scope = controls.scope

            def guard(route: Any) -> None:
                host = urlparse(route.request.url).hostname or ""
                if http.host_allowed(host, scope):
                    route.continue_()
                else:
                    route.abort()

            context.route("**/*", guard)
        self._context = context
        self._page = context.new_page()
        self._page.on(
            "request",
            lambda request: self._requests.append(
                (request.resource_type, request.method, request.url)
            ),
        )
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            if self._pw is not None:
                self._pw.stop()

    def _add_cookies(self, url: str) -> None:
        host = urlparse(url).hostname
        if self.cookies and host and self._cookie_host is None:
            self._cookie_host = host
            self._context.add_cookies(
                [
                    {"name": k, "value": v, "domain": host, "path": "/"}
                    for k, v in self.cookies.items()
                ]
            )

    def __call__(self, url: str) -> RenderedPage:
        controls = http.current_controls()
        if controls is not None:
            controls.before(url)
        self._add_cookies(url)
        self._requests.clear()
        response = self._page.goto(url, wait_until="networkidle", timeout=self.timeout_ms)
        status = response.status if response is not None else 0
        content_type = (response.headers.get("content-type", "") if response else "").split(";")[0]
        origin = urlparse(url)
        endpoints = []
        for kind, method, request_url in self._requests:
            target = urlparse(request_url)
            if (
                kind in ("xhr", "fetch")
                and method == "GET"
                and (target.scheme, target.netloc) == (origin.scheme, origin.netloc)
                and request_url not in endpoints
            ):
                endpoints.append(request_url)
        return RenderedPage(
            self._page.url, status, content_type.strip().lower(), self._page.content(), endpoints
        )
