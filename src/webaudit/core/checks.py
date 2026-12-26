"""Basic security checks: HTTPS, security headers, directory listing, server banner."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from urllib.parse import urljoin, urlparse

import requests

from webaudit.core.http import DEFAULT_HEADERS

log = logging.getLogger(__name__)

SECURITY_HEADERS: tuple[str, ...] = (
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
)

DEFAULT_LISTING_PATHS: tuple[str, ...] = (
    "/admin/",
    "/uploads/",
    "/backup/",
    "/images/",
    "/static/",
    "/assets/",
    "/data/",
    "/files/",
    "/tmp/",  # noqa: S108  (a URL path on the target, not a local temp dir)
    "/log/",
    "/config/",
)

_LISTING_MARKERS: tuple[str, ...] = (
    "<title>index of",
    "<title>directory listing for",
    "parent directory",
    "name</a>",
    "last modified</a>",
    "size</a>",
    "description</a>",
    '<a href="?',
    "to parent directory",
    "[to parent directory]",
    "directory listing",
    "indexes.htm",
)


def check_https(url: str, timeout: float = 5) -> bool:
    """Return True if the site, opened over HTTPS, still ends up on HTTPS."""
    https_url = f"https://{urlparse(url).netloc}"
    try:
        response = requests.get(
            https_url, timeout=timeout, allow_redirects=True, headers=DEFAULT_HEADERS
        )
    except requests.exceptions.RequestException as exc:
        log.debug("HTTPS check failed for %s: %s", https_url, exc)
        return False
    return response.url.startswith("https://")


def check_headers(url: str, timeout: float = 5) -> dict[str, str | None]:
    """Return each security header's value, or None when it is missing.

    Returns an empty dict when the site cannot be reached.
    """
    try:
        response = requests.get(url, timeout=timeout, headers=DEFAULT_HEADERS)
    except requests.exceptions.RequestException as exc:
        log.debug("header check failed for %s: %s", url, exc)
        return {}
    return {name: response.headers.get(name) for name in SECURITY_HEADERS}


def _looks_like_listing(body: str) -> bool:
    content = body.lower()
    has_marker = any(marker in content for marker in _LISTING_MARKERS)
    is_normal_page = "<html" in content and "<body" in content and len(content) > 1000
    return has_marker and not is_normal_page


def check_directory_listing(
    url: str, paths: Iterable[str] | None = None, timeout: float = 3
) -> list[str]:
    """Return the URLs among ``paths`` that serve an auto-generated directory index."""
    exposed: list[str] = []
    for path in paths if paths is not None else DEFAULT_LISTING_PATHS:
        full_url = urljoin(url, path)
        try:
            response = requests.get(
                full_url, timeout=timeout, allow_redirects=False, headers=DEFAULT_HEADERS
            )
        except requests.exceptions.RequestException:
            continue
        if response.status_code == 200 and _looks_like_listing(response.text):
            exposed.append(full_url)
    return exposed


def check_server_version(url: str, timeout: float = 5) -> str | None:
    """Return the ``Server`` header, or None when it is absent or the site is down."""
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True, headers=DEFAULT_HEADERS)
    except requests.exceptions.RequestException as exc:
        log.debug("server check failed for %s: %s", url, exc)
        return None
    return response.headers.get("Server") or None
