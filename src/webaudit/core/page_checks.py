"""Passive checks on the start page's HTML and headers.

One GET request, no probing. Covers parts of OWASP Top 10:2025 that the basic
scan does not: outdated JavaScript libraries (A03), mixed content (A04),
missing Subresource Integrity (A08), framework banners and policy headers (A02)
and HTTP Basic authentication over plain HTTP (A07).
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from webaudit.core import http

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Library:
    """A client-side library and the oldest version without known, published flaws."""

    name: str
    tokens: tuple[str, ...]  # how it appears in a script URL
    fixed_in: tuple[int, ...] | None  # None: the whole line is end-of-life
    advisory: str
    severity: str = "medium"
    major: int | None = None  # only versions with this major number are this library
    skip_if: tuple[str, ...] = ()  # URL fragments that mean another library


LIBRARIES: tuple[Library, ...] = (
    Library(
        "jQuery UI",
        ("jquery-ui", "jqueryui", "jquery.ui"),
        (1, 13, 0),
        "CVE-2021-41182/41183/41184: XSS in several widget options",
    ),
    Library(
        "jQuery",
        ("jquery",),
        (3, 5, 0),
        "CVE-2020-11022/11023: XSS when passing HTML to jQuery DOM methods",
        skip_if=("jquery-ui", "jqueryui", "jquery.ui", "jquery-migrate", "jquery.validate"),
    ),
    Library(
        "Bootstrap",
        ("bootstrap",),
        (3, 4, 1),
        "CVE-2019-8331: XSS in tooltip and popover data-template",
        major=3,
    ),
    Library(
        "Bootstrap",
        ("bootstrap",),
        (4, 3, 1),
        "CVE-2019-8331: XSS in tooltip and popover data-template",
        major=4,
    ),
    Library(
        "AngularJS",
        ("angular.js", "angularjs", "angular"),
        None,
        "AngularJS 1.x reached end of life on 31 December 2021 and gets no security fixes",
        major=1,
    ),
    Library(
        "Lodash",
        ("lodash",),
        (4, 17, 21),
        "CVE-2021-23337: command injection through _.template",
    ),
    Library(
        "Moment.js",
        ("moment",),
        (2, 29, 4),
        "CVE-2022-31129: inefficient parsing (ReDoS) of user-supplied dates",
        severity="low",
    ),
)

_VERSION = r"v?(\d+\.\d+(?:\.\d+)?)"


def _version_in(src: str, token: str) -> tuple[int, ...] | None:
    """Find a version next to ``token`` in a script URL (path or ``?ver=``)."""
    lowered = src.lower()
    if token not in lowered:
        return None
    match = re.search(re.escape(token) + r"(?:\.js)?(?:[-@/_]|\.min[-.])" + _VERSION, lowered)
    if not match:  # version folder before the file name: /ui/1.12.1/jquery-ui.min.js
        match = re.search("/" + _VERSION + r"/[^/?#]*" + re.escape(token), lowered)
    if not match:
        query = parse_qs(urlparse(lowered).query)
        ver = (query.get("ver") or query.get("v") or [""])[0]
        match = re.fullmatch(_VERSION, ver) if ver else None
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def detect_libraries(script_urls: list[str]) -> list[dict[str, Any]]:
    """Return known-vulnerable or end-of-life libraries among ``script_urls``."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for src in script_urls:
        lowered = src.lower()
        for lib in LIBRARIES:
            if any(skip in lowered for skip in lib.skip_if):
                continue
            version = next((v for t in lib.tokens if (v := _version_in(src, t))), None)
            if version is None or (lib.major is not None and version[0] != lib.major):
                continue
            if lib.fixed_in is not None and version + (0,) * (3 - len(version)) >= lib.fixed_in:
                continue
            text = ".".join(map(str, version))
            found.setdefault(
                (lib.name, text),
                {
                    "name": lib.name,
                    "version": text,
                    "url": src,
                    "advisory": lib.advisory,
                    "fixed_in": ".".join(map(str, lib.fixed_in)) if lib.fixed_in else None,
                    "severity": lib.severity,
                },
            )
    return list(found.values())


@dataclass
class PageResult:
    url: str
    reachable: bool = False
    status: int | None = None
    powered_by: str | None = None
    generator: str | None = None
    referrer_policy: str | None = None
    permissions_policy: str | None = None
    basic_auth_over_http: bool = False
    mixed_content: list[dict[str, str]] = field(default_factory=list)
    missing_sri: list[str] = field(default_factory=list)
    libraries: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyse_page(url: str, status: int, headers: Any, body: str) -> PageResult:
    """Analyse one response. Pure function, so it is easy to test."""
    result = PageResult(url=url, reachable=True, status=status)
    result.powered_by = headers.get("X-Powered-By") or headers.get("X-AspNet-Version")
    result.referrer_policy = headers.get("Referrer-Policy")
    result.permissions_policy = headers.get("Permissions-Policy")
    auth = str(headers.get("WWW-Authenticate") or "")
    result.basic_auth_over_http = url.startswith("http://") and auth.lower().startswith("basic")

    soup = BeautifulSoup(body or "", "html.parser")
    meta = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    if meta and meta.get("content"):
        result.generator = str(meta["content"]).strip()[:120]

    origin = urlparse(url)
    scripts: list[str] = []
    for tag in soup.find_all(["script", "link", "iframe", "img"]):
        attr = "href" if tag.name == "link" else "src"
        raw = tag.get(attr)
        if not raw:
            continue
        if tag.name == "link" and "stylesheet" not in [r.lower() for r in tag.get("rel") or []]:
            continue
        full = urljoin(url, str(raw))
        parsed = urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if tag.name == "script":
            scripts.append(full)
        if origin.scheme == "https" and parsed.scheme == "http":
            kind = "passive" if tag.name == "img" else "active"
            result.mixed_content.append({"url": full, "element": tag.name, "kind": kind})
        cross_origin = parsed.netloc.lower() != origin.netloc.lower()
        if cross_origin and tag.name in ("script", "link") and not tag.get("integrity"):
            result.missing_sri.append(full)
    result.libraries = detect_libraries(scripts)
    return result


def check_page(url: str, timeout: float = 10) -> PageResult:
    """Fetch ``url`` once and analyse it. Never raises."""
    try:
        response = http.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        log.info("page checks could not fetch %s: %s", url, exc)
        return PageResult(url=url, error=str(exc))
    content_type = response.headers.get("Content-Type", "")
    body = response.text[:2_000_000] if "html" in content_type.lower() else ""
    return analyse_page(response.url or url, response.status_code, response.headers, body)
