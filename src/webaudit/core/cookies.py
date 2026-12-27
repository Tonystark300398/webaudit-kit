"""Cookie attribute checks: Secure, HttpOnly and SameSite on every Set-Cookie header."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests

from webaudit.core import http

log = logging.getLogger(__name__)

# Names that usually carry a session or credentials.
SENSITIVE_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember", "csrf", "xsrf")


@dataclass
class CookieInfo:
    name: str
    url: str
    secure: bool
    http_only: bool
    same_site: str | None
    domain: str | None = None
    path: str | None = None
    expires: str | None = None
    issues: list[str] = field(default_factory=list)

    @property
    def sensitive(self) -> bool:
        lower = self.name.lower()
        return any(hint in lower for hint in SENSITIVE_HINTS)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sensitive"] = self.sensitive
        return data


def parse_set_cookie(header: str, url: str) -> CookieInfo | None:
    """Parse one ``Set-Cookie`` header value. Returns None if it has no cookie name."""
    parts = [p.strip() for p in header.split(";")]
    name, sep, _value = parts[0].partition("=")
    if not sep or not name.strip():
        return None
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    same_site = attrs.get("samesite")
    info = CookieInfo(
        name=name.strip(),
        url=url,
        secure="secure" in attrs,
        http_only="httponly" in attrs,
        same_site=same_site.capitalize() if same_site else None,
        domain=attrs.get("domain") or None,
        path=attrs.get("path") or None,
        expires=attrs.get("expires") or attrs.get("max-age") or None,
    )
    https = urlparse(url).scheme == "https"
    if https and not info.secure:
        info.issues.append("missing Secure")
    if not info.http_only:
        info.issues.append("missing HttpOnly")
    if info.same_site is None:
        info.issues.append("missing SameSite")
    elif info.same_site == "None" and not info.secure:
        info.issues.append("SameSite=None without Secure")
    return info


def analyse_set_cookies(headers: Iterable[tuple[str, str]]) -> list[CookieInfo]:
    """Analyse ``(page url, Set-Cookie value)`` pairs; one entry per cookie name."""
    by_name: dict[str, CookieInfo] = {}
    for url, header in headers:
        info = parse_set_cookie(header, url)
        if info is not None and info.name not in by_name:
            by_name[info.name] = info
    return sorted(by_name.values(), key=lambda c: (not c.sensitive, c.name.lower()))


def set_cookie_headers(response: Any) -> list[str]:
    """All ``Set-Cookie`` values of a response (requests joins them otherwise)."""
    raw = getattr(getattr(response, "raw", None), "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def check_cookies(url: str, timeout: float = 10.0) -> list[CookieInfo]:
    """Request ``url`` and analyse the cookies it sets. Empty list on network errors."""
    try:
        response = http.get(url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.RequestException as exc:
        log.debug("cookie check failed for %s: %s", url, exc)
        return []
    return analyse_set_cookies((response.url, h) for h in set_cookie_headers(response))
