"""Shared HTTP settings, and scoped authentication for scans behind a login.

Checks call :func:`get` or :func:`new_session` instead of ``requests`` directly.
Without authentication these behave exactly like plain ``requests`` calls. Inside
``with authenticated(...)`` they attach the user's headers and cookies, but only
to the target host (and its subdomains): cookies are scoped to that domain and
the extra headers are removed when a redirect leaves it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests

from webaudit import __version__

USER_AGENT = f"webaudit-kit/{__version__} (+https://github.com/Tonystark300398/webaudit-kit)"
DEFAULT_HEADERS = {"User-Agent": USER_AGENT}
DEFAULT_TIMEOUT = 10.0


def _base_host(url_or_host: str) -> str:
    host = urlparse(url_or_host).hostname if "//" in url_or_host else url_or_host
    host = (host or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def in_scope(url: str, scope_host: str) -> bool:
    """True if ``url`` is on ``scope_host`` or one of its subdomains (``www.`` ignored)."""
    host = _base_host(url)
    base = _base_host(scope_host)
    return bool(host) and (host == base or host.endswith("." + base))


@dataclass
class AuthConfig:
    """Headers and cookies to send to the target. ``scope`` is fixed on first use."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    scope: str | None = None
    _session: ScopedSession | None = field(default=None, repr=False)

    def __bool__(self) -> bool:
        return bool(self.headers or self.cookies)

    def session(self) -> ScopedSession:
        if self._session is None:
            self._session = ScopedSession(self)
        return self._session


class ScopedSession(requests.Session):
    """A session that sends the auth headers and cookies only to the scoped host."""

    def __init__(self, auth: AuthConfig) -> None:
        super().__init__()
        self.auth_config = auth
        self.headers.update(DEFAULT_HEADERS)

    def _bind_scope(self, url: str) -> None:
        if self.auth_config.scope is None:
            self.auth_config.scope = _base_host(url)

    def _pin_cookies(self) -> None:
        """Re-apply the user's cookies so a Set-Cookie from the site cannot replace them."""
        scope = self.auth_config.scope or ""
        for name, value in self.auth_config.cookies.items():
            for cookie in [c for c in self.cookies if c.name == name]:
                self.cookies.clear(cookie.domain, cookie.path, cookie.name)
            # A domain without a leading dot still matches subdomains, never other sites.
            self.cookies.set(name, value, domain=scope, path="/")

    def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> Any:
        url_text = url.decode() if isinstance(url, bytes) else url
        self._bind_scope(url_text)
        headers = dict(kwargs.pop("headers", None) or {})
        if in_scope(url_text, self.auth_config.scope or ""):
            headers = {**self.auth_config.headers, **headers}
            self._pin_cookies()
        kwargs["headers"] = headers
        return super().request(method, url, *args, **kwargs)

    def rebuild_auth(self, prepared_request: Any, response: Any) -> None:
        super().rebuild_auth(prepared_request, response)
        if not in_scope(prepared_request.url, self.auth_config.scope or ""):
            for name in self.auth_config.headers:
                prepared_request.headers.pop(name, None)


_AUTH: ContextVar[AuthConfig | None] = ContextVar("webaudit_auth", default=None)


@contextmanager
def authenticated(
    headers: Mapping[str, str] | None = None, cookies: Mapping[str, str] | None = None
) -> Iterator[AuthConfig | None]:
    """Send ``headers`` and ``cookies`` with every request made inside the block.

    The scope is the host of the first request (the target). Does nothing when
    both are empty.
    """
    auth = AuthConfig(dict(headers or {}), dict(cookies or {}))
    token = _AUTH.set(auth if auth else None)
    try:
        yield _AUTH.get()
    finally:
        _AUTH.reset(token)


def current_auth() -> AuthConfig | None:
    return _AUTH.get()


def get(url: str, **kwargs: Any) -> requests.Response:
    """``requests.get`` with the default User-Agent, or the scoped session when authenticated."""
    auth = _AUTH.get()
    if auth is None:
        headers = {**DEFAULT_HEADERS, **(kwargs.pop("headers", None) or {})}
        return requests.get(url, headers=headers, **kwargs)
    return auth.session().get(url, **kwargs)


def new_session() -> requests.Session:
    """A session with the default User-Agent, scoped to the target when authenticated."""
    auth = _AUTH.get()
    if auth is not None:
        return auth.session()
    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    return session


def parse_headers(lines: Iterable[str]) -> dict[str, str]:
    """Parse ``"Name: value"`` strings. Raises ValueError on a malformed line."""
    headers: dict[str, str] = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip() or any(c.isspace() for c in name.strip()):
            raise ValueError(f"expected 'Name: value', got {line!r}")
        headers[name.strip()] = value.strip()
    return headers


def parse_cookies(items: Iterable[str]) -> dict[str, str]:
    """Parse ``"name=value"`` strings (also ``"a=1; b=2"``). Raises ValueError if malformed."""
    cookies: dict[str, str] = {}
    for item in items:
        for part in item.split(";"):
            part = part.strip()
            if not part:
                continue
            name, sep, value = part.partition("=")
            if not sep or not name.strip():
                raise ValueError(f"expected 'name=value', got {part!r}")
            cookies[name.strip()] = value.strip()
    return cookies
