"""Shared HTTP settings, and scoped authentication for scans behind a login.

Checks call :func:`get` or :func:`new_session` instead of ``requests`` directly,
so every request also passes through the scan :class:`Controls`: a rate limit
that backs off on 429/503, a host allow-list, and a cancel flag.
Without authentication these behave exactly like plain ``requests`` calls. Inside
``with authenticated(...)`` they attach the user's headers and cookies, but only
to the target host (and its subdomains): cookies are scoped to that domain and
the extra headers are removed when a redirect leaves it.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests

from webaudit import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"webaudit-kit/{__version__} (+https://github.com/Tonystark300398/webaudit-kit)"
DEFAULT_HEADERS = {"User-Agent": USER_AGENT}
DEFAULT_TIMEOUT = 10.0
MAX_EXCHANGES = 2000  # request/response pairs kept per scan as evidence
EXCHANGE_BODY = 2048  # characters of each response body kept
_SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
}
_TEXTUAL = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")


def redact_headers(headers: Mapping[str, str], extra: Iterable[str] = ()) -> dict[str, str]:
    """Copy ``headers`` with credentials replaced by ``[redacted]``."""
    secret = _SECRET_HEADERS | {h.lower() for h in extra}
    return {k: ("[redacted]" if k.lower() in secret else str(v)) for k, v in headers.items()}


def exchange_record(
    response: requests.Response, streamed: bool = False, extra_secret: Iterable[str] = ()
) -> dict[str, Any]:
    """A redacted, size-limited copy of one request and its response, for evidence."""
    request = response.request
    content_type = response.headers.get("Content-Type", "")
    body = ""
    if not streamed and any(t in content_type for t in _TEXTUAL):
        try:
            body = response.text[:EXCHANGE_BODY]
        except Exception:
            body = ""
    request_body = getattr(request, "body", None) if request is not None else None
    if isinstance(request_body, bytes):
        request_body = request_body.decode("utf-8", errors="replace")
    return {
        "request": {
            "method": getattr(request, "method", "GET") or "GET",
            "url": getattr(request, "url", response.url) or response.url,
            "headers": redact_headers(getattr(request, "headers", {}) or {}, extra_secret),
            "body": (request_body or "")[:EXCHANGE_BODY],
        },
        "response": {
            "status": response.status_code,
            "reason": response.reason or "",
            "headers": redact_headers(response.headers, extra_secret),
            "body": body,
            "truncated": bool(body) and len(response.content or b"") > EXCHANGE_BODY,
        },
    }


def _base_host(url_or_host: str) -> str:
    host = urlparse(url_or_host).hostname if "//" in url_or_host else url_or_host
    host = (host or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def in_scope(url: str, scope_host: str) -> bool:
    """True if ``url`` is on ``scope_host`` or one of its subdomains (``www.`` ignored)."""
    host = _base_host(url)
    base = _base_host(scope_host)
    return bool(host) and (host == base or host.endswith("." + base))


class RequestCancelled(requests.exceptions.RequestException):
    """The scan was stopped; raised instead of sending the request."""


class OutOfScope(requests.exceptions.InvalidURL):
    """The URL is outside the scan's allow-list; the request is not sent."""


def host_allowed(host: str, patterns: Iterable[str]) -> bool:
    """Match ``host`` against ``example.com``, ``*.example.com`` or ``10.0.0.0/24`` patterns.

    ``example.com`` also allows ``www.example.com``; ``*.example.com`` allows the
    domain and every subdomain; an IP address or CIDR range matches IP hosts.
    """
    host = (host or "").lower().rstrip(".").strip("[]")
    for raw in patterns:
        pattern = raw.strip().lower().rstrip(".")
        if not pattern:
            continue
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            network = None
        if network is not None:
            try:
                if ipaddress.ip_address(host) in network:
                    return True
            except ValueError:
                pass
            continue
        if pattern.startswith("*."):
            base = pattern[2:]
            if host == base or host.endswith("." + base):
                return True
        elif host in (pattern, "www." + pattern):
            return True
    return False


@dataclass
class Controls:
    """Per-scan limits applied before and after every request."""

    rate: float | None = None  # requests per second; None = unlimited
    scope: tuple[str, ...] = ()  # host patterns; empty = no allow-list
    cancel: threading.Event | None = None
    max_backoff: float = 30.0
    requests_sent: int = 0
    capture: bool = True  # keep request/response pairs as evidence
    secret_headers: tuple[str, ...] = ()  # extra header names to redact
    exchanges: OrderedDict[str, dict[str, Any]] = field(default_factory=OrderedDict, repr=False)
    backoff: float = 0.0
    _next_at: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def cancelled(self) -> bool:
        return bool(self.cancel and self.cancel.is_set())

    def _sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            if self.cancelled:
                raise RequestCancelled("scan stopped")
            time.sleep(min(left, 0.2))

    def check_url(self, url: str) -> None:
        if self.cancelled:
            raise RequestCancelled("scan stopped")
        if self.scope and not host_allowed(urlparse(url).hostname or "", self.scope):
            log.warning("blocked out-of-scope request: %s", url)
            raise OutOfScope(f"{url} is outside the allowed scope")

    def before(self, url: str) -> None:
        self.check_url(url)
        interval = (1.0 / self.rate) if self.rate else 0.0
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_at)
            self._next_at = start + max(interval, self.backoff)
            self.requests_sent += 1
        if start > now:
            self._sleep(start - now)

    def after(self, response: requests.Response) -> None:
        if response.status_code in (429, 503):
            retry = str(response.headers.get("Retry-After", ""))
            wait = float(retry) if retry.isdigit() else max(self.backoff * 2, 1.0)
            self.backoff = min(wait, self.max_backoff)
            log.warning(
                "server answered %s; slowing down to one request every %.1fs",
                response.status_code,
                self.backoff,
            )
        elif self.backoff:
            self.backoff = self.backoff / 2 if self.backoff > 0.5 else 0.0

    def record(self, url: str, response: requests.Response, streamed: bool = False) -> None:
        """Keep a redacted copy of this exchange, keyed by requested and final URL."""
        if not self.capture:
            return
        try:
            record = exchange_record(response, streamed, self.secret_headers)
        except Exception as exc:
            log.debug("could not record exchange for %s: %s", url, exc)
            return
        with self._lock:
            for key in dict.fromkeys((url, response.url or url)):
                self.exchanges[key] = record
                self.exchanges.move_to_end(key)
            while len(self.exchanges) > MAX_EXCHANGES:
                self.exchanges.popitem(last=False)


_CONTROLS: ContextVar[Controls | None] = ContextVar("webaudit_controls", default=None)


def note_body(url: str, body: str) -> None:
    """Add the body of a streamed response, read later by the caller, to its evidence record."""
    controls = _CONTROLS.get()
    if controls is None:
        return
    record = controls.exchanges.get(url)
    if record is not None and not record["response"]["body"]:
        record["response"]["body"] = body[:EXCHANGE_BODY]
        record["response"]["truncated"] = len(body) > EXCHANGE_BODY


@contextmanager
def controlled(controls: Controls) -> Iterator[Controls]:
    """Apply ``controls`` to every request made inside the block."""
    token = _CONTROLS.set(controls)
    try:
        yield controls
    finally:
        _CONTROLS.reset(token)


def current_controls() -> Controls | None:
    return _CONTROLS.get()


def _send(send: Any, method: str, url: str, **kwargs: Any) -> requests.Response:
    controls = _CONTROLS.get()
    if controls is not None:
        controls.before(url)
    response = send(method, url, **kwargs)
    if controls is not None:
        controls.after(response)
        controls.record(url, response, streamed=bool(kwargs.get("stream")))
    return response


class ControlledSession(requests.Session):
    """A session whose requests pass through the current :class:`Controls`."""

    def __init__(self) -> None:
        super().__init__()
        self.headers.update(DEFAULT_HEADERS)

    def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> Any:
        url_text = url.decode() if isinstance(url, bytes) else url
        method_text = method.decode() if isinstance(method, bytes) else method
        parent = super().request
        return _send(lambda m, u, **kw: parent(m, u, *args, **kw), method_text, url_text, **kwargs)

    def send(self, request: Any, **kwargs: Any) -> Any:
        # Every hop, including redirects requests follows itself, must stay in scope.
        # (Checking in rebuild_auth would also block redirects that are only read,
        # because requests prepares the next hop even with allow_redirects=False.)
        controls = _CONTROLS.get()
        if controls is not None:
            controls.check_url(request.url)
        return super().send(request, **kwargs)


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


class ScopedSession(ControlledSession):
    """A session that sends the auth headers and cookies only to the scoped host."""

    def __init__(self, auth: AuthConfig) -> None:
        super().__init__()
        self.auth_config = auth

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
        return _send(
            lambda _m, u, **kw: requests.get(u, **kw), "GET", url, headers=headers, **kwargs
        )
    return auth.session().get(url, **kwargs)


def new_session() -> requests.Session:
    """A session with the default User-Agent, scoped to the target when authenticated."""
    auth = _AUTH.get()
    if auth is not None:
        return auth.session()
    return ControlledSession()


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
