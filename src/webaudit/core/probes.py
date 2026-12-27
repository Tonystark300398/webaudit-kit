"""Active probes for reflected XSS, SQL error disclosure and open redirects.

Design rules:

* **Indicators, not exploits.** Each probe sends one or two requests per
  parameter and inspects the response text. Nothing is executed in a browser and
  nothing is extracted.
* **Context-aware XSS.** A random marker is sent with the characters ``" ' <``.
  A reflection is reported only when the characters needed to break out of
  *that* context (HTML text, attribute or script) come back unencoded.
* **Differential SQL errors.** A database error message counts only when it is
  absent from the response to a harmless value and present after a quote.
* **POST forms are opt-in.** Submitting a form can create records or lock
  accounts, so POST points are skipped unless ``allow_post`` is set.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

log = logging.getLogger(__name__)

REDIRECT_HINTS = ("url", "redirect", "next", "return", "goto", "target", "dest", "continue")
REDIRECT_HOST = "webaudit-redirect-test.invalid"  # .invalid never resolves (RFC 2606)

SQL_ERRORS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"you have an error in your sql syntax",
        r"warning:\s*(?:mysql|mysqli|pg_|sqlite|oci)",
        r"unclosed quotation mark after the character string",
        r"quoted string not properly terminated",
        r"syntax error at or near",
        r"sqlstate\[\w+\]",
        r"\bORA-\d{5}\b",
        r"microsoft ole db provider for (?:sql server|odbc)",
        r"sqlite3?\.operationalerror",
        r"\bsqlite_error\b",
        r"sqlite_?exception",
        r"psycopg2?\.(?:errors\.)?\w*error",
        r"unterminated quoted string",
        r"mysql_fetch_(?:array|assoc|row)\(\)",
    )
)


@dataclass(frozen=True)
class InjectionPoint:
    method: str  # "GET" or "POST"
    url: str  # action URL without the tested parameter
    param: str
    base: dict[str, str] = field(default_factory=dict)  # other fields, sent unchanged
    page: str = ""  # page where the point was found

    def with_value(self, value: str) -> dict[str, str]:
        return {**self.base, self.param: value}


def _strip_query(url: str) -> tuple[str, dict[str, str]]:
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    return urlunparse(parsed._replace(query="", fragment="")), params


def collect_points(
    pages: Iterable[tuple[str, str]], limit_per_page: int = 15
) -> list[InjectionPoint]:
    """Query parameters and form fields from ``(url, html)`` pairs, without duplicates."""
    seen: set[tuple[str, str, str]] = set()
    points: list[InjectionPoint] = []

    def add(point: InjectionPoint, count: list[int]) -> None:
        key = (point.method, point.url, point.param)
        if key in seen or count[0] >= limit_per_page:
            return
        seen.add(key)
        points.append(point)
        count[0] += 1

    for page_url, html in pages:
        count = [0]
        bare, query = _strip_query(page_url)
        for name in query:
            add(
                InjectionPoint(
                    "GET", bare, name, {k: v for k, v in query.items() if k != name}, page_url
                ),
                count,
            )
        soup = BeautifulSoup(html or "", "html.parser")
        for link in soup.find_all("a", href=True):
            full = urljoin(page_url, str(link["href"]))
            if urlparse(full).netloc != urlparse(page_url).netloc or "?" not in full:
                continue
            bare_link, link_query = _strip_query(full)
            for name in link_query:
                rest = {k: v for k, v in link_query.items() if k != name}
                add(InjectionPoint("GET", bare_link, name, rest, page_url), count)
        for form in soup.find_all("form"):
            method = str(form.get("method") or "get").upper()
            method = "POST" if method == "POST" else "GET"
            action = urljoin(page_url, str(form.get("action") or page_url))
            if urlparse(action).netloc != urlparse(page_url).netloc:
                continue
            fields: dict[str, str] = {}
            testable: list[str] = []
            for tag in form.find_all(["input", "textarea", "select"]):
                raw_name = tag.get("name")
                if not raw_name:
                    continue
                field_name = str(raw_name)
                kind = str(tag.get("type") or "text").lower()
                if kind in ("submit", "button", "image", "reset", "file"):
                    continue
                fields[field_name] = str(tag.get("value") or ("1" if kind != "password" else ""))
                if kind not in ("hidden", "password", "checkbox", "radio"):
                    testable.append(field_name)
            for name in testable:
                rest = {k: v for k, v in fields.items() if k != name}
                add(InjectionPoint(method, action, name, rest, page_url), count)
    return points


def _send(
    session: requests.Session,
    point: InjectionPoint,
    value: str,
    timeout: float,
    allow_redirects: bool = True,
) -> requests.Response:
    data = point.with_value(value)
    if point.method == "POST":
        return session.post(point.url, data=data, timeout=timeout, allow_redirects=allow_redirects)
    return session.get(point.url, params=data, timeout=timeout, allow_redirects=allow_redirects)


def _context(body: str, index: int) -> tuple[str, str]:
    """Return (context, quote) of the reflection at ``index``: text, attribute or script."""
    before = body[:index]
    lower = before.lower()
    script_open = lower.rfind("<script")
    if script_open != -1 and lower.rfind("</script") < script_open:
        return "script", ""
    if lower.rfind("<!--") > lower.rfind("-->"):
        return "comment", ""
    tag_open = before.rfind("<")
    if tag_open > before.rfind(">"):
        match = re.search(r"=\s*([\"']?)[^\"'=<>]*$", before[tag_open:])
        return "attribute", match.group(1) if match else ""
    return "text", ""


def analyse_reflection(body: str, marker: str) -> dict[str, str] | None:
    """Decide whether a reflected ``marker + "\\"'<" + marker + "x>"`` is exploitable."""
    for match in re.finditer(re.escape(marker), body):
        context, quote = _context(body, match.start())
        tail = body[match.end() : match.end() + 12]
        survived = {ch for ch in "\"'<" if tail.startswith(ch) or ch in tail[:3]}
        exploitable = False
        if context == "text":
            exploitable = f"<{marker}x>" in body
        elif context == "attribute":
            exploitable = (quote and quote in survived) or (not quote and "<" in survived)
        elif context == "script":
            exploitable = bool(survived & {'"', "'"}) or "</script" in tail.lower()
            exploitable = exploitable or "<" in survived
        elif context == "comment":
            exploitable = "-->" in tail
        if exploitable:
            start = max(match.start() - 40, 0)
            return {
                "context": context,
                "evidence": body[start : match.end() + 20].replace("\n", " "),
            }
    return None


def probe_xss(
    session: requests.Session, point: InjectionPoint, timeout: float
) -> dict[str, Any] | None:
    marker = "wa" + secrets.token_hex(4)
    payload = f"{marker}\"'<{marker}x>"
    response = _send(session, point, payload, timeout)
    if "html" not in response.headers.get("Content-Type", "text/html").lower():
        return None
    result = analyse_reflection(response.text, marker)
    if not result:
        return None
    return {
        "url": point.url,
        "page": point.page,
        "method": point.method,
        "parameter": point.param,
        "payload": payload,
        **result,
    }


def _sql_errors(text: str) -> set[str]:
    return {p.pattern for p in SQL_ERRORS if p.search(text)}


def probe_sql(
    session: requests.Session, point: InjectionPoint, timeout: float
) -> dict[str, Any] | None:
    baseline = _sql_errors(_send(session, point, "1", timeout).text)
    for payload in ("'", '"'):
        errors = _sql_errors(_send(session, point, f"1{payload}", timeout).text) - baseline
        if errors:
            return {
                "url": point.url,
                "page": point.page,
                "method": point.method,
                "parameter": point.param,
                "payload": f"1{payload}",
                "signatures": sorted(errors),
            }
    return None


def probe_redirect(
    session: requests.Session, point: InjectionPoint, timeout: float
) -> dict[str, Any] | None:
    if not any(hint in point.param.lower() for hint in REDIRECT_HINTS):
        return None
    for payload in (f"https://{REDIRECT_HOST}/", f"//{REDIRECT_HOST}/"):
        response = _send(session, point, payload, timeout, allow_redirects=False)
        location = response.headers.get("Location", "")
        if response.status_code in (301, 302, 303, 307, 308) and REDIRECT_HOST in location:
            return {
                "url": point.url,
                "page": point.page,
                "method": point.method,
                "parameter": point.param,
                "payload": payload,
                "redirect_location": location,
                "status_code": response.status_code,
            }
    return None
