"""Availability check: online/offline, HTTP status code and response time."""

from __future__ import annotations

import logging
import time
from typing import TypedDict

import requests

from webaudit.core.http import DEFAULT_HEADERS, DEFAULT_TIMEOUT

log = logging.getLogger(__name__)


class StatusResult(TypedDict):
    url: str
    online: bool
    http_code: int | None
    response_time_ms: float | None


def check_status(url: str, timeout: float = DEFAULT_TIMEOUT) -> StatusResult:
    """Request ``url`` (following redirects) and report whether it answered.

    ``url`` in the result is the final URL after redirects. On any network
    error the site is reported offline with ``http_code`` 0.
    """
    result: StatusResult = {
        "url": url,
        "online": False,
        "http_code": None,
        "response_time_ms": None,
    }
    try:
        start = time.perf_counter()
        response = requests.get(url, timeout=timeout, allow_redirects=True, headers=DEFAULT_HEADERS)
        elapsed = time.perf_counter() - start
    except requests.exceptions.RequestException as exc:
        log.debug("status check failed for %s: %s", url, exc)
        result["http_code"] = 0
        return result

    result["url"] = response.url
    result["online"] = True
    result["http_code"] = response.status_code
    result["response_time_ms"] = round(elapsed * 1000, 2)
    return result
