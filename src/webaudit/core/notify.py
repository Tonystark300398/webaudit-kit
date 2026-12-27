"""Send a short scan summary to a chat webhook (Slack, Discord, Microsoft Teams or any JSON endpoint).

The message carries counts and the titles of the most severe findings, never
request or response evidence. It is sent with plain ``requests`` because the
webhook host is normally outside the scan scope.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

import requests

from webaudit import __version__
from webaudit.core.findings import Finding, severity_counts

log = logging.getLogger(__name__)

TIMEOUT = 10
MAX_LISTED = 10


class NotifyError(Exception):
    """The webhook URL is invalid or the endpoint refused the message."""


def build_message(
    result: dict[str, Any], findings: Iterable[Finding], new_only: bool = False
) -> dict[str, Any]:
    """The JSON body: ``text`` (Slack / Teams), ``content`` (Discord) and a ``webaudit`` block."""
    items = list(findings)
    counts = severity_counts(items)
    target = result.get("url", "")
    heading = f"webaudit-kit: {len(items)} {'new ' if new_only else ''}finding(s) on {target}"
    lines = [
        heading,
        f"Risk score {result.get('score', 0)}/100 | "
        + ", ".join(f"{n} {level.value.lower()}" for level, n in counts.items()),
    ]
    for finding in items[:MAX_LISTED]:
        lines.append(f"- [{finding.severity.value}] {finding.title} ({finding.location})")
    if len(items) > MAX_LISTED:
        lines.append(f"... and {len(items) - MAX_LISTED} more")
    text = "\n".join(lines)
    return {
        "text": text,
        "content": text[:1900],
        "webaudit": {
            "version": __version__,
            "target": target,
            "score": result.get("score", 0),
            "new_only": new_only,
            "counts": {level.value: n for level, n in counts.items()},
            "findings": [
                {
                    "severity": f.severity.value,
                    "title": f.title,
                    "location": f.location,
                    "owasp": f.owasp,
                }
                for f in items
            ],
        },
    }


def send_webhook(url: str, message: dict[str, Any]) -> int:
    """POST ``message`` as JSON to ``url`` (https, or http on localhost) and return the status."""
    parts = urlparse(url)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise NotifyError("the webhook URL must use https:// (http:// only for localhost)")
    try:
        response = requests.post(
            url,
            json=message,
            timeout=TIMEOUT,
            headers={"User-Agent": f"webaudit-kit/{__version__}"},
        )
    except requests.RequestException as exc:
        raise NotifyError(f"could not reach the webhook: {exc}") from exc
    if response.status_code >= 400:
        raise NotifyError(f"the webhook answered HTTP {response.status_code}")
    return response.status_code
