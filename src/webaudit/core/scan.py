"""Basic scan: run every basic check on a target and score the result.

This module has no GUI dependency; the desktop app and the CLI both call
:func:`run_basic_scan`.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from typing import Any

import requests

from webaudit.core.checks import (
    SECURITY_HEADERS,
    check_directory_listing,
    check_headers,
    check_https,
    check_server_version,
)
from webaudit.core.http import DEFAULT_HEADERS
from webaudit.core.status import check_status

log = logging.getLogger(__name__)

Headers = Mapping[str, str | None]

# Points per category; they add up to 100.
HTTPS_POINTS = 30
HEADER_POINTS = 10  # per header in SECURITY_HEADERS (4 headers -> 40)
NO_LISTING_POINTS = 15
SERVER_HIDDEN_POINTS = 15


class ScanError(Exception):
    """Raised when a target cannot be scanned (for example it is unreachable)."""


def _candidate_urls(target: str) -> list[str]:
    target = target.strip().lower()
    if target.startswith(("http://", "https://")):
        return [target] if target.endswith("/") else [target, target + "/"]
    hosts = [target] if target.startswith("www.") else [target, "www." + target]
    return [
        f"{scheme}://{host}{slash}"
        for host in hosts
        for scheme in ("http", "https")
        for slash in ("", "/")
    ]


def normalize_url(target: str, timeout: float = 8) -> str | None:
    """Turn a domain or URL into the first reachable URL, after redirects.

    Bare domains are tried with and without ``www.`` over HTTP and HTTPS.
    Returns None when nothing answers.
    """
    for url in _candidate_urls(target):
        try:
            response = requests.get(
                url, timeout=timeout, allow_redirects=True, headers=DEFAULT_HEADERS
            )
            return response.url
        except requests.exceptions.SSLError:
            if url.startswith("https://"):
                try:
                    response = requests.get(
                        url.replace("https://", "http://", 1),
                        timeout=timeout,
                        allow_redirects=True,
                        headers=DEFAULT_HEADERS,
                    )
                    return response.url
                except requests.exceptions.RequestException:
                    continue
        except requests.exceptions.RequestException:
            continue
    return None


def _server_exposed(server: str | None) -> bool:
    if not server:
        return False
    return server.strip().lower() not in {"none", "undefined", "unknown"}


def calculate_security_score(
    https_ok: bool, headers: Headers, dirs: list[str], server: str | None
) -> tuple[float, int, int]:
    """Return ``(percent, total_points, achieved_points)`` for the basic checks."""
    total = (
        HTTPS_POINTS
        + HEADER_POINTS * len(SECURITY_HEADERS)
        + NO_LISTING_POINTS
        + SERVER_HIDDEN_POINTS
    )
    achieved = 0
    if https_ok:
        achieved += HTTPS_POINTS
    achieved += HEADER_POINTS * sum(1 for name in SECURITY_HEADERS if headers.get(name))
    if not dirs:
        achieved += NO_LISTING_POINTS
    if not _server_exposed(server):
        achieved += SERVER_HIDDEN_POINTS
    elif "/" in (server or ""):
        achieved += 5  # name and version disclosed
    else:
        achieved += 10  # name only
    return round(achieved / total * 100, 1), total, achieved


def generate_recommendations(
    https_ok: bool, headers: Headers, dirs: list[str], server: str | None
) -> list[str]:
    """Return human-readable fixes, in Vietnamese, for what the checks found."""
    recommendations: list[str] = []
    if not https_ok:
        recommendations.append("🔸 Thiết lập HTTPS (SSL Certificate)")
    for name, value in headers.items():
        if value:
            continue
        if name == "Strict-Transport-Security":
            recommendations.append(f"🔸 Thêm header: {name} (bảo vệ chuyển hướng HTTPS)")
        elif name == "Content-Security-Policy":
            recommendations.append(f"🔸 Thêm header: {name} (chống XSS)")
        else:
            recommendations.append(f"🔸 Thêm header: {name}")
    if dirs:
        recommendations.append("🔸 Tắt Directory Listing trong server config")
    if server and "/" in server:
        recommendations.append("🔸 Ẩn server version trong cấu hình")
    return recommendations


def generate_warnings(
    https_ok: bool, headers: Headers, dirs: list[str], server: str | None
) -> list[str]:
    """Return security warnings, in Vietnamese, for what the checks found."""
    warnings: list[str] = []
    if not https_ok:
        warnings.append("❌ Không dùng HTTPS — Dữ liệu truyền đi không được mã hóa.")
    warnings.extend(
        f"❌ Thiếu Header bảo mật: {name}" for name, value in headers.items() if value is None
    )
    if dirs:
        warnings.append("⚠️ Directory Listing đang bật — Lộ cấu trúc thư mục và file nhạy cảm.")
    if _server_exposed(server):
        warnings.append(f"⚠️ Lộ phiên bản máy chủ ({server}) — Dễ bị dò CVE đúng phiên bản.")
    return warnings or ["🔐 Không phát hiện rủi ro nghiêm trọng."]


def run_basic_scan(target: str) -> dict[str, Any]:
    """Run all basic checks on ``target`` (a domain or URL) and score them.

    Raises:
        ScanError: if the target cannot be reached.
    """
    url = normalize_url(target)
    if not url:
        raise ScanError(f"Không thể truy cập website: {target}")
    log.info("basic scan of %s", url)

    status = check_status(url)
    https_ok = check_https(url)
    headers = check_headers(url)
    dirs = check_directory_listing(url)
    server = check_server_version(url)

    score, total, achieved = calculate_security_score(https_ok, headers, dirs, server)
    return {
        "url": url,
        "online": status["online"],
        "http_code": status["http_code"] or 0,
        "response_time": status["response_time_ms"] or 0,
        "https": https_ok,
        "headers": dict(headers),
        "directory_listing": dirs,
        "server": server,
        "score": score,
        "total_points": total,
        "achieved_points": achieved,
        "security_checks": {
            "https": https_ok,
            "hsts": bool(headers.get("Strict-Transport-Security")),
            "xframe": bool(headers.get("X-Frame-Options")),
            "xcontent": bool(headers.get("X-Content-Type-Options")),
            "csp": bool(headers.get("Content-Security-Policy")),
            "directory": not dirs,
            "server": not _server_exposed(server),
        },
        "recommendations": generate_recommendations(https_ok, headers, dirs, server),
        "warnings": generate_warnings(https_ok, headers, dirs, server),
        "timestamp": time.strftime("%H:%M:%S %d/%m/%Y"),
    }
