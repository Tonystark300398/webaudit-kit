"""Tests for webaudit.core.scan: URL normalisation, scoring and the full basic scan."""

import pytest
import requests

from webaudit.core import scan
from webaudit.core.checks import SECURITY_HEADERS

ALL_HEADERS = dict.fromkeys(SECURITY_HEADERS, "x")
NO_HEADERS = dict.fromkeys(SECURITY_HEADERS)


def test_candidate_urls_for_bare_domain():
    urls = scan._candidate_urls("Example.com ")
    assert urls[0] == "http://example.com"
    assert "https://www.example.com/" in urls


def test_candidate_urls_keeps_explicit_scheme():
    assert scan._candidate_urls("https://example.com/") == ["https://example.com/"]


def test_perfect_score():
    assert scan.calculate_security_score(True, ALL_HEADERS, [], None) == (100.0, 100, 100)


def test_worst_score_with_versioned_server():
    percent, total, achieved = scan.calculate_security_score(
        False, NO_HEADERS, ["d"], "Apache/2.4.1"
    )
    assert (percent, total, achieved) == (5.0, 100, 5)


def test_server_name_without_version_scores_more_than_with_version():
    name_only = scan.calculate_security_score(True, ALL_HEADERS, [], "nginx")[2]
    versioned = scan.calculate_security_score(True, ALL_HEADERS, [], "nginx/1.25")[2]
    assert name_only == 95 and versioned == 90


def test_warnings_and_recommendations():
    warnings = scan.generate_warnings(False, NO_HEADERS, ["d"], "Apache/2.4.1")
    recs = scan.generate_recommendations(False, NO_HEADERS, ["d"], "Apache/2.4.1")
    assert any("HTTPS" in w for w in warnings)
    assert any("Apache/2.4.1" in w for w in warnings)
    assert any("Directory Listing" in r for r in recs)
    assert len([r for r in recs if "header" in r]) == len(SECURITY_HEADERS)


def test_no_warnings_message_when_clean():
    assert scan.generate_warnings(True, ALL_HEADERS, [], None) == [
        "🔐 Không phát hiện rủi ro nghiêm trọng."
    ]


def test_run_basic_scan_raises_when_unreachable(monkeypatch):
    def down(*args, **kwargs):
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(requests, "get", down)
    with pytest.raises(scan.ScanError):
        scan.run_basic_scan("unreachable.invalid")


def test_run_basic_scan_end_to_end(monkeypatch):
    class Resp:
        url = "https://example.com/"
        status_code = 200
        headers = {"Strict-Transport-Security": "max-age=1", "Server": "nginx"}  # noqa: RUF012
        text = "<html><body>ok</body></html>"

    monkeypatch.setattr(requests, "get", lambda *a, **k: Resp())
    result = scan.run_basic_scan("example.com")
    assert result["url"] == "https://example.com/"
    assert result["https"] is True
    assert result["headers"]["Strict-Transport-Security"] == "max-age=1"
    assert result["security_checks"]["hsts"] is True
    assert result["security_checks"]["csp"] is False
    assert result["server"] == "nginx"
    assert 0 < result["score"] < 100
