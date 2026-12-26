"""Unit tests for the scanning logic in src/core (no network: requests.get is faked)."""

import requests

from webaudit.core import checks as basic_scanner
from webaudit.core import status as status_checker


class FakeResponse:
    def __init__(self, url="https://example.com/", status_code=200, headers=None, text=""):
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


def fake_get(response=None, exc=None):
    def _get(url, *args, **kwargs):
        if exc is not None:
            raise exc
        return response if response is not None else FakeResponse(url=url)

    return _get


# ---------- status_checker ----------


def test_check_status_online(monkeypatch):
    monkeypatch.setattr(
        requests, "get", fake_get(FakeResponse(url="https://example.com/", status_code=200))
    )
    result = status_checker.check_status("http://example.com")
    assert result["online"] is True
    assert result["http_code"] == 200
    assert result["url"] == "https://example.com/"  # URL after redirects
    assert isinstance(result["response_time_ms"], float)


def test_check_status_timeout(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.exceptions.Timeout()))
    result = status_checker.check_status("https://slow.example")
    assert result["online"] is False
    assert result["http_code"] == 0


def test_check_status_connection_error(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.exceptions.ConnectionError()))
    assert status_checker.check_status("https://down.example")["online"] is False


# ---------- basic_scanner ----------


def test_check_https_true_when_final_url_is_https(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(url="https://example.com/")))
    assert basic_scanner.check_https("http://example.com") is True


def test_check_https_false_when_redirected_to_http(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(url="http://example.com/")))
    assert basic_scanner.check_https("http://example.com") is False


def test_check_https_false_on_error(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.exceptions.SSLError()))
    assert basic_scanner.check_https("http://example.com") is False


def test_check_headers_reports_present_and_missing(monkeypatch):
    headers = {"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "DENY"}
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(headers=headers)))
    result = basic_scanner.check_headers("https://example.com")
    assert result["Strict-Transport-Security"] == "max-age=31536000"
    assert result["X-Frame-Options"] == "DENY"
    assert result["Content-Security-Policy"] is None
    assert result["X-Content-Type-Options"] is None


def test_check_headers_empty_on_error(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.exceptions.ConnectionError()))
    assert basic_scanner.check_headers("https://example.com") == {}


def test_directory_listing_detected(monkeypatch):
    listing = "<title>Index of /uploads</title><a href='?C=N'>Name</a> Parent Directory"
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(status_code=200, text=listing)))
    found = basic_scanner.check_directory_listing("https://example.com", paths=["/uploads/"])
    assert found == ["https://example.com/uploads/"]


def test_directory_listing_ignores_normal_pages(monkeypatch):
    page = "<html><body>" + "x" * 2000 + " directory listing mentioned in text</body></html>"
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(status_code=200, text=page)))
    assert basic_scanner.check_directory_listing("https://example.com", paths=["/docs/"]) == []


def test_directory_listing_ignores_404(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(status_code=404, text="Index of")))
    assert basic_scanner.check_directory_listing("https://example.com", paths=["/admin/"]) == []


def test_check_server_version(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(headers={"Server": "nginx/1.18.0"})))
    assert basic_scanner.check_server_version("https://example.com") == "nginx/1.18.0"


def test_check_server_version_none_on_error(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.exceptions.Timeout()))
    assert basic_scanner.check_server_version("https://example.com") is None


def test_check_server_version_none_when_header_missing(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(FakeResponse(headers={})))
    assert basic_scanner.check_server_version("https://example.com") is None
