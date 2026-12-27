"""The crawler stays on the origin, honours limits and robots.txt, and records forms."""

import pytest
import requests

from webaudit.core import crawler, http

SITE = {
    "https://example.com/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private\n"),
    "https://example.com/": (
        200,
        "text/html",
        """<html><head><title>Home</title></head><body>
        <a href="/about">About</a> <a href="/private/x">Secret</a>
        <a href="https://other.test/">Elsewhere</a> <a href="/logo.png">Logo</a>
        <a href="/logout">Log out</a> <a href="/about#team">Team</a>
        <form method="post" action="/login">
          <input name="user"><input type="password" name="pass">
        </form></body></html>""",
    ),
    "https://example.com/about": (
        200,
        "text/html",
        '<html><title>About</title><a href="/deep">Deep</a>'
        '<form method="post" action="/contact"><input name="csrf_token" type="hidden"></form></html>',
    ),
    "https://example.com/deep": (200, "text/html", '<a href="/deeper">x</a>'),
}


class FakeResponse:
    def __init__(self, url, status, ctype, text):
        self.url, self.status_code, self.text = url, status, text
        self.headers = {"Content-Type": ctype}
        self.is_redirect = False
        if url.endswith("/"):
            self.headers["Set-Cookie"] = "sid=1; Path=/"


class FakeSession:
    def __init__(self):
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        if url not in SITE:
            raise requests.exceptions.ConnectionError(url)
        return FakeResponse(url, *SITE[url])


@pytest.fixture
def session(monkeypatch):
    fake = FakeSession()
    monkeypatch.setattr(http, "new_session", lambda: fake)
    return fake


def test_crawl_maps_same_origin_pages(session):
    result = crawler.crawl("https://example.com", max_depth=1)
    urls = [p.url for p in result.pages]
    assert urls == ["https://example.com/", "https://example.com/about"]
    assert result.skipped_by_robots == 1
    assert not any("other.test" in u or "logo.png" in u or "logout" in u for u in session.requested)
    home = result.pages[0]
    assert home.title == "Home"
    assert home.forms[0].has_password and not home.forms[0].has_csrf_token
    assert result.pages[1].forms[0].has_csrf_token
    assert result.set_cookies == [("https://example.com/", "sid=1; Path=/")]


def test_crawl_respects_depth_and_page_limit(session):
    assert len(crawler.crawl("https://example.com/", max_depth=0).pages) == 1
    limited = crawler.crawl("https://example.com/", max_depth=5, max_pages=2)
    assert len(limited.pages) == 2 and limited.truncated


def test_crawl_can_ignore_robots(session):
    result = crawler.crawl("https://example.com/", max_depth=1, respect_robots=False)
    assert result.skipped_by_robots == 0
    assert result.errors == 1  # /private/x is not in the fake site


def test_crawl_rejects_bad_limits():
    with pytest.raises(ValueError):
        crawler.crawl("https://example.com/", max_pages=0)
