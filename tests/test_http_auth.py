"""Scoped authentication: headers and cookies reach the target and nothing else."""

import pytest
import requests

from webaudit.core import http


def test_in_scope_matches_host_subdomains_and_www():
    assert http.in_scope("https://example.com/a", "example.com")
    assert http.in_scope("https://www.example.com/", "example.com")
    assert http.in_scope("https://api.example.com/", "www.example.com")
    assert not http.in_scope("https://example.com.evil.test/", "example.com")
    assert not http.in_scope("https://notexample.com/", "example.com")


def test_parse_headers_and_cookies():
    assert http.parse_headers(["Authorization: Bearer x", "", "X-Api-Key:  k "]) == {
        "Authorization": "Bearer x",
        "X-Api-Key": "k",
    }
    assert http.parse_cookies(["a=1; b=2", "c=3"]) == {"a": "1", "b": "2", "c": "3"}
    with pytest.raises(ValueError):
        http.parse_headers(["no colon here"])
    with pytest.raises(ValueError):
        http.parse_cookies(["novalue"])


def test_no_auth_uses_plain_requests(monkeypatch):
    seen = {}

    def fake_get(url, **kwargs):
        seen.update(kwargs)
        return "response"

    monkeypatch.setattr(requests, "get", fake_get)
    assert http.current_auth() is None
    assert http.get("https://example.com/", timeout=1) == "response"
    assert seen["headers"]["User-Agent"].startswith("webaudit-kit/")


def test_authenticated_session_scopes_headers_and_cookies(monkeypatch):
    sent = []

    def fake_send(self, request, **kwargs):
        sent.append(request)
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        return response

    monkeypatch.setattr(requests.Session, "send", fake_send)
    with http.authenticated({"Authorization": "Bearer t"}, {"sid": "abc"}) as auth:
        assert auth is not None
        http.get("https://example.com/account")
        http.new_session().get("https://cdn.other.test/lib.js")
    on_target, off_target = sent
    assert on_target.headers["Authorization"] == "Bearer t"
    assert "sid=abc" in on_target.headers.get("Cookie", "")
    assert "Authorization" not in off_target.headers
    assert "Cookie" not in off_target.headers
    assert http.current_auth() is None


def test_redirect_off_target_drops_custom_headers():
    auth = http.AuthConfig({"X-Api-Key": "secret"}, {})
    session = auth.session()
    session._bind_scope("https://example.com/")
    prepared = requests.Request(
        "GET", "https://elsewhere.test/", headers={"X-Api-Key": "secret"}
    ).prepare()
    previous = requests.Response()
    previous.request = requests.Request("GET", "https://example.com/").prepare()
    session.rebuild_auth(prepared, previous)
    assert "X-Api-Key" not in prepared.headers


def test_empty_auth_is_a_no_op():
    with http.authenticated({}, {}) as auth:
        assert auth is None


def test_site_cannot_overwrite_the_users_session_cookie(monkeypatch):
    sent = []

    def fake_send(self, request, **kwargs):
        sent.append(request.headers.get("Cookie", ""))
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        # The site tries to replace the session with an anonymous one.
        self.cookies.set("session", "anon", domain="example.com", path="/")
        return response

    monkeypatch.setattr(requests.Session, "send", fake_send)
    with http.authenticated({}, {"session": "user"}):
        http.get("https://example.com/")
        http.get("https://example.com/account")
    assert sent == ["session=user", "session=user"]
