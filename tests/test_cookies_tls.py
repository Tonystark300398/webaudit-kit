"""Cookie attribute parsing, TLS result handling and the findings they produce."""

from webaudit.core import tls
from webaudit.core.cookies import analyse_set_cookies, parse_set_cookie
from webaudit.core.findings import Severity, collect_findings

BASE = {"url": "https://example.com/", "https": True, "headers": {}, "server": None}


def test_parse_set_cookie_flags():
    good = parse_set_cookie("sid=1; Path=/; Secure; HttpOnly; SameSite=Lax", "https://e.com/")
    assert good is not None and good.issues == [] and good.sensitive
    bad = parse_set_cookie("theme=dark; Path=/", "https://e.com/")
    assert bad is not None
    assert bad.issues == ["missing Secure", "missing HttpOnly", "missing SameSite"]
    assert not bad.sensitive
    none_without_secure = parse_set_cookie("a=1; HttpOnly; SameSite=None", "http://e.com/")
    assert none_without_secure is not None
    assert none_without_secure.issues == ["SameSite=None without Secure"]
    assert parse_set_cookie("garbage", "https://e.com/") is None


def test_analyse_deduplicates_and_puts_sensitive_first():
    cookies = analyse_set_cookies(
        [
            ("https://e.com/", "theme=1"),
            ("https://e.com/a", "sessionid=2"),
            ("https://e.com/b", "theme=3"),
        ]
    )
    assert [c.name for c in cookies] == ["sessionid", "theme"]


def test_cookie_findings_are_per_cookie():
    cookies = [
        parse_set_cookie("sessionid=1; Path=/", "https://example.com/").to_dict(),
        parse_set_cookie("theme=1; Path=/", "https://example.com/").to_dict(),
    ]
    findings = [
        f for f in collect_findings({**BASE, "cookies": cookies}) if f.category == "Cookies"
    ]
    httponly = [f for f in findings if f.title == "Cookie without HttpOnly flag"]
    assert len(httponly) == 2
    assert {f.severity for f in httponly} == {Severity.MEDIUM, Severity.LOW}
    assert all(f.rule.startswith("WA-cookie-") for f in findings)


def test_tls_findings():
    result = {
        **BASE,
        "tls": {
            "host": "example.com",
            "port": 443,
            "reachable": True,
            "verified": False,
            "verify_error": "self-signed certificate",
            "protocol": "TLSv1.3",
            "certificate": {"days_left": 10, "not_after": "2027-01-06", "issuer": "CN=x"},
            "legacy_protocols": {"TLSv1.0": True, "TLSv1.1": None},
        },
    }
    titles = {f.title: f.severity for f in collect_findings(result)}
    assert titles["TLS certificate not trusted"] is Severity.HIGH
    assert titles["TLS certificate expires soon"] is Severity.MEDIUM
    assert titles["Legacy TLS protocols accepted"] is Severity.MEDIUM


def test_check_tls_without_host_or_connection():
    assert tls.check_tls("not a url")["error"]
    unreachable = tls.check_tls("https://127.0.0.1:1/", timeout=1, test_legacy=False)
    assert unreachable["reachable"] is False and unreachable["error"]
