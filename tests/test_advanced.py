"""AdvancedScanner against a real localhost server whose routes each test defines."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from webaudit.core import http
from webaudit.core.advanced import AdvancedScanner


@dataclass
class Reply:
    body: str = ""
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = "text/html; charset=utf-8"


Route = Callable[[str, dict[str, str], dict[str, str]], Reply]  # (method, query, headers) -> Reply


class Site:
    """Routes keyed by path; unknown paths return 404. Records every request."""

    def __init__(self) -> None:
        self.routes: dict[str, Reply | Route] = {}
        self.requests: list[tuple[str, str]] = []

    def reply(self, method: str, path: str, query: dict[str, str], headers: dict[str, str]):
        self.requests.append((method, path))
        route = self.routes.get(path)
        if route is None:
            return Reply("<h1>Not here</h1>", 404)
        return route(method, query, headers) if callable(route) else route


@pytest.fixture
def site() -> Iterator[tuple[Site, str]]:
    state = Site()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self, method: str) -> None:
            url = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                query.update(
                    {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
                )
            r = state.reply(method, url.path, query, dict(self.headers))
            data = r.body.encode()
            self.send_response_only(r.status)  # no automatic Server header
            self.send_header("Content-Type", r.content_type)
            for k, v in r.headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            self._serve("GET")

        def do_POST(self):
            self._serve("POST")

        def do_OPTIONS(self):
            self._serve("OPTIONS")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def scanner(base: str, **kwargs) -> AdvancedScanner:
    return AdvancedScanner(base + "/", timeout=5, **kwargs)


def vuln_types(s: AdvancedScanner) -> list[str]:
    return [v["type"] for v in s.results["common_vulns"]]


# --- HTTP methods ---------------------------------------------------------------------------


def test_dangerous_methods_reported(site):
    state, base = site
    state.routes["/"] = Reply(headers={"Allow": "GET,POST, PUT,DELETE"})
    s = scanner(base)
    s.check_dangerous_methods()
    (vuln,) = s.results["common_vulns"]
    assert vuln["type"] == "DANGEROUS_HTTP_METHODS"
    assert vuln["details"]["methods_found"] == ["PUT", "DELETE"]


def test_safe_methods_not_reported(site):
    state, base = site
    state.routes["/"] = Reply(headers={"Allow": "GET, HEAD, POST"})
    s = scanner(base)
    s.check_dangerous_methods()
    assert s.results["common_vulns"] == []


def test_methods_without_allow_header(site):
    state, base = site
    state.routes["/"] = Reply()
    s = scanner(base)
    s.check_dangerous_methods()
    assert s.results["common_vulns"] == []


# --- sensitive files ------------------------------------------------------------------------


def test_sensitive_files_found_and_soft_404_ignored(site):
    state, base = site
    state.routes["/.env"] = Reply("DB_HOST=db\nAPP_KEY=abc", content_type="text/plain")
    state.routes["/backup.zip"] = Reply("<h1>Page not found</h1>")  # soft 404 with status 200
    state.routes["/.git/config"] = Reply("[core]", status=403)
    s = scanner(base)
    s.check_sensitive_files()
    (vuln,) = s.results["common_vulns"]
    assert vuln["type"] == "SENSITIVE_FILES_EXPOSED"
    assert vuln["details"]["files_found"] == [".env"]


def test_no_sensitive_files(site):
    _, base = site
    s = scanner(base)
    s.check_sensitive_files()
    assert s.results["common_vulns"] == []


# --- information leakage --------------------------------------------------------------------


def test_information_leakage_headers_comments_and_errors(site):
    state, base = site
    state.routes["/"] = Reply(
        "<html><!-- TODO: remove debug password --><b>Warning</b>: mysql_connect() failed</html>",
        headers={"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"},
    )
    s = scanner(base)
    s.check_information_leakage()
    (vuln,) = s.results["common_vulns"]
    leaks = " ".join(vuln["details"]["leaks_found"])
    assert "Apache/2.4.41" in leaks and "PHP/7.4.3" in leaks
    assert vuln["details"]["sensitive_comments"]
    assert "PHP warning" in vuln["details"]["error_messages"]
    assert s.results["basic_checks"]["server_info"] == "Apache/2.4.41 (Ubuntu)"


def test_server_header_without_version_is_not_a_leak(site):
    state, base = site
    state.routes["/"] = Reply("<p>Hello</p>", headers={"Server": "nginx"})
    s = scanner(base)
    s.check_information_leakage()
    assert s.results["common_vulns"] == []


# --- SQL error disclosure -------------------------------------------------------------------


def sql_route(method, query, headers):
    value = query.get("id", "1")
    if "'" in value or '"' in value:
        return Reply("<p>You have an error in your SQL syntax near ''' at line 1</p>")
    return Reply(f"<p>Item {value}</p>")


def test_sql_error_after_quote_reported(site):
    state, base = site
    state.routes["/"] = Reply('<a href="/item?id=1">item</a>')
    state.routes["/item"] = sql_route
    s = scanner(base)
    s.basic_sql_injection_check()
    (vuln,) = s.results["common_vulns"]
    assert vuln["type"] == "POTENTIAL_SQL_INJECTION"
    assert vuln["location"].endswith("/item")
    assert any("[id]" in p for p in vuln["details"]["points"])


def test_sql_error_present_for_normal_value_is_not_reported(site):
    state, base = site
    state.routes["/"] = Reply('<a href="/faq?id=1">faq</a>')
    # The page always talks about SQL syntax errors; it does not change after a quote.
    state.routes["/faq"] = Reply("<p>FAQ: what is 'an error in your SQL syntax'?</p>")
    s = scanner(base)
    s.basic_sql_injection_check()
    assert s.results["common_vulns"] == []


# --- POST forms opt-in ----------------------------------------------------------------------


def form_route(method, query, headers):
    if method == "POST":
        return Reply(f"<p>Thanks {query.get('name', '')}</p>")
    return Reply('<form method="post" action="/"><input name="name"></form>')


def test_post_forms_skipped_by_default(site):
    state, base = site
    state.routes["/"] = form_route
    s = scanner(base)
    s.basic_xss_scan()
    assert ("POST", "/") not in state.requests
    assert s.results["xss_vulnerabilities"] == []
    assert any("POST form field(s) were not tested" in w for w in s.results["warnings"])


def test_post_forms_tested_when_allowed(site):
    state, base = site
    state.routes["/"] = form_route
    s = scanner(base, allow_forms=True)
    s.basic_xss_scan()
    assert ("POST", "/") in state.requests
    (hit,) = s.results["xss_vulnerabilities"]
    assert hit["method"] == "POST" and hit["parameter"] == "name"
    assert not any("not tested" in w for w in s.results["warnings"])


def test_skipped_form_note_is_not_duplicated(site):
    state, base = site
    state.routes["/"] = form_route
    s = scanner(base)
    s.basic_xss_scan()
    s.basic_sql_injection_check()
    assert sum("not tested" in w for w in s.results["warnings"]) == 1


# --- crawled pages, limits ------------------------------------------------------------------


def test_probes_cover_crawled_pages_and_skip_non_html(site):
    state, base = site
    state.routes["/"] = Reply("<p>home</p>")
    state.routes["/deep"] = Reply('<a href="/search?q=x">s</a>')
    state.routes["/search"] = lambda m, q, h: Reply(f"<p>Results for {q.get('q', '')}</p>")
    state.routes["/data.json"] = Reply('{"a": 1}', content_type="application/json")
    s = scanner(base, pages=[f"{base}/deep", f"{base}/data.json", f"{base}/missing"])
    s.basic_xss_scan()
    assert [h["url"] for h in s.results["xss_vulnerabilities"]] == [f"{base}/search"]
    assert [url for url, _ in s._pages()] == [f"{base}/", f"{base}/deep", f"{base}/missing"]


def test_max_pages_and_points_limits(site):
    state, base = site
    links = "".join(f'<a href="/p{i}?a=1&b=2">x</a>' for i in range(10))
    state.routes["/"] = Reply(links)
    s = scanner(base, pages=[f"{base}/p{i}" for i in range(10)], max_pages=3, max_points=4)
    assert len(s._pages()) == 3
    assert len(s.injection_points()) == 4


def test_unreachable_page_is_skipped(site):
    _, base = site
    s = scanner(base, pages=["http://127.0.0.1:9/nothing"])
    assert [url for url, _ in s._pages()] == [f"{base}/"] or s._pages() == []


def test_cancel_stops_the_probes(site):
    state, base = site
    state.routes["/"] = Reply('<a href="/search?q=x">s</a>')
    state.routes["/search"] = lambda m, q, h: Reply("<p>ok</p>")
    cancel = threading.Event()
    cancel.set()
    with http.controlled(http.Controls(cancel=cancel)), pytest.raises(http.RequestCancelled):
        scanner(base).basic_xss_scan()


# --- open redirect --------------------------------------------------------------------------


def test_open_redirect_found(site):
    state, base = site
    state.routes["/"] = Reply('<a href="/go?next=/home">go</a>')
    state.routes["/go"] = lambda m, q, h: Reply(
        status=302, headers={"Location": q.get("next", "/")}
    )
    s = scanner(base)
    s.open_redirect_scan()
    (hit,) = s.results["open_redirects"]
    assert hit["parameter"] == "next"


def test_redirect_to_fixed_internal_page_is_safe(site):
    state, base = site
    state.routes["/"] = Reply('<a href="/go?next=/home">go</a>')
    state.routes["/go"] = Reply(status=302, headers={"Location": "/home"})
    s = scanner(base)
    s.open_redirect_scan()
    assert s.results["open_redirects"] == []


# --- CORS -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("acao", "severity"),
    [("*", "MEDIUM"), ("https://evil.com", "HIGH"), ("https://app.example", None), (None, None)],
)
def test_cors(site, acao, severity):
    state, base = site
    state.routes["/"] = Reply(headers={"Access-Control-Allow-Origin": acao} if acao else {})
    s = scanner(base)
    s.check_cors_configuration()
    got = [v["severity"] for v in s.results["common_vulns"]]
    assert got == ([severity] if severity else [])


# --- directory listing ----------------------------------------------------------------------


def test_directory_listing(site):
    state, base = site
    state.routes["/"] = Reply("<p>home</p>")
    state.routes["/uploads"] = Reply("<title>Index of /uploads</title><a>Parent Directory</a>")
    s = scanner(base)
    s.directory_listing_scan()
    (listing,) = s.results["directory_listing"]
    assert listing["directory"] == "uploads"
    assert listing["evidence"] == "<title>Index of /"


def test_no_directory_listing(site):
    state, base = site
    state.routes["/"] = Reply("<p>home</p>")
    s = scanner(base)
    s.directory_listing_scan()
    assert s.results["directory_listing"] == []


# --- basic configuration --------------------------------------------------------------------


def test_basic_configuration(site):
    state, base = site
    state.routes["/"] = Reply(
        headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'",
            "Server": "x",
        }
    )
    s = scanner(base)
    s.basic_configuration_checks()
    checks = s.results["basic_checks"]
    assert checks["https"] is False and checks["http_status"] == 200 and checks["server"] == "x"
    assert checks["security_headers"]["X-Frame-Options"] == {"present": True, "value": "DENY"}
    assert checks["security_headers"]["Strict-Transport-Security"]["present"] is False
    assert any("HTTPS" in r for r in s.results["recommendations"])
    assert any("Strict-Transport-Security" in r for r in s.results["recommendations"])


def test_basic_configuration_unreachable():
    s = AdvancedScanner("http://127.0.0.1:9/", timeout=2)
    s.basic_configuration_checks()
    assert any("Basic configuration check failed" in w for w in s.results["warnings"])


# --- helpers --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("", "https://ex.test/app"),
        ("https://other.test/x", "https://other.test/x"),
        ("/root", "https://ex.test/root"),
        ("rel", "https://ex.test/app/rel"),
    ],
)
def test_make_absolute_url(url, expected):
    assert AdvancedScanner("https://ex.test/app/")._make_absolute_url(url) == expected


@pytest.mark.parametrize(
    ("body", "expected"), [("<h1>404 Not Found</h1>", True), ("Oops!", True), ("DB_HOST=db", False)]
)
def test_is_error_page(body, expected):
    assert AdvancedScanner("https://ex.test").is_error_page(body) is expected


# --- full run -------------------------------------------------------------------------------


def test_scan_all_on_a_vulnerable_site(site, caplog):
    state, base = site
    state.routes["/"] = Reply(
        '<a href="/item?id=1">i</a><a href="/search?q=a">s</a><a href="/go?next=/">g</a>',
        headers={"Allow": "GET, TRACE", "Access-Control-Allow-Origin": "*", "Server": "demo/1.0"},
    )
    state.routes["/item"] = sql_route
    state.routes["/search"] = lambda m, q, h: Reply(f"<p>{q.get('q', '')}</p>")
    state.routes["/go"] = lambda m, q, h: Reply(
        status=302, headers={"Location": q.get("next", "/")}
    )
    state.routes["/.env"] = Reply("SECRET=1", content_type="text/plain")
    state.routes["/logs"] = Reply("<h1>Index of /logs</h1>")
    with caplog.at_level(logging.INFO, logger="webaudit.core.advanced"):
        results = scanner(base).scan_all()
    assert set(vuln_types_from(results)) >= {
        "DANGEROUS_HTTP_METHODS",
        "SENSITIVE_FILES_EXPOSED",
        "INFORMATION_LEAKAGE",
        "POTENTIAL_SQL_INJECTION",
        "CORS_MISCONFIGURATION",
    }
    assert len(results["xss_vulnerabilities"]) == 1
    assert len(results["open_redirects"]) == 1
    assert [d["directory"] for d in results["directory_listing"]] == ["logs"]
    assert "advanced scan summary" in caplog.text and "reflected XSS:" in caplog.text


def test_scan_all_on_a_clean_site(site):
    state, base = site
    state.routes["/"] = Reply("<p>Welcome</p>", headers={"Strict-Transport-Security": "max-age=1"})
    results = scanner(base).scan_all()
    assert results["common_vulns"] == []
    assert results["xss_vulnerabilities"] == results["open_redirects"] == []


def test_common_vulnerabilities_catches_unexpected_errors(monkeypatch):
    s = AdvancedScanner("https://ex.test")
    for name in ("check_dangerous_methods", "check_sensitive_files", "check_information_leakage"):
        monkeypatch.setattr(s, name, lambda: None)

    def boom():
        raise ValueError("bad page")

    monkeypatch.setattr(s, "basic_sql_injection_check", boom)
    s.common_vulnerabilities_scan()
    assert s.results["warnings"] == ["Common vulnerability checks failed: bad page"]


def vuln_types_from(results: dict) -> list[str]:
    return [v["type"] for v in results["common_vulns"]]


# --- TLS interception -----------------------------------------------------------------------

from webaudit.core import tls as tls_mod  # noqa: E402
from webaudit.core.findings import _tls_findings  # noqa: E402


def _cert(subject_cn, issuer_o, issuer_cn=None, san=()):
    return {
        "subject": ((("commonName", subject_cn),),),
        "issuer": ((("organizationName", issuer_o),), (("commonName", issuer_cn or issuer_o),)),
        "subjectAltName": tuple(("DNS", n) for n in san),
    }


@pytest.mark.parametrize(
    ("cert", "error", "suspected", "product"),
    [
        (
            _cert("example.com", "Kaspersky Lab ZAO", san=["example.com"]),
            "unable to get local issuer certificate",
            True,
            "kaspersky",
        ),
        (
            _cert("example.com", "Corp SSL Inspection CA", san=["example.com"]),
            "unable to get local issuer certificate",
            True,
            None,
        ),
        (_cert("VIETTEL", "VIETTEL GROUP"), "self-signed certificate", True, "viettel"),
        (_cert("intranet", "Unknown Root"), "self-signed certificate", True, None),
        (
            _cert("www.example.com", "Real CA", san=["*.example.com"]),
            "certificate has expired",
            False,
            None,
        ),
        (_cert("example.com", "Kaspersky Lab ZAO", san=["example.com"]), None, False, None),
    ],
)
def test_detect_interception(cert, error, suspected, product):
    got = tls_mod.detect_interception(
        "www.example.com" if "www" in str(cert) else "example.com", cert, error
    )
    assert got["suspected"] is suspected
    assert got["product"] == product


@pytest.mark.parametrize(
    ("name", "host", "ok"),
    [
        ("*.example.com", "a.example.com", True),
        ("*.example.com", "a.b.example.com", False),
        ("example.com", "EXAMPLE.com.", True),
        ("other.com", "example.com", False),
    ],
)
def test_names_host(name, host, ok):
    assert tls_mod._names_host({"subjectAltName": (("DNS", name),)}, host) is ok


def test_interception_finding_replaces_untrusted_certificate():
    result = {
        "host": "example.com",
        "port": 443,
        "reachable": True,
        "verify_error": "self-signed certificate",
        "protocol": "TLSv1",
        "legacy_protocols": {"TLSv1.0": True},
        "interception": {
            "suspected": True,
            "reason": "issued by O=VIETTEL GROUP",
            "issuer": "O=VIETTEL GROUP",
        },
    }
    findings = _tls_findings(result)
    assert [f.rule_id for f in findings] == ["WA-tls-interception"]
    assert findings[0].severity.name == "INFO"


def test_untrusted_certificate_without_interception_is_high():
    result = {
        "host": "example.com",
        "port": 443,
        "reachable": True,
        "verify_error": "certificate has expired",
        "interception": {"suspected": False},
    }
    assert [f.rule_id for f in _tls_findings(result)] == ["WA-tls-untrusted-certificate"]


def test_decode_der_handles_garbage():
    assert tls_mod._decode_der(b"") == {}
    assert tls_mod._decode_der(b"not a certificate") == {}


# --- lessons from scanning OWASP Juice Shop (single-page app) --------------------------------


class CatchAll(Site):
    """Answers every unknown path with 200 and the same app shell, like a single-page app."""

    SHELL = "<html><title>App</title><script>if(e) console.error('error')</script></html>"

    def reply(self, method, path, query, headers):
        self.requests.append((method, path))
        route = self.routes.get(path)
        if route is None:
            return Reply(self.SHELL)
        return route(method, query, headers) if callable(route) else route


@pytest.fixture
def spa(site):
    state, base = site
    state.__class__ = CatchAll
    return state, base


def test_catch_all_pages_are_not_exposed_files(spa):
    state, base = spa
    state.routes["/.env"] = Reply("APP_KEY=abc", content_type="text/plain")
    s = scanner(base)
    s.check_sensitive_files()
    (vuln,) = s.results["common_vulns"]
    assert vuln["details"]["files_found"] == [".env"]


def test_robots_and_sitemap_are_not_sensitive(site):
    state, base = site
    state.routes["/robots.txt"] = Reply("User-agent: *\nDisallow: /ftp", content_type="text/plain")
    state.routes["/sitemap.xml"] = Reply("<urlset/>", content_type="application/xml")
    s = scanner(base)
    s.check_sensitive_files()
    assert s.results["common_vulns"] == []


def test_word_error_in_javascript_is_not_a_leak(spa):
    _, base = spa
    s = scanner(base)
    s.check_information_leakage()
    assert s.results["common_vulns"] == []


def test_node_stack_trace_is_a_leak(site):
    state, base = site
    state.routes["/"] = Reply(
        "<pre>Error: boom\n    at next (C:\\app\\node_modules\\express\\lib\\router\\index.js:280:10)</pre>"
    )
    s = scanner(base)
    s.check_information_leakage()
    assert s.results["common_vulns"][0]["details"]["error_messages"] == ["stack trace"]


def test_api_endpoints_from_rendering_are_probed(spa):
    state, base = spa

    def search(method, query, headers):
        q = query.get("q", "")
        if "'" in q:
            return Reply("<title>Error: SQLITE_ERROR: near \"'%'\": syntax error</title>", 500)
        return Reply('{"status":"success","data":[]}', content_type="application/json")

    state.routes["/rest/products/search"] = search
    s = scanner(base, endpoints=[f"{base}/rest/products/search?q="])
    s.basic_sql_injection_check()
    (vuln,) = s.results["common_vulns"]
    assert vuln["location"] == f"{base}/rest/products/search"


def test_node_serve_index_listing(site):
    state, base = site
    state.routes["/"] = Reply("<p>home</p>")
    state.routes["/ftp"] = Reply("<title>listing directory /ftp</title><ul><li>a.md</li></ul>")
    s = scanner(base)
    s.directory_listing_scan()
    assert [d["directory"] for d in s.results["directory_listing"]] == ["ftp"]


def test_crawler_does_not_follow_offsite_redirects(site):
    from webaudit.core.crawler import crawl

    state, base = site
    state.routes["/"] = Reply(
        '<a href="/redirect?to=https://outside.invalid/">x</a><a href="/about">a</a>'
    )
    state.routes["/redirect"] = lambda m, q, h: Reply(status=302, headers={"Location": q["to"]})
    state.routes["/about"] = Reply(status=301, headers={"Location": "/about/"})
    state.routes["/about/"] = Reply("<p>about</p>")
    result = crawl(base + "/", max_depth=1)
    assert [p.url for p in result.pages] == [f"{base}/", f"{base}/about/"]
    assert result.offsite_redirects == [
        f"{base}/redirect?to=https://outside.invalid/ -> https://outside.invalid/"
    ]


def test_crawler_keeps_spa_routes_and_endpoints_with_renderer(site):
    from webaudit.core.browser import RenderedPage
    from webaudit.core.crawler import crawl

    state, base = site
    state.routes["/"] = Reply("<p>shell</p>")
    seen = []

    def renderer(url):
        seen.append(url)
        html = (
            '<a href="#/search">s</a><a href="#/login">l</a>' if "#" not in url else "<p>view</p>"
        )
        return RenderedPage(url, 200, "text/html", html, [f"{base}/rest/products/search?q="])

    result = crawl(base + "/", max_depth=1, renderer=renderer)
    assert [p.url for p in result.pages] == [f"{base}/", f"{base}/#/search", f"{base}/#/login"]
    assert result.endpoints == [f"{base}/rest/products/search?q="]


def test_metrics_and_swagger_ui_templates(site):
    from webaudit.core.templates import builtin_templates, run_templates

    state, base = site
    state.routes["/metrics"] = Reply(
        "# HELP app_requests Total\n# TYPE app_requests counter\n", content_type="text/plain"
    )
    state.routes["/api-docs/"] = Reply("<html><title>Swagger UI</title></html>")
    state.routes["/api/webaudit-probe"] = Reply(
        "Error: Unexpected path\n    at next (/srv/app/node_modules/express/lib/router/index.js:280:10)",
        500,
    )
    ids = {m["id"] for m in run_templates(base + "/", builtin_templates())}
    assert {"metrics-exposed", "openapi-exposed", "verbose-error-page"} <= ids


def test_javascript_handled_password_form_is_not_a_get_form():
    from bs4 import BeautifulSoup

    from webaudit.core.crawler import _parse_forms

    html = '<form><input name="email"><input type="password" name="pw"></form><form action="/l"><input type="password" name="p"></form>'
    js, plain = _parse_forms(BeautifulSoup(html, "html.parser"), "http://x.test/#/login")
    assert js.js_handled and not plain.js_handled
