"""OWASP Top 10:2025 mapping, page checks and the new URL/form findings."""

from __future__ import annotations

import pytest

from webaudit.core import owasp, templates
from webaudit.core.findings import Severity, collect_findings
from webaudit.core.page_checks import analyse_page, detect_libraries
from webaudit.reporting.sarif import to_sarif

BASE = {
    "url": "http://example.com/",
    "https": False,
    "headers": {
        "Strict-Transport-Security": None,
        "Content-Security-Policy": None,
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    },
    "directory_listing": ["http://example.com/uploads/"],
    "server": "nginx/1.18.0",
    "score": 40,
}


def test_ten_categories_in_order():
    assert [c.code for c in owasp.CATEGORIES] == [f"A{n:02d}" for n in range(1, 11)]
    assert owasp.BY_CODE["A10"].name == "Mishandling of Exceptional Conditions"
    assert owasp.BY_CODE["A03"].url.endswith("A03_2025-Software_Supply_Chain_Failures/")


def test_basic_findings_are_classified():
    by_title = {f.title: f.owasp for f in collect_findings(BASE)}
    assert by_title["HTTPS not enforced"] == "A04"
    assert by_title["Missing Strict-Transport-Security header"] == "A04"
    assert by_title["Missing Content-Security-Policy header"] == "A02"
    assert by_title["Directory listing enabled"] == "A02"
    assert by_title["Server version disclosed"] == "A02"


def test_advanced_findings_are_classified():
    result = {
        **BASE,
        "advanced": {
            "url": "http://example.com/",
            "xss_vulnerabilities": [{"url": "http://example.com/?q=", "parameter": "q"}],
            "open_redirects": [{"url": "http://example.com/go", "parameter": "next"}],
            "common_vulns": [{"type": "CORS_MISCONFIGURATION", "severity": "MEDIUM"}],
        },
    }
    by_title = {f.title: f.owasp for f in collect_findings(result)}
    assert by_title["Reflected cross-site scripting (XSS)"] == "A05"
    assert by_title["Open redirect"] == "A01"
    assert by_title["CORS misconfiguration"] == "A01"


def test_every_finding_in_a_full_result_has_a_category():
    result = {
        **BASE,
        "cookies": [
            {
                "name": "sessionid",
                "url": "http://example.com/",
                "issues": ["missing HttpOnly"],
                "sensitive": True,
            },
            {
                "name": "theme",
                "url": "http://example.com/",
                "issues": ["missing SameSite"],
                "sensitive": False,
            },
        ],
        "crawl": {
            "pages": [
                {
                    "url": "http://example.com/login",
                    "params": [],
                    "forms": [
                        {
                            "action": "/login",
                            "method": "GET",
                            "has_password": True,
                            "has_csrf_token": False,
                            "inputs": ["user", "pass"],
                        },
                        {
                            "action": "/comment",
                            "method": "POST",
                            "has_password": False,
                            "has_csrf_token": False,
                            "inputs": ["text"],
                        },
                    ],
                },
                {"url": "http://example.com/reset?token=abc", "params": ["token"], "forms": []},
                {"url": "http://example.com/cart;jsessionid=XYZ", "params": [], "forms": []},
            ]
        },
        "templates": [
            {
                "id": "verbose-error-page",
                "name": "Stack trace",
                "severity": "medium",
                "owasp": "A10",
                "url": "http://example.com/x",
                "status": 500,
            }
        ],
    }
    findings = collect_findings(result)
    assert all(f.owasp for f in findings), [f.title for f in findings if not f.owasp]
    by_title = {f.title: f for f in findings}
    assert by_title["Password form submitted with GET"].owasp == "A06"
    assert by_title["Password form submitted with GET"].severity is Severity.HIGH
    assert by_title["POST form without an anti-CSRF token"].owasp == "A01"
    assert by_title["Sensitive value in URL"].owasp == "A06"
    assert by_title["Session identifier in URL"].owasp == "A07"
    assert by_title["Stack trace"].owasp == "A10"
    cookie = {f.evidence[0]: f.owasp for f in findings if f.category == "Cookies"}
    assert cookie == {"cookie: sessionid": "A07", "cookie: theme": "A02"}
    data = by_title["Stack trace"].to_dict()
    assert data["owasp"] == "A10:2025"
    assert data["owasp_name"] == "Mishandling of Exceptional Conditions"


def test_summary_counts_every_category():
    rows = owasp.summarise(collect_findings(BASE))
    assert len(rows) == 10
    counts = {r.category.code: r.count for r in rows}
    assert counts["A02"] == 3 and counts["A04"] == 2 and counts["A05"] == 0
    assert next(r for r in rows if r.category.code == "A04").worst is Severity.HIGH


@pytest.mark.parametrize(
    ("src", "name", "version"),
    [
        ("https://code.jquery.com/jquery-3.4.1.min.js", "jQuery", "3.4.1"),
        ("https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js", "jQuery", "1.12.4"),
        ("/wp-includes/js/jquery/jquery.min.js?ver=3.4.1", "jQuery", "3.4.1"),
        (
            "https://cdn.jsdelivr.net/npm/bootstrap@4.3.0/dist/js/bootstrap.min.js",
            "Bootstrap",
            "4.3.0",
        ),
        ("https://code.jquery.com/ui/1.12.1/jquery-ui.min.js", "jQuery UI", "1.12.1"),
        (
            "https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js",
            "AngularJS",
            "1.8.2",
        ),
        ("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js", "Lodash", "4.17.15"),
    ],
)
def test_detects_vulnerable_libraries(src, name, version):
    found = detect_libraries([src])
    assert [(f["name"], f["version"]) for f in found] == [(name, version)]


@pytest.mark.parametrize(
    "src",
    [
        "https://code.jquery.com/jquery-3.7.1.min.js",
        "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js",
        "https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/js/bootstrap.min.js",
        "https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js",
        "/static/app.js",
        "https://example.com/jquery.min.js",
    ],
)
def test_ignores_current_or_unversioned_libraries(src):
    assert detect_libraries([src]) == []


PAGE = """<html><head>
<meta name="generator" content="WordPress 6.1.1">
<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>
<script src="https://cdn.example.net/lib.js" integrity="sha384-abc" crossorigin></script>
<script src="/static/app.js"></script>
<link rel="stylesheet" href="https://fonts.example.org/font.css">
<img src="http://images.example.com/logo.png">
<script src="http://cdn.example.net/analytics.js"></script>
</head></html>"""


def test_analyse_page():
    headers = {"X-Powered-By": "PHP/7.4.3"}
    page = analyse_page("https://example.com/", 200, headers, PAGE)
    assert page.generator == "WordPress 6.1.1"
    assert page.powered_by == "PHP/7.4.3"
    assert [lib["name"] for lib in page.libraries] == ["jQuery"]
    assert "https://cdn.example.net/lib.js" not in page.missing_sri
    assert "https://code.jquery.com/jquery-3.4.1.min.js" in page.missing_sri
    assert "https://fonts.example.org/font.css" in page.missing_sri
    assert "https://example.com/static/app.js" not in page.missing_sri
    kinds = {m["element"]: m["kind"] for m in page.mixed_content}
    assert kinds == {"img": "passive", "script": "active"}

    findings = collect_findings(
        {**BASE, "url": "https://example.com/", "https": True, "page": page.to_dict()}
    )
    by_title = {f.title: f for f in findings}
    assert by_title["Vulnerable JavaScript library: jQuery 3.4.1"].owasp == "A03"
    assert by_title["CMS version disclosed"].owasp == "A03"
    assert by_title["Mixed content on an HTTPS page"].severity is Severity.MEDIUM
    assert by_title["Mixed content on an HTTPS page"].owasp == "A04"
    assert by_title["Third-party resources without Subresource Integrity"].owasp == "A08"
    assert by_title["Framework version disclosed"].owasp == "A02"
    assert by_title["Missing Referrer-Policy header"].owasp == "A02"


def test_basic_auth_over_http():
    page = analyse_page("http://example.com/", 401, {"WWW-Authenticate": 'Basic realm="x"'}, "")
    assert page.basic_auth_over_http
    findings = collect_findings({**BASE, "page": page.to_dict()})
    match = [f for f in findings if f.title == "HTTP Basic authentication over plain HTTP"]
    assert match and match[0].owasp == "A07" and match[0].severity is Severity.HIGH
    assert not analyse_page(
        "https://example.com/", 401, {"WWW-Authenticate": "Basic"}, ""
    ).basic_auth_over_http


def test_templates_carry_owasp_and_reject_unknown_codes():
    loaded = {t.id: t for t in templates.builtin_templates()}
    assert all(t.owasp for t in loaded.values())
    assert loaded["verbose-error-page"].owasp == "A10"
    assert loaded["security-txt-missing"].owasp == "A09"
    base = {
        "id": "x-test",
        "name": "X",
        "severity": "low",
        "request": {"paths": ["/x"]},
        "match": {"rules": [{"status": [200]}]},
    }
    assert templates.parse_template({**base, "owasp": "a05:2025"}).owasp == "A05"
    with pytest.raises(templates.TemplateError):
        templates.parse_template({**base, "owasp": "A11"})


def test_verbose_error_template_matches_stack_traces():
    t = {t.id: t for t in templates.builtin_templates()}["verbose-error-page"]
    assert templates.matches(t, 500, {}, "Traceback (most recent call last):\n  File ...")
    assert templates.matches(t, 500, {}, "at com.shop.Cart.add(Cart.java:42)")
    assert templates.matches(t, 404, {}, "Whoops, looks like something went wrong.")
    assert not templates.matches(t, 404, {}, "<h1>Page not found</h1>")


def test_sarif_has_owasp_tags_and_help_links():
    sarif = to_sarif(BASE)
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    https = rules["WA-https-not-enforced"]
    assert "OWASP-A04:2025" in https["properties"]["tags"]
    assert "external/owasp/a04-2025" in https["properties"]["tags"]
    assert https["helpUri"].endswith("A04_2025-Cryptographic_Failures/")
    results = sarif["runs"][0]["results"]
    assert all(r["properties"]["owasp"] for r in results)
