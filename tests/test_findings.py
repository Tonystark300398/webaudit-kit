"""The findings model that the GUI, CLI and reports share."""

from webaudit.core.findings import Severity, collect_findings, severity_counts

BASIC = {
    "url": "http://example.com/",
    "https": False,
    "headers": {
        "Strict-Transport-Security": None,
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": None,
        "X-Content-Type-Options": "nosniff",
    },
    "directory_listing": ["http://example.com/backup/"],
    "server": "nginx/1.18.0",
}


def test_basic_findings_are_ranked_by_severity():
    findings = collect_findings(BASIC)
    titles = [f.title for f in findings]
    assert titles[0] == "HTTPS not enforced"
    assert "Missing Strict-Transport-Security header" in titles
    assert "Missing Content-Security-Policy header" not in titles
    assert "Directory listing enabled" in titles
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks)


def test_server_name_without_version_is_info():
    findings = collect_findings({**BASIC, "server": "cloudflare"})
    server = next(f for f in findings if f.category == "Information disclosure")
    assert server.severity is Severity.INFO


def test_advanced_results_are_merged_and_deduplicated():
    result = {
        **BASIC,
        "advanced": {
            "url": "http://example.com/",
            "common_vulns": [
                {
                    "type": "CORS_MISCONFIGURATION",
                    "severity": "MEDIUM",
                    "description": "CORS allows any origin",
                    "recommendation": "Restrict it.",
                    "details": {"header": "*"},
                }
            ],
            "xss_vulnerabilities": [
                {"url": "http://example.com/?q=x", "parameter": "q", "payload": "<b>"}
            ],
            "open_redirects": [],
            "directory_listing": [
                {"directory": "backup", "url": "http://example.com/backup", "evidence": "Index of"}
            ],
        },
    }
    findings = collect_findings(result)
    titles = [f.title for f in findings]
    assert "Reflected cross-site scripting (XSS)" in titles
    assert "CORS misconfiguration" in titles
    assert titles.count("Directory listing enabled") == 1
    counts = severity_counts(findings)
    assert counts[Severity.HIGH] == 2
    assert set(counts) == set(Severity)


def test_to_dict_uses_plain_strings():
    data = collect_findings(BASIC)[0].to_dict()
    assert data["severity"] == "High"
    assert isinstance(data["evidence"], list)
