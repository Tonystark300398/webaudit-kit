"""Technology / WAF fingerprinting, content discovery, evidence, CSV, executive summary and webhooks."""

from __future__ import annotations

import csv
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_advanced import Reply
from webaudit.core import http, notify, recon
from webaudit.core.discovery import discover, load_wordlist
from webaudit.core.findings import Severity, collect_findings
from webaudit.core.runner import ScanOptions, run_scan
from webaudit.reporting.exporter import ReportExporter, executive_summary

JQ_OLD = (
    '<html><head><script src="/static/jquery-1.12.4.min.js"></script></head><body>hi</body></html>'
)


# --------------------------------------------------------------------- fingerprinting


def test_fingerprint_headers_cookies_and_html():
    techs = recon.fingerprint_response(
        {"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1.2"},
        ["PHPSESSID", "laravel_session"],
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="https://cdn.example/bootstrap@3.3.7/dist/js/bootstrap.min.js"></script>',
    )
    by_name = {t.name: t for t in techs}
    assert by_name["Apache HTTP Server"].version == "2.4.41"
    assert by_name["PHP"].version == "8.1.2"
    assert by_name["Laravel"].source == "cookie laravel_session"
    assert by_name["WordPress"].version == "6.4.2"
    assert by_name["Bootstrap"].version == "3.3.7"


def test_generator_with_content_before_name():
    techs = recon.fingerprint_response({}, [], '<meta content="Joomla! 4.2" name="generator">')
    assert [(t.name, t.version) for t in techs] == [("Joomla", "4.2")]


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("jQuery", "1.12.4", {"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022"}),
        ("jQuery", "3.4.1", {"CVE-2020-11022"}),
        ("jQuery", "3.7.1", set()),
        ("Bootstrap", "4.1.0", {"CVE-2019-8331"}),
        ("Bootstrap", "4.3.1", set()),
        ("Bootstrap", "3.3.7", {"CVE-2018-14041", "CVE-2019-8331"}),
        ("Lodash", "4.17.20", {"CVE-2021-23337"}),
        ("Lodash", "", set()),
        ("Unknown", "1.0", set()),
    ],
)
def test_vulnerable_versions(name, version, expected):
    assert {i["advisory"] for i in recon.vulnerable_versions(name, version)} == expected


def test_waf_signatures():
    hits = recon._match_waf({"CF-RAY": "8a1", "Server": "cloudflare"}, ["__cf_bm"], "")
    assert [h["product"] for h in hits] == ["Cloudflare"]
    hits = recon._match_waf({}, ["visid_incap_123", "BIGipServerpool"], "")
    assert {h["product"] for h in hits} == {"Imperva Incapsula", "F5 BIG-IP"}
    assert recon._match_waf({"Server": "nginx"}, [], "") == []


def test_analyse_reports_outdated_library_and_no_probe(site):
    state, base = site
    state.routes["/"] = Reply(JQ_OLD, headers={"Server": "nginx/1.18.0"})
    result = recon.analyse(base + "/")
    assert {
        "name": "nginx",
        "category": "Web server",
        "version": "1.18.0",
        "source": "Server header",
    } in result["technologies"]
    assert {o["advisory"] for o in result["outdated"]} >= {"CVE-2020-11022"}
    assert result["waf"]["probe"] is None
    assert state.requests == [("GET", "/")]  # exactly one request


def test_waf_probe_blocked_and_not_blocked(site):
    state, base = site

    def guarded(method, query, headers):
        if "webaudit_waf_probe" in query:
            return Reply("Access denied", 403)
        return Reply("ok")

    state.routes["/"] = guarded
    result = recon.analyse(base + "/", probe_waf=True)
    assert result["waf"]["probe"]["blocked"] is True
    assert len(state.requests) == 2

    state.routes["/"] = Reply("ok")
    result = recon.analyse(base + "/", probe_waf=True)
    assert result["waf"]["probe"]["blocked"] is False
    findings = collect_findings({"url": base, "https": True, "recon": result})
    assert any(f.rule == "WA-recon-waf-not-blocking" for f in findings)


# --------------------------------------------------------------------- discovery


def test_discovery_finds_files_and_ignores_404(site):
    state, base = site
    state.routes["/backup.zip"] = Reply("PK...", content_type="application/zip")
    state.routes["/admin/"] = Reply("<form>login</form>")
    state.routes["/private/"] = Reply("no", 403)
    result = discover(base + "/", ["backup.zip", "admin/", "private/", "nothing-here"])
    hits = {h["path"]: h for h in result["hits"]}
    assert set(hits) == {"/backup.zip", "/admin/", "/private/"}
    assert hits["/backup.zip"]["severity"] == "High"
    assert hits["/admin/"]["reason"].startswith("Login or admin")
    assert hits["/private/"]["status"] == 403
    assert result["soft_404"] is False


def test_discovery_flags_directory_listing(site):
    state, base = site
    state.routes["/ftp/"] = Reply("<html><head><title>listing directory /ftp</title></head></html>")
    result = discover(base + "/", ["ftp/"])
    assert result["hits"][0]["severity"] == "Medium"
    findings = collect_findings({"url": base, "https": True, "discovery": result})
    assert [f.title for f in findings] == ["Directory listing enabled"]


def test_angular_app_root_is_detected():
    techs = recon.fingerprint_response({}, [], "<body><app-root></app-root></body>")
    assert [t.name for t in techs] == ["Angular"]


def test_discovery_skips_soft_404(site):
    state, base = site

    class CatchAll(dict):
        def get(self, key, default=None):
            return super().get(key) or Reply("<html><title>Shop</title>home page</html>")

    state.routes = CatchAll()
    state.routes["/.htpasswd"] = Reply("admin:$apr1$abc$def", content_type="text/plain")
    result = discover(base + "/", ["admin/", "backup.zip", ".htpasswd"])
    assert result["soft_404"] is True
    assert [h["path"] for h in result["hits"]] == ["/.htpasswd"]


def test_discovery_extensions_limits_and_wordlist(tmp_path, site):
    state, base = site
    state.routes["/config.bak"] = Reply("secret=1", content_type="text/plain")
    words = tmp_path / "words.txt"
    words.write_text("# comment\n\n/config\nadmin/\nx\ny\n", encoding="utf-8")
    loaded = load_wordlist(words)
    assert loaded == ["config", "admin/", "x", "y"]
    result = discover(base + "/", loaded, extensions=["bak", ".php"])
    assert [h["path"] for h in result["hits"]] == ["/config.bak"]
    assert result["words_tried"] == 10  # 4 words + 2 extensions on each of the 3 files
    limited = discover(base + "/", loaded, max_words=2)
    assert limited["truncated"] is True and limited["words_tried"] == 2


def test_discovery_respects_scope(site):
    state, base = site
    state.routes["/a"] = Reply("found")
    controls = http.Controls(scope=("example.org",))
    with http.controlled(controls):
        result = discover(base + "/", ["a"])
    assert result["hits"] == []
    assert state.requests == []  # every request was blocked before it left


# --------------------------------------------------------------------- evidence


def test_exchanges_are_recorded_and_redacted(site):
    state, base = site
    state.routes["/"] = Reply("hello", headers={"Set-Cookie": "sid=abc"})
    controls = http.Controls(secret_headers=("X-Token",))
    with http.controlled(controls), http.authenticated({"X-Token": "s3cret"}, {"sid": "abc"}):
        http.get(base + "/", timeout=5)
    record = controls.exchanges[base + "/"]
    assert record["request"]["headers"]["X-Token"] == "[redacted]"
    assert record["request"]["headers"].get("Cookie") == "[redacted]"
    assert record["response"]["headers"]["Set-Cookie"] == "[redacted]"
    assert record["response"]["body"] == "hello"


def test_runner_attaches_evidence_to_findings(site):
    state, base = site
    state.routes["/"] = Reply(JQ_OLD)
    state.routes["/db.sql"] = Reply("CREATE TABLE users", content_type="text/plain")
    options = ScanOptions(
        tls=False, discovery=True, auth_headers={"Authorization": "Bearer t0ken"}, rate=None
    )
    result = run_scan(base + "/", options)
    findings = collect_findings(result)
    dump = next(f for f in findings if f.title == "Sensitive file exposed")
    assert dump.severity is Severity.HIGH and dump.location.endswith("/db.sql")
    assert dump.exchange["response"]["status"] == 200
    assert "CREATE TABLE" in dump.exchange["response"]["body"]
    lib = next(f for f in findings if f.title.startswith("Vulnerable JavaScript library"))
    assert lib.owasp == "A03"
    text = json.dumps(result)
    assert "t0ken" not in text  # credentials never land in the report
    assert set(result["exchanges"]) <= {f.location for f in findings} | {
        f.location.rstrip("/") for f in findings
    }


def test_runner_without_evidence(site):
    state, base = site
    state.routes["/"] = Reply("ok")
    result = run_scan(base + "/", ScanOptions(tls=False, evidence=False, rate=None))
    assert "exchanges" not in result


def test_profiles_turn_on_discovery_and_waf_probe():
    assert ScanOptions.profile("quick").discovery is False
    assert ScanOptions.profile("standard").discovery is True
    full = ScanOptions.profile("full")
    assert full.discovery and full.waf_probe and full.recon


# --------------------------------------------------------------------- reporting


def _result_with_findings() -> dict:
    return {
        "url": "https://shop.example/",
        "https": False,
        "score": 40,
        "headers": {"Content-Security-Policy": ""},
        "recon": {
            "url": "https://shop.example/",
            "technologies": [
                {
                    "name": "jQuery",
                    "category": "JavaScript library",
                    "version": "1.12.4",
                    "source": "script URL",
                }
            ],
            "outdated": [
                {
                    "name": "jQuery",
                    "version": "1.12.4",
                    "advisory": "CVE-2020-11022",
                    "summary": "XSS in HTML manipulation methods",
                    "fixed_in": "3.5.0",
                }
            ],
            "waf": {
                "detected": [
                    {"product": "Cloudflare", "type": "WAF / CDN", "evidence": "header cf-ray"}
                ],
                "probe": None,
            },
        },
        "discovery": {
            "words_tried": 3,
            "wordlist": "built-in",
            "hits": [
                {
                    "url": "https://shop.example/db.sql",
                    "path": "/db.sql",
                    "status": 200,
                    "length": 10,
                    "content_type": "text/plain",
                    "severity": "High",
                    "reason": "Publicly readable: a database dump.",
                    "snippet": "",
                }
            ],
        },
        "exchanges": {
            "https://shop.example/db.sql": {
                "request": {
                    "method": "GET",
                    "url": "https://shop.example/db.sql",
                    "headers": {"Cookie": "[redacted]"},
                    "body": "",
                },
                "response": {
                    "status": 200,
                    "reason": "OK",
                    "headers": {},
                    "body": "CREATE TABLE <users>",
                    "truncated": False,
                },
            }
        },
    }


def test_executive_summary_levels():
    result = _result_with_findings()
    summary = executive_summary(collect_findings(result), result)
    assert summary["risk_level"] == "High"
    assert summary["top_risks"][0]["severity"] == "High"
    assert len({r["title"] for r in summary["top_risks"]}) == len(summary["top_risks"])
    empty = executive_summary([], {"url": "x"})
    assert empty["risk_level"] == "Minimal" and empty["top_risks"] == []


def test_csv_html_and_text_reports(tmp_path):
    exporter = ReportExporter(_result_with_findings())
    csv_path = tmp_path / "r.csv"
    exporter.export_report(str(csv_path), "csv")
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8-sig")))
    assert rows and rows[0]["severity"] == "High"
    assert any(r["title"] == "Sensitive file exposed" for r in rows)

    html_path = tmp_path / "r.html"
    exporter.export_report(str(html_path), "html")
    page = html_path.read_text(encoding="utf-8")
    assert "Executive summary" in page and "Content discovery" in page
    assert "Request / response evidence" in page
    assert "CREATE TABLE &lt;users&gt;" in page  # evidence is escaped
    assert "Cloudflare" in page

    txt_path = tmp_path / "r.txt"
    exporter.export_report(str(txt_path), "txt")
    text = txt_path.read_text(encoding="utf-8")
    assert "EXECUTIVE SUMMARY" in text and "CONTENT DISCOVERY" in text
    assert "Request       : GET https://shop.example/db.sql -> HTTP 200 OK" in text


# --------------------------------------------------------------------- webhook


@pytest.fixture
def hook():
    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            received.append(json.loads(self.rfile.read(length)))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield received, f"http://127.0.0.1:{server.server_address[1]}/hook"
    server.shutdown()
    server.server_close()


def test_webhook_message_and_send(hook):
    received, url = hook
    result = _result_with_findings()
    findings = collect_findings(result)
    message = notify.build_message(result, findings)
    assert message["text"].startswith("webaudit-kit:")
    assert message["content"] == message["text"][:1900]
    assert "CREATE TABLE" not in json.dumps(message)  # never evidence
    assert notify.send_webhook(url, message) == 204
    assert received[0]["webaudit"]["target"] == "https://shop.example/"


def test_webhook_rejects_plain_http_to_remote_hosts():
    with pytest.raises(notify.NotifyError):
        notify.send_webhook("http://hooks.example.com/x", {"text": "x"})
