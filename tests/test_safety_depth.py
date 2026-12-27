"""v2.4: scan controls, context-aware probes, risk score, baseline, triage and history."""

import json
import threading
import time

import pytest
import requests

from webaudit import cli
from webaudit.core import baseline, http, probes, runner
from webaudit.core.advanced import AdvancedScanner
from webaudit.core.findings import Finding, Severity, collect_findings, fingerprint
from webaudit.core.history import History
from webaudit.core.scoring import risk_score
from webaudit.core.triage import TriageError, TriageStore


class FakeResponse:
    def __init__(self, text="", status=200, headers=None, url="http://t.test/"):
        self.text = text
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.url = url


class FakeSession:
    """Records requests and answers with ``handler(method, url, data)``."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, params=None, **kwargs):
        self.calls.append(("GET", url, dict(params or {})))
        return self.handler("GET", url, dict(params or {}))

    def post(self, url, data=None, **kwargs):
        self.calls.append(("POST", url, dict(data or {})))
        return self.handler("POST", url, dict(data or {}))


# ------------------------------------------------------------------ scope and rate


@pytest.mark.parametrize(
    ("host", "patterns", "allowed"),
    [
        ("example.com", ["example.com"], True),
        ("www.example.com", ["example.com"], True),
        ("api.example.com", ["example.com"], False),
        ("api.example.com", ["*.example.com"], True),
        ("example.com", ["*.example.com"], True),
        ("evil-example.com", ["*.example.com"], False),
        ("10.0.0.7", ["10.0.0.0/24"], True),
        ("10.0.1.7", ["10.0.0.0/24"], False),
        ("127.0.0.1", ["127.0.0.1"], True),
        ("example.org", [], False),
    ],
)
def test_host_allowed(host, patterns, allowed):
    assert http.host_allowed(host, patterns) is allowed


def test_controls_block_out_of_scope_and_count():
    controls = http.Controls(scope=("example.com",))
    controls.before("https://example.com/a")
    with pytest.raises(http.OutOfScope):
        controls.before("https://other.test/")
    assert controls.requests_sent == 1


def test_controls_rate_limit_spaces_requests():
    controls = http.Controls(rate=20)  # one request every 50 ms
    start = time.monotonic()
    for _ in range(4):
        controls.before("http://t.test/")
    assert time.monotonic() - start >= 0.14


def test_controls_back_off_on_429_and_recover():
    controls = http.Controls()
    controls.after(FakeResponse(status=429, headers={"Retry-After": "2"}))
    assert controls.backoff == 2
    controls.after(FakeResponse(status=200))
    assert controls.backoff == 1
    controls.after(FakeResponse(status=503, headers={}))
    assert controls.backoff == 2


def test_controls_cancel_stops_before_sending():
    event = threading.Event()
    controls = http.Controls(cancel=event)
    event.set()
    with pytest.raises(http.RequestCancelled):
        controls.before("http://t.test/")


def test_controlled_get_goes_through_controls(monkeypatch):
    sent = []
    monkeypatch.setattr(
        requests, "get", lambda url, **kw: sent.append(url) or FakeResponse(status=200)
    )
    controls = http.Controls(scope=("t.test",))
    with http.controlled(controls):
        http.get("http://t.test/x")
        with pytest.raises(http.OutOfScope):
            http.get("http://elsewhere.test/")
    assert sent == ["http://t.test/x"]
    assert controls.requests_sent == 1


def test_run_scan_refuses_target_outside_scope():
    with pytest.raises(runner.scan.ScanError, match="outside the allowed scope"):
        runner.run_scan("other.test", runner.ScanOptions(scope=["example.com"]))


# ------------------------------------------------------------------ probes


def test_collect_points_from_links_and_forms():
    html = """
    <a href="/search?q=1&page=2">s</a>
    <a href="https://elsewhere.test/?x=1">ext</a>
    <form method="post" action="/comment">
      <input name="author"><textarea name="body"></textarea>
      <input type="hidden" name="csrf" value="tok"><input type="submit" value="Go">
    </form>"""
    points = probes.collect_points([("http://t.test/news?id=5", html)])
    keys = {(p.method, p.url, p.param) for p in points}
    assert ("GET", "http://t.test/news", "id") in keys
    assert ("GET", "http://t.test/search", "q") in keys
    assert ("POST", "http://t.test/comment", "author") in keys
    assert ("POST", "http://t.test/comment", "body") in keys
    assert not any("elsewhere" in p.url for p in points)
    assert not any(p.param == "csrf" for p in points)  # hidden fields are sent, not tested
    body = next(p for p in points if p.param == "body")
    assert body.base["csrf"] == "tok"


@pytest.mark.parametrize(
    ("template", "context"),
    [
        ("<p>{r}</p>", "text"),
        ('<input value="{r}">', "attribute"),
        ("<script>var q = '{r}';</script>", "script"),
    ],
)
def test_reflection_reported_when_breakable(template, context):
    marker = "wa1234abcd"
    reflected = f"{marker}\"'<{marker}x>"
    hit = probes.analyse_reflection(template.format(r=reflected), marker)
    assert hit is not None and hit["context"] == context


@pytest.mark.parametrize(
    "template",
    [
        "<p>{r}</p>",
        '<input value="{r}">',
        "<script>var q = '{r}';</script>",
    ],
)
def test_encoded_reflection_is_not_reported(template):
    marker = "wa1234abcd"
    encoded = f"{marker}&quot;&#x27;&lt;{marker}x&gt;"
    assert probes.analyse_reflection(template.format(r=encoded), marker) is None


def test_probe_sql_needs_a_new_error():
    point = probes.InjectionPoint("GET", "http://t.test/item", "id")

    def handler(method, url, data):
        if data["id"].endswith("'"):
            return FakeResponse("You have an error in your SQL syntax near ''")
        return FakeResponse("<p>item 1</p>")

    hit = probes.probe_sql(FakeSession(handler), point, 5)
    assert hit and hit["payload"] == "1'"

    always = FakeSession(lambda *a: FakeResponse("Warning: mysql_fetch_array() expects"))
    assert probes.probe_sql(always, point, 5) is None  # error also on the harmless value


def test_probe_redirect_uses_invalid_host():
    point = probes.InjectionPoint("GET", "http://t.test/login", "next")

    def handler(method, url, data):
        return FakeResponse(status=302, headers={"Location": data["next"]})

    hit = probes.probe_redirect(FakeSession(handler), point, 5)
    assert hit and probes.REDIRECT_HOST in hit["redirect_location"]
    other = probes.InjectionPoint("GET", "http://t.test/x", "colour")
    assert probes.probe_redirect(FakeSession(handler), other, 5) is None


FORM_PAGE = (
    '<form method="post" action="/contact"><input name="msg"></form><a href="/search?q=x">s</a>'
)


def _scanner(allow_forms):
    scanner = AdvancedScanner("http://t.test/", allow_forms=allow_forms)
    session = FakeSession(lambda method, url, data: FakeResponse("<p>ok</p>", url=url))
    session.headers = {}
    scanner.session = session
    scanner._page_cache = [("http://t.test/", FORM_PAGE)]
    return scanner, session


def test_post_forms_skipped_unless_allowed():
    scanner, session = _scanner(allow_forms=False)
    scanner.basic_xss_scan()
    assert not any(method == "POST" for method, _url, _data in session.calls)
    assert any("POST form field(s) were not tested" in w for w in scanner.results["warnings"])

    scanner, session = _scanner(allow_forms=True)
    scanner.basic_xss_scan()
    assert any(method == "POST" for method, _url, _data in session.calls)


def test_active_probes_cover_crawled_pages():
    scanner = AdvancedScanner("http://t.test/", pages=["http://t.test/a?id=1", "http://t.test/b"])
    pages = {"http://t.test/": "", "http://t.test/a?id=1": "", "http://t.test/b": FORM_PAGE}
    session = FakeSession(lambda method, url, data: FakeResponse(pages.get(url, ""), url=url))
    session.headers = {}
    scanner.session = session
    params = {p.param for p in scanner.injection_points()}
    assert {"id", "q", "msg"} <= params


# ------------------------------------------------------------------ score, baseline, triage


def _f(rule, severity, location="http://t.test/"):
    return Finding(severity, rule, "Cat", location, "d", "r", rule_id=rule)


def test_risk_score_counts_every_finding_with_repeat_discount():
    assert risk_score([]) == 100
    assert risk_score([_f("a", Severity.INFO)]) == 100
    assert risk_score([_f("a", Severity.HIGH)]) == 80
    many = [_f("a", Severity.LOW, f"http://t.test/{i}") for i in range(5)]
    assert risk_score(many) == pytest.approx(100 - 3 * (1 + 0.25 * 4))
    assert risk_score([_f(str(i), Severity.HIGH) for i in range(9)]) == 0


def test_fingerprint_ignores_query_and_trailing_slash():
    a = _f("WA-x", Severity.LOW, "https://t.test/path/?a=1")
    b = _f("WA-x", Severity.LOW, "https://t.test/path")
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a) != fingerprint(_f("WA-y", Severity.LOW, "https://t.test/path"))


def test_baseline_compare(tmp_path):
    old = [_f("WA-a", Severity.HIGH), _f("WA-b", Severity.LOW)]
    report = {"findings": [{**f.to_dict(), "fingerprint": fingerprint(f)} for f in old]}
    path = tmp_path / "old.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    current = [_f("WA-a", Severity.HIGH), _f("WA-c", Severity.MEDIUM)]
    result = baseline.compare(current, baseline.load_baseline(path))
    assert [f.rule for f in result.new] == ["WA-c"]
    assert [f.rule for f in result.unchanged] == ["WA-a"]
    assert [f["rule_id"] for f in result.fixed] == ["WA-b"]
    with pytest.raises(baseline.BaselineError):
        bad = tmp_path / "bad.json"
        bad.write_text("{}", encoding="utf-8")
        baseline.load_baseline(bad)


def test_triage_store_round_trip_and_hides_findings(tmp_path):
    store = TriageStore(tmp_path / "triage.json")
    result = {
        "url": "http://t.test/",
        "https": False,
        "headers": {},
        "directory_listing": [],
        "server": None,
    }
    findings = collect_findings(result)
    target = findings[0]
    store.set(fingerprint(target), "false_positive", target.title, target.location)
    again = TriageStore(tmp_path / "triage.json")
    assert again.status(fingerprint(target)) == "false_positive"
    result["triage"] = again.as_dict()
    assert target not in collect_findings(result)
    assert target in collect_findings(result, include_triaged=True)
    again.set(fingerprint(target), "")
    assert TriageStore(tmp_path / "triage.json").status(fingerprint(target)) == ""
    with pytest.raises(ValueError):
        again.set("x", "maybe")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(TriageError):
        TriageStore(broken)


def test_history_save_list_load_and_prune(tmp_path):
    history = History(tmp_path, keep=2)
    for i in range(3):
        history.save({"url": f"http://t{i}.test/", "score": 50 + i}, findings=i)
        time.sleep(1.05)  # file names have second resolution
    entries = history.entries()
    assert [e.url for e in entries] == ["http://t2.test/", "http://t1.test/"]
    assert History.load(entries[0].path)["score"] == 52


# ------------------------------------------------------------------ CLI


BASIC = {
    "url": "http://example.com/",
    "https": False,
    "http_code": 200,
    "response_time": 5,
    "score": 40.0,
    "headers": {},
    "directory_listing": [],
    "server": None,
}


@pytest.fixture
def quiet_scan(monkeypatch):
    seen = {}

    def fake_run(target, options, progress=None, cancel=None):
        seen["options"] = options
        return dict(BASIC)

    monkeypatch.setattr(runner, "run_scan", fake_run)
    return seen


def test_cli_safety_options(quiet_scan, capsys):
    argv = ["scan", "example.com", "--rate", "2.5", "--scope", "example.com", "--render-js"]
    assert cli.main(argv) == 0
    options = quiet_scan["options"]
    assert options.rate == 2.5 and options.scope == ["example.com"] and options.render_js
    assert not options.allow_form_submission
    assert cli.main(["scan", "example.com", "--rate", "-1"]) == 2


def test_cli_form_submission_needs_confirmation(quiet_scan, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["scan", "example.com", "-p", "full", "--allow-form-submission"]) == 2
    assert "add --yes" in capsys.readouterr().err
    assert cli.main(["scan", "example.com", "-p", "full", "--allow-form-submission", "-y"]) == 0
    assert quiet_scan["options"].allow_form_submission


def test_cli_baseline_only_new_findings_fail(quiet_scan, tmp_path, capsys):
    report = tmp_path / "base.json"
    assert cli.main(["scan", "example.com", "-f", "json", "-o", str(report)]) == 0
    assert cli.main(["scan", "example.com", "--fail-on", "high"]) == 3
    argv = ["scan", "example.com", "--fail-on", "high", "--baseline", str(report)]
    assert cli.main(argv) == 0
    assert "0 new" in capsys.readouterr().err


def test_cli_triage_file_hides_marked_findings(quiet_scan, tmp_path, capsys):
    store = TriageStore(tmp_path / "t.json")
    for f in collect_findings(BASIC):
        store.set(fingerprint(f), "accepted")
    argv = ["scan", "example.com", "--fail-on", "low", "--triage", str(tmp_path / "t.json")]
    assert cli.main(argv) == 0
    assert "Risk score:     100" in capsys.readouterr().out


@pytest.fixture
def local_server():
    """A tiny localhost server: /go redirects to ?next=, /elsewhere redirects off-site."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlparse(self.path)
            target = parse_qs(url.query).get("next", ["/"])[0]
            if url.path == "/elsewhere":
                target = "http://outside.invalid/"
            self.send_response(302 if url.path in ("/go", "/elsewhere") else 200)
            if url.path in ("/go", "/elsewhere"):
                self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_scope_allows_reading_an_offsite_redirect(local_server):
    point = probes.InjectionPoint("GET", f"{local_server}/go", "next")
    with http.controlled(http.Controls(scope=("127.0.0.1",))):
        hit = probes.probe_redirect(http.new_session(), point, 5)
    assert hit and probes.REDIRECT_HOST in hit["redirect_location"]


def test_scope_blocks_following_an_offsite_redirect(local_server):
    with http.controlled(http.Controls(scope=("127.0.0.1",))), pytest.raises(http.OutOfScope):
        http.new_session().get(f"{local_server}/elsewhere", timeout=5)


def test_cli_form_confirmation_handles_eof(quiet_scan, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    def no_input(_prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_input)
    assert cli.main(["scan", "example.com", "-p", "full", "--allow-form-submission"]) == 2
