"""SARIF output, the scan runner, and the new CLI options (network faked)."""

import json

import pytest

from webaudit import cli
from webaudit.core import runner
from webaudit.core.runner import ScanOptions
from webaudit.reporting import ReportExporter, to_sarif

RESULT = {
    "url": "http://example.com/",
    "https": False,
    "http_code": 200,
    "response_time": 5,
    "score": 40.0,
    "headers": {"Content-Security-Policy": None},
    "directory_listing": [],
    "server": None,
    "templates": [
        {
            "id": "env-file-exposed",
            "name": "Environment file exposed",
            "severity": "high",
            "category": "Sensitive files",
            "url": "http://example.com/.env",
            "status": 200,
        }
    ],
}


def test_sarif_structure():
    log = to_sarif(RESULT)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert "WA-tpl-env-file-exposed" in rules
    assert rules["WA-tpl-env-file-exposed"]["properties"]["security-severity"] == "8.0"
    for result in run["results"]:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")
        assert result["partialFingerprints"]["webauditFinding/v1"]
    assert any(r["level"] == "error" for r in run["results"])


def test_sarif_export_file(tmp_path):
    out = tmp_path / "r.sarif"
    ReportExporter(RESULT).export_report(str(out), "sarif")
    assert json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]


def test_profiles():
    assert ScanOptions.profile("quick").crawl is False
    standard = ScanOptions.profile("standard")
    assert standard.crawl and standard.templates and not standard.advanced
    assert ScanOptions.profile("full").advanced == ("all",)
    with pytest.raises(ValueError):
        ScanOptions.profile("turbo")


@pytest.fixture
def offline(monkeypatch):
    calls = {}
    monkeypatch.setattr(runner.scan, "run_basic_scan", lambda target: dict(RESULT, templates=[]))
    monkeypatch.setattr(runner, "check_cookies", lambda url: [])
    monkeypatch.setattr(runner, "check_tls", lambda url: {"reachable": False})

    class FakeCrawl:
        def __init__(self):
            self.set_cookies = [("http://example.com/", "sid=1")]

        def to_dict(self):
            return {"pages": [{"url": "http://example.com/", "status": 200, "forms": []}]}

    def fake_crawl(url, **kwargs):
        calls["crawl"] = kwargs
        return FakeCrawl()

    def fake_templates(url, templates):
        calls["templates"] = len(templates)
        return []

    monkeypatch.setattr(runner, "crawl", fake_crawl)
    monkeypatch.setattr(runner, "run_templates", fake_templates)
    return calls


def test_run_scan_standard_profile(offline):
    result = runner.run_scan("example.com", ScanOptions.profile("standard", max_depth=1))
    assert offline["crawl"]["max_depth"] == 1
    assert offline["templates"] >= 9
    assert result["templates_run"] == offline["templates"]
    assert result["cookies"][0]["name"] == "sid"  # taken from the crawl
    assert result["authenticated"] is False


def test_run_scan_marks_authenticated(offline):
    result = runner.run_scan("example.com", ScanOptions(auth_headers={"Authorization": "x"}))
    assert result["authenticated"] is True


def test_cli_sarif_and_fail_on(offline, capsys):
    code = cli.main(["scan", "example.com", "-f", "sarif", "--fail-on", "high"])
    assert code == 3  # HTTPS not enforced is High
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


def test_cli_standard_profile_and_auth_flags(offline, capsys):
    code = cli.main(
        ["scan", "example.com", "-p", "standard", "--depth", "1", "-H", "X-Test: 1", "-b", "a=1"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Pages crawled:  1" in out
    assert "Findings:" in out


def test_cli_rejects_bad_header(offline, capsys):
    assert cli.main(["scan", "example.com", "-H", "broken"]) == 2
    assert "Name: value" in capsys.readouterr().err


def test_cli_templates_list_and_validate(tmp_path, capsys):
    assert cli.main(["templates", "list"]) == 0
    assert "git-config-exposed" in capsys.readouterr().out
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: x\n", encoding="utf-8")
    assert cli.main(["templates", "validate", str(tmp_path)]) == 1
    assert "FAIL" in capsys.readouterr().out
