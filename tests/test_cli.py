"""Tests for the webaudit command-line interface (network faked)."""

import json

import pytest

from webaudit import __version__, cli

FAKE_RESULT = {
    "url": "https://example.com/",
    "online": True,
    "http_code": 200,
    "response_time": 12.3,
    "https": True,
    "headers": {"Strict-Transport-Security": "max-age=1", "Content-Security-Policy": None},
    "directory_listing": [],
    "server": None,
    "score": 70.0,
    "total_points": 100,
    "achieved_points": 70,
    "security_checks": {},
    "recommendations": ["Add a Content-Security-Policy header to mitigate XSS."],
    "warnings": ["Missing security header: Content-Security-Policy"],
    "timestamp": "00:00:00 01/01/2026",
}


@pytest.fixture
def fake_scan(monkeypatch):
    monkeypatch.setattr("webaudit.core.scan.run_basic_scan", lambda target: dict(FAKE_RESULT))
    monkeypatch.setattr("webaudit.core.runner.check_cookies", lambda url: [])
    monkeypatch.setattr("webaudit.core.runner.check_tls", lambda url: {"reachable": False})


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_scan_text_output(fake_scan, capsys):
    assert cli.main(["scan", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "https://example.com/" in out
    assert "Risk score:" in out and "/100" in out


def test_scan_json_output(fake_scan, capsys):
    assert cli.main(["scan", "example.com", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["basic_score"] == 70.0  # the old header/HTTPS score is kept
    assert 0 <= data["score"] <= 100  # the risk score covers every finding


def test_scan_writes_report_file(fake_scan, tmp_path, capsys):
    out = tmp_path / "r.json"
    assert cli.main(["scan", "example.com", "-f", "json", "-o", str(out)]) == 0
    assert "https://example.com/" in out.read_text(encoding="utf-8")


def test_html_needs_output(fake_scan, capsys):
    assert cli.main(["scan", "example.com", "-f", "html"]) == 2
    assert "--output" in capsys.readouterr().err


def test_unreachable_target_exit_code(monkeypatch, capsys):
    from webaudit.core.scan import ScanError

    def boom(target):
        raise ScanError("down")

    monkeypatch.setattr("webaudit.core.scan.run_basic_scan", boom)
    assert cli.main(["scan", "down.invalid"]) == 2
    assert "down" in capsys.readouterr().err
