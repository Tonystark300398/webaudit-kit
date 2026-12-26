"""Report export works without Qt and reports errors as ExportError."""

import json

import pytest

from webaudit.reporting import ExportError, ReportExporter

RESULTS = {
    "url": "https://example.com",
    "score": 80,
    "headers": {},
    "warnings": [],
    "recommendations": [],
}


@pytest.mark.parametrize("fmt", ["json", "txt", "html"])
def test_export_formats(tmp_path, fmt):
    out = tmp_path / f"report.{fmt}"
    ReportExporter(RESULTS).export_report(str(out), fmt)
    text = out.read_text(encoding="utf-8")
    assert "https://example.com" in text
    if fmt == "json":
        data = json.loads(text)
        assert data["summary"]["target"] == "https://example.com"
        assert isinstance(data["findings"], list)


def test_unsupported_format_raises(tmp_path):
    with pytest.raises(ExportError):
        ReportExporter(RESULTS).export_report(str(tmp_path / "r.xml"), "xml")


def test_pdf_export(tmp_path):
    pytest.importorskip("reportlab")
    out = tmp_path / "report.pdf"
    ReportExporter(RESULTS).export_report(str(out), "pdf")
    assert out.read_bytes().startswith(b"%PDF")


def test_reports_are_english_and_list_findings(tmp_path):
    results = {**RESULTS, "https": False, "headers": {"Content-Security-Policy": None}}
    out = tmp_path / "report.html"
    ReportExporter(results).export_report(str(out), "html")
    text = out.read_text(encoding="utf-8")
    assert "Security assessment report" in text
    assert "HTTPS not enforced" in text
    assert "Missing Content-Security-Policy header" in text
