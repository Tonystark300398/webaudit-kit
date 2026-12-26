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
        assert json.loads(text)


def test_unsupported_format_raises(tmp_path):
    with pytest.raises(ExportError):
        ReportExporter(RESULTS).export_report(str(tmp_path / "r.xml"), "xml")


def test_pdf_export(tmp_path):
    pytest.importorskip("reportlab")
    out = tmp_path / "report.pdf"
    ReportExporter(RESULTS).export_report(str(out), "pdf")
    assert out.read_bytes().startswith(b"%PDF")
