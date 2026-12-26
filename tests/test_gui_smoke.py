"""Smoke tests for the GUI layer: imports, scan threads and report export.

Most checks need PyQt5 but no QApplication. Building the main window does need
one; that test is skipped when Qt cannot start on the machine (e.g. a headless
CI runner without the offscreen plugin).
"""
import json
import os
import subprocess
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt5.QtWidgets")


def _qt_can_start() -> bool:
    probe = "from PyQt5.QtWidgets import QApplication; QApplication([])"
    try:
        return subprocess.run([sys.executable, "-c", probe], timeout=30,
                              capture_output=True).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def test_gui_module_imports():
    from src.gui.main_window import WebsiteScannerApp
    from src.gui import AdvancedScanPanel, get_security_theme

    assert WebsiteScannerApp.__name__ == "WebsiteScannerApp"
    assert callable(get_security_theme)
    assert AdvancedScanPanel is not None


def test_scan_threads_wire_up():
    from src.controllers import AdvancedScanThread, BasicScanThread
    from src.core.common_scanner import CommonScanner

    basic = BasicScanThread("example.com")
    advanced = AdvancedScanThread("https://example.com", "xss")
    assert basic.url == "example.com"
    assert advanced.scan_type == "xss"
    # The advanced thread drives CommonScanner, which must expose these entry points.
    for name in ("scan_all", "common_vulnerabilities_scan", "basic_xss_scan",
                 "open_redirect_scan", "directory_listing_scan"):
        assert callable(getattr(CommonScanner, name))


def test_basic_score_and_warnings():
    from src.controllers import BasicScanThread

    t = BasicScanThread("example.com")
    all_good = {
        "Strict-Transport-Security": "x", "X-Frame-Options": "x",
        "X-Content-Type-Options": "x", "Content-Security-Policy": "x",
    }
    good = t.calculate_security_score(True, all_good, [], None)
    bad = t.calculate_security_score(False, {}, ["https://e.com/admin/"], "Apache/2.4.1")
    assert good[0] > bad[0]
    assert t.generate_warnings(False, {}, ["d"], "Apache")  # non-empty list of warnings


def test_report_exporter_json(tmp_path):
    from src.utils.report_generator import ReportExporter

    results = {"url": "https://example.com", "score": 80, "headers": {}, "warnings": []}
    out = tmp_path / "report.json"
    assert ReportExporter(results).export_report(str(out), "json") is True
    assert "https://example.com" in out.read_text(encoding="utf-8")


@pytest.mark.skipif(not _qt_can_start(), reason="Qt cannot start a QApplication here")
def test_main_window_builds():
    from PyQt5.QtWidgets import QApplication
    from src.gui.main_window import WebsiteScannerApp

    app = QApplication.instance() or QApplication([])
    window = WebsiteScannerApp()
    assert "SCANNER" in window.windowTitle().upper()
    window.close()
    app.processEvents()
