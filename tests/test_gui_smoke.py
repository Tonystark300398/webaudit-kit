"""Smoke tests for the GUI layer. Skipped when PyQt6 is not installed."""

import os
import subprocess
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")

SAMPLE = {
    "url": "http://example.com/",
    "http_code": 200,
    "response_time": 42.0,
    "https": False,
    "headers": {
        "Strict-Transport-Security": None,
        "Content-Security-Policy": None,
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    },
    "directory_listing": ["http://example.com/uploads/"],
    "server": "Apache/2.4.1",
    "score": 35.0,
}


def _qt_can_start() -> bool:
    probe = "from PyQt6.QtWidgets import QApplication; QApplication([])"
    try:
        return (
            subprocess.run(  # noqa: S603  (runs this interpreter)
                [sys.executable, "-c", probe], timeout=30, capture_output=True
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def test_gui_modules_import():
    from webaudit.gui import app, main_window, theme

    assert callable(app.main)
    assert main_window.WebsiteScannerApp is main_window.MainWindow
    assert "QMainWindow" in theme.STYLESHEET


def test_scan_profiles_point_at_real_methods():
    from webaudit.core.advanced import AdvancedScanner
    from webaudit.gui.workers import PROFILES, ScanThread

    assert PROFILES[0][1] == ()
    for _label, checks in PROFILES:
        for method in checks:
            assert method == "all" or callable(getattr(AdvancedScanner, method))
    assert ScanThread("example.com", ("all",)).checks == ("all",)


@pytest.mark.skipif(not _qt_can_start(), reason="Qt cannot start a QApplication here")
def test_main_window_shows_a_result():
    from PyQt6.QtWidgets import QApplication

    from webaudit.gui.main_window import MainWindow
    from webaudit.gui.theme import STYLESHEET

    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLESHEET)
    window = MainWindow()
    assert window.windowTitle().startswith("webaudit-kit")
    window.show_result(SAMPLE)
    assert window.table.rowCount() == len(window.findings) >= 4
    assert window.findings[0].severity.value == "High"
    window.sev_filter.setCurrentText("High")
    hidden = sum(window.table.isRowHidden(r) for r in range(window.table.rowCount()))
    assert hidden == window.table.rowCount() - 1
    window.close()
    app.processEvents()
