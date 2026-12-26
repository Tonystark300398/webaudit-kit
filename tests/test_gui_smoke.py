"""Smoke tests for the GUI layer. Skipped when PyQt6 is not installed."""

import os
import subprocess
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")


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
    from webaudit.gui import app, main_window, themes

    assert callable(app.main)
    assert main_window.WebsiteScannerApp.__name__ == "WebsiteScannerApp"
    assert callable(themes.get_security_theme)


def test_workers_wire_up():
    from webaudit.core.advanced import AdvancedScanner
    from webaudit.gui.workers import _ADVANCED_STEPS, AdvancedScanThread, BasicScanThread

    assert BasicScanThread("example.com").url == "example.com"
    assert AdvancedScanThread("https://example.com", "xss").scan_type == "xss"
    for method, _message in _ADVANCED_STEPS.values():
        assert callable(getattr(AdvancedScanner, method))
    assert callable(AdvancedScanner.scan_all)


@pytest.mark.skipif(not _qt_can_start(), reason="Qt cannot start a QApplication here")
def test_main_window_builds():
    from PyQt6.QtWidgets import QApplication

    from webaudit.gui.main_window import WebsiteScannerApp

    app = QApplication.instance() or QApplication([])
    window = WebsiteScannerApp()
    assert "SCANNER" in window.windowTitle().upper()
    window.close()
    app.processEvents()
