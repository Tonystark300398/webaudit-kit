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
    from webaudit.core.runner import ScanOptions
    from webaudit.gui.workers import PROFILES, ScanThread, build_options

    assert PROFILES[0][1].advanced == () and not PROFILES[0][1].crawl
    for _label, preset in PROFILES:
        for method in preset.advanced:
            assert method == "all" or callable(getattr(AdvancedScanner, method))
    settings = ScanOptions(max_depth=4, auth_headers={"Authorization": "x"})
    combined = build_options(PROFILES[1][1], settings)
    assert combined.crawl and combined.max_depth == 4 and combined.auth_headers
    assert ScanThread("example.com", combined).options is combined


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


@pytest.mark.skipif(not _qt_can_start(), reason="Qt cannot start a QApplication here")
def test_main_window_sorting_triage_and_history(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBAUDIT_HOME", str(tmp_path))
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication

    from webaudit.gui.main_window import INDEX_ROLE, PAGES, MainWindow

    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    assert "History" in PAGES and window.stop_button.isHidden()
    window.show_result(dict(SAMPLE))
    total = len(window.active)

    # Sorting by severity keeps every row pointing at its own finding.
    window.table.sortItems(0, Qt.SortOrder.DescendingOrder)
    window.table.selectRow(0)
    picked = window._selected_finding()
    index = window.table.item(0, 0).data(INDEX_ROLE)
    assert picked is window.findings[index]

    # A false-positive mark hides the finding, saves it and raises the score.
    before = window.result["score"]
    window._mark_selected("false_positive")
    assert len(window.active) == total - 1
    assert window.result["score"] >= before
    hidden = sum(window.table.isRowHidden(r) for r in range(window.table.rowCount()))
    assert hidden == 1
    window.show_triaged.setChecked(True)
    assert not any(window.table.isRowHidden(r) for r in range(window.table.rowCount()))
    assert (tmp_path / "triage.json").exists()

    # A finished scan is saved; the next scan of the same host marks new findings.
    window._on_completed(dict(SAMPLE))
    assert len(window.history.entries()) == 1
    assert window.compared is False  # nothing earlier to compare with
    second = dict(
        SAMPLE, server="Apache/2.4.1", headers=dict(SAMPLE["headers"], **{"X-Frame-Options": None})
    )
    window._on_completed(second)
    assert window.compared and window.new_ids
    statuses = {window.table.item(r, 5).text() for r in range(window.table.rowCount())}
    assert "New" in statuses
    window.close()
    app.processEvents()
