"""Qt worker threads so scans never block the GUI. All scan logic lives in webaudit.core."""

from __future__ import annotations

from typing import Any

from PyQt5.QtCore import QThread, pyqtSignal

from webaudit.core.advanced import AdvancedScanner
from webaudit.core.scan import ScanError, run_basic_scan


class BasicScanThread(QThread):
    """Runs :func:`webaudit.core.scan.run_basic_scan` in the background."""

    scan_complete = pyqtSignal(dict)
    scan_error = pyqtSignal(str)

    def __init__(self, url: str) -> None:
        super().__init__()
        self.url = url

    def run(self) -> None:
        try:
            self.scan_complete.emit(run_basic_scan(self.url))
        except ScanError as exc:
            self.scan_error.emit(str(exc))
        except Exception as exc:  # keep the GUI alive on unexpected errors
            self.scan_error.emit(f"Lỗi: {exc}")


_ADVANCED_STEPS: dict[str, tuple[str, str]] = {
    "common_vulns": ("common_vulnerabilities_scan", "Đang quét lỗi phổ biến..."),
    "xss": ("basic_xss_scan", "Đang quét XSS cơ bản..."),
    "open_redirect": ("open_redirect_scan", "Đang quét Open Redirect..."),
    "directory": ("directory_listing_scan", "Đang quét Directory Listing..."),
}


class AdvancedScanThread(QThread):
    """Runs one or all :class:`webaudit.core.advanced.AdvancedScanner` checks."""

    scan_complete = pyqtSignal(dict, str)  # results, scan_type
    scan_error = pyqtSignal(str, str)  # error, scan_type
    scan_progress = pyqtSignal(str, str)  # message, scan_type

    def __init__(self, url: str, scan_type: str = "all") -> None:
        super().__init__()
        self.url = url
        self.scan_type = scan_type
        self.scanner: AdvancedScanner | None = None

    def run(self) -> None:
        try:
            self.scanner = AdvancedScanner(self.url)
            results: dict[str, Any]
            if self.scan_type == "all":
                self.scan_progress.emit("Đang quét tất cả tính năng...", self.scan_type)
                results = self.scanner.scan_all()
            elif self.scan_type in _ADVANCED_STEPS:
                method, message = _ADVANCED_STEPS[self.scan_type]
                self.scan_progress.emit(message, self.scan_type)
                getattr(self.scanner, method)()
                results = self.scanner.results
            else:
                self.scan_error.emit(f"Loại quét không hợp lệ: {self.scan_type}", self.scan_type)
                return
            self.scan_complete.emit(results, self.scan_type)
        except Exception as exc:  # keep the GUI alive on unexpected errors
            self.scan_error.emit(f"Lỗi khi quét: {exc}", self.scan_type)
