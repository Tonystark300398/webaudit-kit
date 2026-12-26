"""Background scan thread and a logging bridge so the GUI never blocks."""

from __future__ import annotations

import contextlib
import logging
from typing import Any

from PyQt6.QtCore import QObject, QThread, pyqtSignal

from webaudit.core.advanced import AdvancedScanner
from webaudit.core.scan import ScanError, run_basic_scan

# (label, advanced checks). An empty tuple runs only the passive basic scan;
# ("all",) runs every advanced check.
PROFILES: list[tuple[str, tuple[str, ...]]] = [
    ("Quick scan (passive)", ()),
    ("Full scan (passive + active probes)", ("all",)),
    ("Common vulnerabilities", ("common_vulnerabilities_scan",)),
    ("Reflected XSS", ("basic_xss_scan",)),
    ("Open redirect", ("open_redirect_scan",)),
    ("Directory listing", ("directory_listing_scan",)),
]


class ScanThread(QThread):
    """Runs the basic scan and, depending on the profile, advanced checks."""

    progress = pyqtSignal(str)
    completed = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, target: str, checks: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.target = target
        self.checks = checks

    def run(self) -> None:
        try:
            self.progress.emit("Running passive checks...")
            result: dict[str, Any] = run_basic_scan(self.target)
            if self.checks:
                self.progress.emit("Running active probes...")
                scanner = AdvancedScanner(result["url"])
                if "all" in self.checks:
                    result["advanced"] = scanner.scan_all()
                else:
                    for method in self.checks:
                        getattr(scanner, method)()
                    result["advanced"] = scanner.results
            self.completed.emit(result)
        except ScanError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # keep the GUI alive on unexpected errors
            logging.getLogger(__name__).exception("scan failed")
            self.failed.emit(f"Unexpected error: {exc}")


class _Emitter(QObject):
    message = pyqtSignal(str)


class QtLogHandler(logging.Handler):
    """Forwards log records to the GUI thread through a Qt signal."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.emitter = _Emitter()
        self.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        with contextlib.suppress(RuntimeError):  # emitter deleted while the app closes
            self.emitter.message.emit(self.format(record))
