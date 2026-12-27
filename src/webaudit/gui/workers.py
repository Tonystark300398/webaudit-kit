"""Background scan thread and a logging bridge so the GUI never blocks."""

from __future__ import annotations

import contextlib
import logging
from dataclasses import replace

from PyQt6.QtCore import QObject, QThread, pyqtSignal

from webaudit.core.runner import ScanOptions, run_scan
from webaudit.core.scan import ScanError
from webaudit.core.templates import TemplateError

# (label, preset). Settings from the Scan settings dialog are applied on top.
PROFILES: list[tuple[str, ScanOptions]] = [
    ("Quick scan (passive)", ScanOptions.profile("quick")),
    ("Standard scan (crawl + templates)", ScanOptions.profile("standard")),
    ("Full scan (+ active probes)", ScanOptions.profile("full")),
    ("Common vulnerabilities only", ScanOptions(advanced=("common_vulnerabilities_scan",))),
    ("Reflected XSS only", ScanOptions(advanced=("basic_xss_scan",))),
    ("Open redirect only", ScanOptions(advanced=("open_redirect_scan",))),
    ("Directory listing only", ScanOptions(advanced=("directory_listing_scan",))),
]


def build_options(preset: ScanOptions, settings: ScanOptions) -> ScanOptions:
    """The preset's choice of checks combined with the user's crawl, template and auth settings."""
    return replace(
        preset,
        max_depth=settings.max_depth,
        max_pages=settings.max_pages,
        respect_robots=settings.respect_robots,
        crawl_delay=settings.crawl_delay,
        template_dirs=list(settings.template_dirs),
        auth_headers=dict(settings.auth_headers),
        auth_cookies=dict(settings.auth_cookies),
    )


class ScanThread(QThread):
    """Runs :func:`webaudit.core.runner.run_scan` off the GUI thread."""

    progress = pyqtSignal(str)
    completed = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, target: str, options: ScanOptions | None = None) -> None:
        super().__init__()
        self.target = target
        self.options = options or ScanOptions()

    def run(self) -> None:
        try:
            result = run_scan(self.target, self.options, progress=self.progress.emit)
            self.completed.emit(result)
        except (ScanError, TemplateError, ValueError) as exc:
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
