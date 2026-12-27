"""Scan settings: crawl limits, extra template folder and authentication."""

from __future__ import annotations

from dataclasses import replace

from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from webaudit.core.http import parse_cookies, parse_headers
from webaudit.core.runner import ScanOptions
from webaudit.core.templates import TemplateError, load_templates


class SettingsDialog(QDialog):
    """Edits the parts of :class:`ScanOptions` that do not depend on the profile."""

    def __init__(self, settings: ScanOptions, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Scan settings")
        self.setMinimumWidth(560)
        self._settings = settings
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(14)

        crawl_box = QGroupBox("Crawling (Standard and Full scans)")
        crawl = QFormLayout(crawl_box)
        self.depth = QSpinBox()
        self.depth.setRange(0, 10)
        self.depth.setValue(settings.max_depth)
        self.pages = QSpinBox()
        self.pages.setRange(1, 2000)
        self.pages.setValue(settings.max_pages)
        self.delay = QDoubleSpinBox()
        self.delay.setRange(0, 10)
        self.delay.setSingleStep(0.1)
        self.delay.setSuffix(" s")
        self.delay.setValue(settings.crawl_delay)
        self.robots = QCheckBox("Respect robots.txt")
        self.robots.setChecked(settings.respect_robots)
        crawl.addRow("Maximum depth", self.depth)
        crawl.addRow("Maximum pages", self.pages)
        crawl.addRow("Delay between requests", self.delay)
        crawl.addRow("", self.robots)
        layout.addWidget(crawl_box)

        tpl_box = QGroupBox("Detection templates")
        tpl = QHBoxLayout(tpl_box)
        self.template_dir = QLineEdit(settings.template_dirs[0] if settings.template_dirs else "")
        self.template_dir.setPlaceholderText("Optional folder with extra *.yaml templates")
        browse = QPushButton("Browse...")
        browse.setObjectName("Ghost")
        browse.clicked.connect(self._browse)
        tpl.addWidget(self.template_dir, 1)
        tpl.addWidget(browse)
        layout.addWidget(tpl_box)

        auth_box = QGroupBox("Authentication (sent only to the target host)")
        auth = QVBoxLayout(auth_box)
        auth.addWidget(QLabel("Headers, one per line:"))
        self.headers = QPlainTextEdit(
            "\n".join(f"{k}: {v}" for k, v in settings.auth_headers.items())
        )
        self.headers.setPlaceholderText("Authorization: Bearer eyJ...")
        self.headers.setFixedHeight(70)
        auth.addWidget(self.headers)
        auth.addWidget(QLabel("Cookies, one per line:"))
        self.cookies = QPlainTextEdit(
            "\n".join(f"{k}={v}" for k, v in settings.auth_cookies.items())
        )
        self.cookies.setPlaceholderText("sessionid=abc123")
        self.cookies.setFixedHeight(70)
        auth.addWidget(self.cookies)
        note = QLabel("Use a dedicated test account. Values stay in memory only and are not saved.")
        note.setObjectName("Muted")
        note.setWordWrap(True)
        auth.addWidget(note)
        layout.addWidget(auth_box)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Template folder", self.template_dir.text())
        if folder:
            self.template_dir.setText(folder)

    def _accept(self) -> None:
        try:
            headers = parse_headers(self.headers.toPlainText().splitlines())
            cookies = parse_cookies(self.cookies.toPlainText().splitlines())
            folder = self.template_dir.text().strip()
            if folder:
                load_templates([folder], include_builtin=False)
        except (ValueError, TemplateError) as exc:
            QMessageBox.warning(self, "Invalid settings", str(exc))
            return
        self._settings = replace(
            self._settings,
            max_depth=self.depth.value(),
            max_pages=self.pages.value(),
            crawl_delay=self.delay.value(),
            respect_robots=self.robots.isChecked(),
            template_dirs=[folder] if folder else [],
            auth_headers=headers,
            auth_cookies=cookies,
        )
        self.accept()

    def settings(self) -> ScanOptions:
        return self._settings
