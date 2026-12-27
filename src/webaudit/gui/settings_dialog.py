"""Scan settings: safety limits, crawl limits, extra template folder and authentication."""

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

from webaudit.core.discovery import load_wordlist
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

        safety_box = QGroupBox("Safety")
        safety = QFormLayout(safety_box)
        self.rate = QDoubleSpinBox()
        self.rate.setRange(0, 100)
        self.rate.setDecimals(1)
        self.rate.setSuffix(" req/s")
        self.rate.setSpecialValueText("Unlimited")
        self.rate.setValue(settings.rate or 0)
        self.rate.setToolTip("Slows down further when the server answers 429 or 503.")
        self.scope = QLineEdit(", ".join(settings.scope))
        self.scope.setPlaceholderText("Optional: example.com, *.example.com, 10.0.0.0/24")
        self.scope.setToolTip("When set, requests to any other host are blocked.")
        self.forms = QCheckBox("Allow active probes to submit POST forms")
        self.forms.setChecked(settings.allow_form_submission)
        forms_note = QLabel(
            "Can create records, send messages or lock accounts. Use on test systems only."
        )
        forms_note.setObjectName("Muted")
        forms_note.setWordWrap(True)
        safety.addRow("Maximum request rate", self.rate)
        safety.addRow("Allowed hosts", self.scope)
        safety.addRow("", self.forms)
        safety.addRow("", forms_note)
        layout.addWidget(safety_box)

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
        self.render_js = QCheckBox("Render JavaScript with headless Chromium (needs [browser])")
        self.render_js.setChecked(settings.render_js)
        crawl.addRow("Maximum depth", self.depth)
        crawl.addRow("Maximum pages", self.pages)
        crawl.addRow("Delay between requests", self.delay)
        crawl.addRow("", self.robots)
        crawl.addRow("", self.render_js)
        layout.addWidget(crawl_box)

        recon_box = QGroupBox("Recon and content discovery")
        recon = QFormLayout(recon_box)
        self.recon = QCheckBox("Fingerprint technologies, outdated libraries and WAF / CDN")
        self.recon.setChecked(settings.recon)
        self.waf_probe = QCheckBox(
            "Send one inert attack-like request to test the WAF (always in Full)"
        )
        self.waf_probe.setChecked(settings.waf_probe)
        self.wordlist = QLineEdit(settings.wordlist)
        self.wordlist.setPlaceholderText("Built-in list (about 100 paths); or choose a file")
        wl_browse = QPushButton("Browse...")
        wl_browse.setObjectName("Ghost")
        wl_browse.clicked.connect(self._browse_wordlist)
        wl_row = QHBoxLayout()
        wl_row.addWidget(self.wordlist, 1)
        wl_row.addWidget(wl_browse)
        self.extensions = QLineEdit(", ".join(settings.extensions))
        self.extensions.setPlaceholderText("Optional, e.g. php, bak")
        self.max_words = QSpinBox()
        self.max_words.setRange(1, 50_000)
        self.max_words.setValue(settings.max_words)
        self.evidence = QCheckBox(
            "Keep request / response evidence for findings (credentials redacted)"
        )
        self.evidence.setChecked(settings.evidence)
        recon.addRow("", self.recon)
        recon.addRow("", self.waf_probe)
        recon.addRow("Discovery wordlist", wl_row)
        recon.addRow("Extensions", self.extensions)
        recon.addRow("Maximum words", self.max_words)
        recon.addRow("", self.evidence)
        layout.addWidget(recon_box)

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

    def _browse_wordlist(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose a wordlist", "", "Text files (*.txt);;All files (*)"
        )
        if path:
            self.wordlist.setText(path)

    def _accept(self) -> None:
        try:
            headers = parse_headers(self.headers.toPlainText().splitlines())
            cookies = parse_cookies(self.cookies.toPlainText().splitlines())
            folder = self.template_dir.text().strip()
            if folder:
                load_templates([folder], include_builtin=False)
            scope = [h.strip() for h in self.scope.text().replace(";", ",").split(",") if h.strip()]
            wordlist = self.wordlist.text().strip()
            if wordlist and not load_wordlist(wordlist):
                raise ValueError(f"The wordlist {wordlist} has no entries.")
            extensions = [x.strip() for x in self.extensions.text().split(",") if x.strip()]
        except (ValueError, TemplateError, OSError) as exc:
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
            rate=self.rate.value() or None,
            scope=scope,
            allow_form_submission=self.forms.isChecked(),
            render_js=self.render_js.isChecked(),
            recon=self.recon.isChecked(),
            waf_probe=self.waf_probe.isChecked(),
            wordlist=wordlist,
            extensions=extensions,
            max_words=self.max_words.value(),
            evidence=self.evidence.isChecked(),
        )
        self.accept()

    def settings(self) -> ScanOptions:
        return self._settings
