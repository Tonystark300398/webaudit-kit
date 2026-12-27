"""Main window of the webaudit-kit desktop app."""

from __future__ import annotations

import datetime as _dt
import html
import logging
import os
from typing import Any
from urllib.parse import urlparse

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QAction, QBrush, QColor, QDesktopServices, QFont, QKeySequence
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from webaudit import __version__
from webaudit.core import owasp
from webaudit.core.checks import SECURITY_HEADERS
from webaudit.core.findings import Finding, Severity, collect_findings, severity_counts
from webaudit.core.runner import ScanOptions
from webaudit.gui import theme
from webaudit.gui.settings_dialog import SettingsDialog
from webaudit.gui.widgets import (
    ScoreRing,
    SeverityBar,
    SeverityDelegate,
    SeverityTile,
    StatCard,
    panel,
)
from webaudit.gui.workers import PROFILES, QtLogHandler, ScanThread, build_options
from webaudit.reporting.exporter import ExportError, ReportExporter, score_label

HEADER_NOTES = {
    "Strict-Transport-Security": "Forces browsers to use HTTPS for future visits.",
    "Content-Security-Policy": "Restricts where scripts, styles and frames may load from.",
    "X-Frame-Options": "Stops other sites from framing pages (clickjacking).",
    "X-Content-Type-Options": "Stops browsers from MIME-sniffing responses.",
}

PAGES = (
    "Dashboard",
    "Findings",
    "OWASP Top 10",
    "Site map",
    "Headers",
    "TLS & cookies",
    "Activity log",
)


def _brush(hex_color: str) -> QBrush:
    return QBrush(QColor(hex_color))


def _table(columns: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(columns))
    table.setHorizontalHeaderLabels(columns)
    table.verticalHeader().setVisible(False)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.setWordWrap(False)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setDefaultSectionSize(36)
    table.horizontalHeader().setHighlightSections(False)
    table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft)
    return table


class AuthorisationDialog(QDialog):
    """Asks the user to confirm they may test the target before scanning it."""

    def __init__(self, target: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confirm authorisation")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(12)
        title = QLabel("Authorised testing only")
        title.setStyleSheet("font-size: 12pt; font-weight: 600;")
        text = QLabel(
            f"You are about to scan <b>{html.escape(target)}</b>.<br><br>"
            "Active probes send crafted requests (for example harmless XSS and open-redirect "
            "markers). Scanning systems without permission may be illegal."
        )
        text.setWordWrap(True)
        self.confirm = QCheckBox("I own this target or have written permission to test it")
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        ok = buttons.button(QDialogButtonBox.StandardButton.Ok)
        ok.setText("Start scan")
        ok.setEnabled(False)
        self.confirm.toggled.connect(ok.setEnabled)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        for widget in (title, text, self.confirm, buttons):
            layout.addWidget(widget)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"webaudit-kit {__version__}")
        self.resize(1320, 840)
        self.setMinimumSize(1080, 680)

        self.result: dict[str, Any] | None = None
        self.findings: list[Finding] = []
        self.thread: ScanThread | None = None
        self.authorised_targets: set[str] = set()
        self.profile_label = PROFILES[0][0]
        self.settings = ScanOptions()

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_top_bar())

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav.setFixedWidth(190)
        for name in PAGES:
            QListWidgetItem(name, self.nav)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_dashboard())
        self.stack.addWidget(self._build_findings())
        self.stack.addWidget(self._build_owasp())
        self.stack.addWidget(self._build_sitemap())
        self.stack.addWidget(self._build_headers())
        self.stack.addWidget(self._build_tls_cookies())
        self.stack.addWidget(self._build_log())
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        body.addWidget(self.nav)
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)

        self._build_menu()
        self._build_status_bar()
        self._install_log_handler()
        self._render()

    # ------------------------------------------------------------------ layout

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(18, 12, 18, 12)
        layout.setSpacing(10)

        brand = QLabel("webaudit")
        brand.setObjectName("Brand")
        accent = QLabel("kit")
        accent.setObjectName("BrandAccent")
        brand_box = QHBoxLayout()
        brand_box.setSpacing(2)
        brand_box.addWidget(brand)
        brand_box.addWidget(accent)
        layout.addLayout(brand_box)
        layout.addSpacing(18)

        self.target_input = QLineEdit()
        self.target_input.setObjectName("Target")
        self.target_input.setPlaceholderText("Target URL or domain, e.g. https://example.com")
        self.target_input.setClearButtonEnabled(True)
        self.target_input.returnPressed.connect(self.start_scan)
        layout.addWidget(self.target_input, 1)

        self.profile = QComboBox()
        for label, _checks in PROFILES:
            self.profile.addItem(label)
        self.profile.setMinimumWidth(250)
        self.profile.setToolTip(
            "Quick scan sends ordinary requests only. Other profiles send active probes."
        )
        layout.addWidget(self.profile)

        self.scan_button = QPushButton("Start scan")
        self.scan_button.setObjectName("Primary")
        self.scan_button.setMinimumWidth(110)
        self.scan_button.clicked.connect(self.start_scan)
        layout.addWidget(self.scan_button)

        self.settings_button = QPushButton("Settings")
        self.settings_button.setToolTip("Crawl limits, template folder and authentication")
        self.settings_button.clicked.connect(self.edit_settings)
        layout.addWidget(self.settings_button)

        self.export_button = QPushButton("Export report")
        self.export_button.clicked.connect(self.export_report)
        layout.addWidget(self.export_button)
        return bar

    def _page(self, title: str, subtitle: str) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(26, 22, 26, 22)
        layout.setSpacing(16)
        head = QVBoxLayout()
        head.setSpacing(2)
        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        sub = QLabel(subtitle)
        sub.setObjectName("Muted")
        head.addWidget(heading)
        head.addWidget(sub)
        layout.addLayout(head)
        return page, layout

    def _build_dashboard(self) -> QWidget:
        page, layout = self._page("Dashboard", "Overview of the latest scan")

        top = QHBoxLayout()
        top.setSpacing(16)
        score_panel, score_layout = panel("Security score")
        self.ring = ScoreRing()
        score_layout.addWidget(self.ring, 0, Qt.AlignmentFlag.AlignHCenter)
        self.rating = QLabel("No scan yet")
        self.rating.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.rating.setObjectName("Muted")
        score_layout.addWidget(self.rating)
        score_panel.setFixedWidth(240)
        top.addWidget(score_panel)

        info_panel, info_layout = panel("Target")
        grid = QGridLayout()
        grid.setHorizontalSpacing(28)
        grid.setVerticalSpacing(16)
        self.cards = {
            name: StatCard(name)
            for name in ("URL", "HTTP status", "Response time", "HTTPS", "Server", "Scan profile")
        }
        for i, card in enumerate(self.cards.values()):
            grid.addWidget(card, i // 3, i % 3)
        info_layout.addLayout(grid)
        info_layout.addStretch(1)
        top.addWidget(info_panel, 1)
        layout.addLayout(top)

        sev_panel, sev_layout = panel("Findings by severity")
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tiles = {level: SeverityTile(level) for level in Severity}
        for tile in self.tiles.values():
            tiles.addWidget(tile)
        sev_layout.addLayout(tiles)
        self.sev_bar = SeverityBar()
        sev_layout.addWidget(self.sev_bar)
        layout.addWidget(sev_panel)

        top_panel, top_layout = panel("Top findings")
        self.top_table = _table(["Severity", "Issue", "Location"])
        self.top_table.setItemDelegateForColumn(0, SeverityDelegate(self.top_table))
        hh = self.top_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.top_table.setColumnWidth(0, 110)
        self.top_table.cellDoubleClicked.connect(lambda row, _col: self._open_finding(row))
        top_layout.addWidget(self.top_table)
        self.top_empty = QLabel("Enter a target above and start a scan.")
        self.top_empty.setObjectName("Empty")
        self.top_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top_layout.addWidget(self.top_empty, 1)
        layout.addWidget(top_panel, 1)
        return page

    def _build_findings(self) -> QWidget:
        page, layout = self._page("Findings", "Issues found, most severe first")

        tools = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by text...")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All severities"] + [s.value for s in Severity])
        self.sev_filter.currentIndexChanged.connect(self._apply_filter)
        self.owasp_filter = QComboBox()
        self.owasp_filter.addItem("All OWASP categories", "")
        for category in owasp.CATEGORIES:
            self.owasp_filter.addItem(f"{category.code} {category.name}", category.code)
        self.owasp_filter.currentIndexChanged.connect(self._apply_filter)
        self.finding_count = QLabel("")
        self.finding_count.setObjectName("Muted")
        tools.addWidget(self.search, 1)
        tools.addWidget(self.sev_filter)
        tools.addWidget(self.owasp_filter)
        tools.addWidget(self.finding_count)
        layout.addLayout(tools)

        split = QSplitter(Qt.Orientation.Vertical)
        self.table = _table(["Severity", "OWASP", "Issue", "Category", "Location"])
        self.table.setItemDelegateForColumn(0, SeverityDelegate(self.table))
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 110)
        self.table.itemSelectionChanged.connect(self._show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([420, 240])
        layout.addWidget(split, 1)
        return page

    def _build_owasp(self) -> QWidget:
        page, layout = self._page(
            f"OWASP Top 10:{owasp.EDITION}",
            "Findings grouped by category. Double-click a row to see its findings.",
        )
        self.owasp_table = _table(["Category", "Findings", "Worst", "What is checked"])
        self.owasp_table.setItemDelegateForColumn(2, SeverityDelegate(self.owasp_table))
        hh = self.owasp_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.owasp_table.setColumnWidth(2, 110)
        self.owasp_table.cellDoubleClicked.connect(lambda row, _col: self._open_owasp(row))
        layout.addWidget(self.owasp_table, 1)
        note = QLabel(
            "A scan from outside sees only what the site exposes over HTTP. Categories such as "
            "Insecure Design or Logging & Alerting need code review and manual testing; "
            "run 'webaudit owasp' for the limits of each check."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        return page

    def _render_owasp(self) -> None:
        rows = owasp.summarise(self.findings)
        self.owasp_table.setRowCount(len(rows))
        for row, summary in enumerate(rows):
            cells = (
                f"{summary.category.code}  {summary.category.name}",
                str(summary.count),
                summary.worst.value if summary.worst else "",
                summary.category.coverage,
            )
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(summary.category.limits if col == 3 else text)
                if col == 1 and summary.count == 0:
                    item.setForeground(_brush(theme.MUTED))
                self.owasp_table.setItem(row, col, item)

    def _open_owasp(self, row: int) -> None:
        self.owasp_filter.setCurrentIndex(row + 1)
        self.nav.setCurrentRow(PAGES.index("Findings"))

    def _build_sitemap(self) -> QWidget:
        page, layout = self._page(
            "Site map", "Pages found by the crawler (Standard and Full scans)"
        )
        self.sitemap_info = QLabel("")
        self.sitemap_info.setObjectName("Muted")
        layout.addWidget(self.sitemap_info)
        self.sitemap_table = _table(["Status", "URL", "Title", "Forms", "Depth"])
        hh = self.sitemap_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.sitemap_table, 1)
        return page

    def _build_tls_cookies(self) -> QWidget:
        page, layout = self._page("TLS & cookies", "Certificate, protocols and cookie attributes")
        tls_panel, tls_layout = panel("TLS")
        grid = QGridLayout()
        grid.setHorizontalSpacing(28)
        grid.setVerticalSpacing(14)
        self.tls_cards = {
            name: StatCard(name)
            for name in (
                "Protocol",
                "Certificate trusted",
                "Expires",
                "Subject",
                "Issuer",
                "Legacy TLS",
            )
        }
        for i, card in enumerate(self.tls_cards.values()):
            grid.addWidget(card, i // 3, i % 3)
        tls_layout.addLayout(grid)
        layout.addWidget(tls_panel)

        self.cookie_table = _table(["Cookie", "Secure", "HttpOnly", "SameSite", "Issues"])
        hh = self.cookie_table.horizontalHeader()
        for col in range(4):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.cookie_table, 1)
        return page

    def _build_headers(self) -> QWidget:
        page, layout = self._page(
            "Security headers", "HTTP response headers that harden the browser"
        )
        self.header_table = _table(["Header", "Status", "Value", "Purpose"])
        hh = self.header_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.header_table, 1)
        return page

    def _build_log(self) -> QWidget:
        page, layout = self._page("Activity log", "What the scanner is doing, as it happens")
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        mono = QFont("Cascadia Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSizeF(9.5)
        self.log_view.setFont(mono)
        self.log_view.setMaximumBlockCount(5000)
        layout.addWidget(self.log_view, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        clear = QPushButton("Clear")
        clear.setObjectName("Ghost")
        clear.clicked.connect(self.log_view.clear)
        row.addWidget(clear)
        layout.addLayout(row)
        return page

    def _build_menu(self) -> None:
        menu = self.menuBar()
        file_menu = menu.addMenu("&File")
        self._action(file_menu, "New scan", "Ctrl+N", self.new_scan)
        self._action(file_menu, "Export report...", "Ctrl+E", self.export_report)
        file_menu.addSeparator()
        self._action(file_menu, "Quit", "Ctrl+Q", self.close)

        view_menu = menu.addMenu("&View")
        for i, name in enumerate(PAGES):
            self._action(
                view_menu, name, f"Ctrl+{i + 1}", lambda _=False, i=i: self.nav.setCurrentRow(i)
            )

        help_menu = menu.addMenu("&Help")
        self._action(help_menu, "Authorised use", None, self._show_authorised_use)
        self._action(help_menu, "About webaudit-kit", None, self._show_about)

    def _action(self, menu, text: str, shortcut: str | None, slot) -> QAction:
        action = QAction(text, self)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(slot)
        menu.addAction(action)
        return action

    def _build_status_bar(self) -> None:
        bar = self.statusBar()
        self.status = QLabel("Ready")
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedWidth(160)
        self.progress.setTextVisible(False)
        self.progress.hide()
        bar.addWidget(self.status, 1)
        bar.addPermanentWidget(self.progress)
        bar.addPermanentWidget(QLabel(f"v{__version__}"))

    def _install_log_handler(self) -> None:
        self.log_handler = QtLogHandler()
        self.log_handler.emitter.message.connect(self.log_view.appendPlainText)
        logger = logging.getLogger("webaudit")
        logger.addHandler(self.log_handler)
        if logger.level == logging.NOTSET or logger.level > logging.INFO:
            logger.setLevel(logging.INFO)

    # ------------------------------------------------------------------ actions

    def start_scan(self) -> None:
        if self.thread and self.thread.isRunning():
            return
        target = self.target_input.text().strip()
        if not target:
            self.target_input.setFocus()
            self.status.setText("Enter a target URL or domain first.")
            return
        key = target.lower()
        if key not in self.authorised_targets:
            if AuthorisationDialog(target, self).exec() != QDialog.DialogCode.Accepted:
                return
            self.authorised_targets.add(key)

        label, preset = PROFILES[self.profile.currentIndex()]
        self.profile_label = label
        options = build_options(preset, self.settings)
        auth = " (authenticated)" if options.auth_headers or options.auth_cookies else ""
        self.log_view.appendPlainText(f"--- {label}{auth}: {target} ---")
        self.thread = ScanThread(target, options)
        self.thread.progress.connect(self.status.setText)
        self.thread.completed.connect(self._on_completed)
        self.thread.failed.connect(self._on_failed)
        self.thread.finished.connect(self._on_finished)
        self._set_busy(True)
        self.thread.start()

    def edit_settings(self) -> None:
        dialog = SettingsDialog(self.settings, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.settings = dialog.settings()
            auth = bool(self.settings.auth_headers or self.settings.auth_cookies)
            self.settings_button.setText("Settings (auth)" if auth else "Settings")
            self.status.setText("Scan settings saved.")

    def new_scan(self) -> None:
        if self.thread and self.thread.isRunning():
            return
        self.result = None
        self.findings = []
        self.target_input.clear()
        self.target_input.setFocus()
        self._render()
        self.status.setText("Ready")

    def export_report(self) -> None:
        if not self.result:
            QMessageBox.information(self, "Export report", "Run a scan before exporting a report.")
            return
        host = urlparse(str(self.result.get("url", ""))).hostname or "target"
        default = f"webaudit-{host}-{_dt.date.today():%Y%m%d}.html"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export report",
            default,
            "HTML report (*.html);;PDF report (*.pdf);;JSON (*.json);;Plain text (*.txt)",
        )
        if not path:
            return
        fmt = os.path.splitext(path)[1].lstrip(".").lower()
        if fmt not in ("html", "pdf", "json", "txt"):
            fmt, path = "html", path + ".html"
        try:
            ReportExporter(self.result).export_report(path, fmt)
        except ExportError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        box = QMessageBox(self)
        box.setWindowTitle("Report exported")
        box.setIcon(QMessageBox.Icon.Information)
        box.setText(f"Saved {os.path.basename(path)} ({os.path.getsize(path):,} bytes).")
        open_file = box.addButton("Open report", QMessageBox.ButtonRole.AcceptRole)
        open_dir = box.addButton("Open folder", QMessageBox.ButtonRole.ActionRole)
        box.addButton(QMessageBox.StandardButton.Close)
        box.exec()
        if box.clickedButton() is open_file:
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path)))
        elif box.clickedButton() is open_dir:
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.dirname(os.path.abspath(path))))

    # ------------------------------------------------------------------ scan events

    def _set_busy(self, busy: bool) -> None:
        self.scan_button.setEnabled(not busy)
        self.scan_button.setText("Scanning..." if busy else "Start scan")
        self.target_input.setEnabled(not busy)
        self.profile.setEnabled(not busy)
        self.export_button.setEnabled(not busy)
        self.settings_button.setEnabled(not busy)
        self.progress.setVisible(busy)

    def _on_completed(self, result: dict[str, Any]) -> None:
        self.show_result(result)
        counts = severity_counts(self.findings)
        self.status.setText(
            f"Scan finished: {len(self.findings)} findings "
            f"({counts[Severity.HIGH]} high, {counts[Severity.MEDIUM]} medium)."
        )

    def _on_failed(self, message: str) -> None:
        self.status.setText(message)
        QMessageBox.warning(self, "Scan failed", message)

    def _on_finished(self) -> None:
        self._set_busy(False)

    def show_result(self, result: dict[str, Any]) -> None:
        """Display a scan result (also used by tests and for screenshots)."""
        self.result = result
        self.findings = collect_findings(result)
        self._render()

    # ------------------------------------------------------------------ rendering

    def _render(self) -> None:
        r = self.result
        counts = severity_counts(self.findings)

        self.ring.set_score(float(r["score"]) if r else None)
        self.rating.setText(score_label(float(r["score"])) if r else "No scan yet")
        if r:
            self.cards["URL"].set(str(r.get("url", "")))
            code = int(r.get("http_code") or 0)
            self.cards["HTTP status"].set(
                str(code), theme.PASS if 200 <= code < 400 else theme.FAIL
            )
            self.cards["Response time"].set(f"{r.get('response_time', 0)} ms")
            https = bool(r.get("https"))
            self.cards["HTTPS"].set(
                "Enforced" if https else "Not enforced", theme.PASS if https else theme.FAIL
            )
            self.cards["Server"].set(str(r.get("server") or "Not disclosed"))
            self.cards["Scan profile"].set(self.profile_label)
        else:
            for card in self.cards.values():
                card.set("--")

        for level, tile in self.tiles.items():
            tile.set_count(counts[level])
        self.sev_bar.set_counts(counts)

        top = self.findings[:6]
        self.top_table.setRowCount(len(top))
        for row, f in enumerate(top):
            for col, text in enumerate((f.severity.value, f.title, f.location)):
                self.top_table.setItem(row, col, QTableWidgetItem(text))
        self.top_table.setVisible(bool(top))
        self.top_empty.setVisible(not top)
        self.top_empty.setText("No findings." if r else "Enter a target above and start a scan.")

        self.table.setRowCount(len(self.findings))
        for row, f in enumerate(self.findings):
            cells = (f.severity.value, f.owasp or "-", f.title, f.category, f.location)
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.table.setItem(row, col, item)
        self._apply_filter()
        self.detail.setHtml(self._empty_detail())
        self._render_owasp()

        headers = (r or {}).get("headers") or {}
        names = list(headers) or list(SECURITY_HEADERS)
        self.header_table.setRowCount(len(names))
        for row, name in enumerate(names):
            value = headers.get(name)
            status = QTableWidgetItem("--" if not r else ("Present" if value else "Missing"))
            if r:
                status.setForeground(_brush(theme.PASS if value else theme.FAIL))
            cells = (
                QTableWidgetItem(name),
                status,
                QTableWidgetItem(str(value or "")),
                QTableWidgetItem(HEADER_NOTES.get(name, "")),
            )
            for col, item in enumerate(cells):
                self.header_table.setItem(row, col, item)

        self._render_sitemap()
        self._render_tls_cookies()

        findings_row = PAGES.index("Findings")
        self.nav.item(findings_row).setText(
            f"Findings  ({len(self.findings)})" if r else "Findings"
        )

    def _render_sitemap(self) -> None:
        crawl = (self.result or {}).get("crawl") or {}
        pages = crawl.get("pages") or []
        self.sitemap_table.setRowCount(len(pages))
        for row, pg in enumerate(pages):
            status = QTableWidgetItem(str(pg.get("status")))
            code = int(pg.get("status") or 0)
            status.setForeground(_brush(theme.PASS if code < 400 else theme.FAIL))
            cells = (
                status,
                QTableWidgetItem(str(pg.get("url"))),
                QTableWidgetItem(str(pg.get("title") or "")),
                QTableWidgetItem(str(len(pg.get("forms") or []))),
                QTableWidgetItem(str(pg.get("depth"))),
            )
            for col, item in enumerate(cells):
                item.setToolTip(item.text())
                self.sitemap_table.setItem(row, col, item)
        if not self.result:
            self.sitemap_info.setText("No scan yet.")
        elif not crawl:
            self.sitemap_info.setText("This profile does not crawl. Use Standard or Full scan.")
        else:
            extra = []
            if crawl.get("skipped_by_robots"):
                extra.append(f"{crawl['skipped_by_robots']} skipped by robots.txt")
            if crawl.get("truncated"):
                extra.append("stopped at the page limit")
            if crawl.get("errors"):
                extra.append(f"{crawl['errors']} request error(s)")
            self.sitemap_info.setText(
                f"{len(pages)} page(s) crawled" + (f" ({', '.join(extra)})" if extra else "")
            )

    def _render_tls_cookies(self) -> None:
        tls = (self.result or {}).get("tls") or {}
        cert = tls.get("certificate") or {}
        if not tls:
            for card in self.tls_cards.values():
                card.set("--")
            if self.result:
                self.tls_cards["Protocol"].set("Not checked")
        elif not tls.get("reachable"):
            for card in self.tls_cards.values():
                card.set("--")
            self.tls_cards["Protocol"].set("No TLS endpoint", theme.FAIL)
        else:
            trusted = bool(tls.get("verified"))
            self.tls_cards["Protocol"].set(str(tls.get("protocol") or "--"))
            self.tls_cards["Certificate trusted"].set(
                "Yes" if trusted else f"No ({tls.get('verify_error')})",
                theme.PASS if trusted else theme.FAIL,
            )
            days = cert.get("days_left")
            self.tls_cards["Expires"].set(
                f"in {days} days" if isinstance(days, int) else "--",
                theme.FAIL if isinstance(days, int) and days < 30 else None,
            )
            self.tls_cards["Subject"].set(str(cert.get("subject") or "--"))
            self.tls_cards["Issuer"].set(str(cert.get("issuer") or "--"))
            legacy = tls.get("legacy_protocols") or {}
            accepted = [k for k, v in legacy.items() if v]
            untested = [k for k, v in legacy.items() if v is None]
            if accepted:
                self.tls_cards["Legacy TLS"].set("Accepts " + ", ".join(accepted), theme.FAIL)
            elif legacy and not untested:
                self.tls_cards["Legacy TLS"].set("Refused", theme.PASS)
            else:
                self.tls_cards["Legacy TLS"].set("Not tested")

        cookies = (self.result or {}).get("cookies") or []
        self.cookie_table.setRowCount(len(cookies))
        for row, c in enumerate(cookies):

            def flag(ok: bool) -> QTableWidgetItem:
                item = QTableWidgetItem("Yes" if ok else "No")
                item.setForeground(_brush(theme.PASS if ok else theme.FAIL))
                return item

            cells = (
                QTableWidgetItem(str(c.get("name"))),
                flag(bool(c.get("secure"))),
                flag(bool(c.get("http_only"))),
                QTableWidgetItem(str(c.get("same_site") or "--")),
                QTableWidgetItem(", ".join(c.get("issues") or []) or "OK"),
            )
            for col, item in enumerate(cells):
                self.cookie_table.setItem(row, col, item)

    def _apply_filter(self) -> None:
        text = self.search.text().strip().lower()
        level = self.sev_filter.currentText()
        code = self.owasp_filter.currentData() or ""
        shown = 0
        for row, f in enumerate(self.findings):
            haystack = " ".join((f.title, f.category, f.location, f.description)).lower()
            visible = (
                (level == "All severities" or f.severity.value == level)
                and (not code or f.owasp == code)
                and text in haystack
            )
            self.table.setRowHidden(row, not visible)
            shown += visible
        total = len(self.findings)
        self.finding_count.setText(f"{shown} of {total}" if total else "")

    def _open_finding(self, row: int) -> None:
        self.nav.setCurrentRow(PAGES.index("Findings"))
        self.table.selectRow(row)

    def _empty_detail(self) -> str:
        msg = "Select a finding to see its details." if self.findings else "No findings to show."
        return f"<p style='color:{theme.MUTED}'>{msg}</p>"

    def _show_detail(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self.detail.setHtml(self._empty_detail())
            return
        f = self.findings[rows[0].row()]
        e = html.escape
        color = theme.SEVERITY[f.severity]
        evidence = "".join(f"<li><code>{e(x)}</code></li>" for x in f.evidence)
        self.detail.setHtml(
            f"<h3 style='margin:0'>{e(f.title)}</h3>"
            f"<p><span style='color:{color};font-weight:700'>{f.severity.value}</span>"
            f" &middot; <span style='color:{theme.MUTED}'>{e(f.category)}</span>"
            + (
                f" &middot; <a href='{owasp.BY_CODE[f.owasp].url}'>{e(owasp.BY_CODE[f.owasp].label)}</a>"
                if f.owasp
                else ""
            )
            + "</p>"
            f"<p><b>Location</b><br><code>{e(f.location)}</code></p>"
            f"<p><b>Description</b><br>{e(f.description)}</p>"
            + (f"<p><b>Recommendation</b><br>{e(f.recommendation)}</p>" if f.recommendation else "")
            + (f"<p><b>Evidence</b></p><ul>{evidence}</ul>" if evidence else "")
        )

    # ------------------------------------------------------------------ dialogs

    def _show_authorised_use(self) -> None:
        QMessageBox.information(
            self,
            "Authorised use",
            "Only scan websites you own or have written permission to test.\n\n"
            "The quick scan sends ordinary requests. Other profiles send active probes "
            "(harmless XSS and open-redirect markers, form submissions with quote "
            "characters, requests for sensitive paths).",
        )

    def _show_about(self) -> None:
        QMessageBox.about(
            self,
            "About webaudit-kit",
            f"<b>webaudit-kit {__version__}</b><br>Basic website security auditing.<br><br>"
            "MIT licensed. <a href='https://github.com/Tonystark300398/webaudit-kit'>"
            "github.com/Tonystark300398/webaudit-kit</a>",
        )

    def closeEvent(self, event) -> None:
        logging.getLogger("webaudit").removeHandler(self.log_handler)
        if self.thread and self.thread.isRunning():
            self.thread.wait(3000)
        super().closeEvent(event)


# Name used by earlier versions.
WebsiteScannerApp = MainWindow
