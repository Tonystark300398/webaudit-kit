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
    QScrollArea,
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
from webaudit.core.findings import (
    Finding,
    Severity,
    collect_findings,
    fingerprint,
    severity_counts,
)
from webaudit.core.history import History
from webaudit.core.runner import ScanOptions
from webaudit.core.scoring import risk_score
from webaudit.core.triage import LABELS, TriageError, TriageStore, data_dir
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
from webaudit.gui.workers import (
    PROFILE_NOTES,
    PROFILES,
    QtLogHandler,
    ScanThread,
    build_options,
)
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
    "Recon",
    "Headers",
    "TLS & cookies",
    "History",
    "Activity log",
)

INDEX_ROLE = Qt.ItemDataRole.UserRole
SORT_ROLE = Qt.ItemDataRole.UserRole + 1


class _SortItem(QTableWidgetItem):
    """Table item that sorts by SORT_ROLE when set (severity rank, numbers)."""

    def __lt__(self, other: QTableWidgetItem) -> bool:
        mine, theirs = self.data(SORT_ROLE), other.data(SORT_ROLE)
        if mine is not None and theirs is not None:
            return bool(mine < theirs)
        return super().__lt__(other)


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
            "Standard scans request many pages and sensitive paths. Full scans send "
            "attack-like strings to parameters and, if enabled in Settings, submit forms. "
            "Scanning systems without permission may be illegal."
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
        self.active: list[Finding] = []  # findings not marked false positive / accepted
        self.new_ids: set[str] = set()
        self.compared = False
        self.history = History()
        try:
            self.triage = TriageStore()
        except TriageError as exc:
            logging.getLogger(__name__).warning("%s; starting with an empty triage file", exc)
            self.triage = TriageStore(data_dir() / "triage-new.json")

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
        self.stack.addWidget(self._scrollable(self._build_dashboard()))
        self.stack.addWidget(self._build_findings())
        self.stack.addWidget(self._build_owasp())
        self.stack.addWidget(self._build_sitemap())
        self.stack.addWidget(self._build_recon())
        self.stack.addWidget(self._build_headers())
        self.stack.addWidget(self._build_tls_cookies())
        self.stack.addWidget(self._build_history())
        self.stack.addWidget(self._build_log())
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        body.addWidget(self.nav)
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)

        self._build_menu()
        self._build_status_bar()
        self._install_log_handler()
        self._update_profile_note()
        self._render()
        self._render_history()

    # ------------------------------------------------------------------ layout

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        column = QVBoxLayout(bar)
        column.setContentsMargins(18, 12, 18, 8)
        column.setSpacing(6)
        layout = QHBoxLayout()
        layout.setSpacing(10)
        column.addLayout(layout)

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
        self.profile.setToolTip("What each profile sends is shown below the bar.")
        self.profile.currentIndexChanged.connect(self._update_profile_note)
        layout.addWidget(self.profile)

        self.scan_button = QPushButton("Start scan")
        self.scan_button.setObjectName("Primary")
        self.scan_button.setMinimumWidth(110)
        self.scan_button.clicked.connect(self.start_scan)
        layout.addWidget(self.scan_button)

        self.stop_button = QPushButton("Stop")
        self.stop_button.setToolTip("Stop the scan; requests not yet sent are skipped")
        self.stop_button.clicked.connect(self.stop_scan)
        self.stop_button.hide()
        layout.addWidget(self.stop_button)

        self.settings_button = QPushButton("Settings")
        self.settings_button.setToolTip("Crawl limits, template folder and authentication")
        self.settings_button.clicked.connect(self.edit_settings)
        layout.addWidget(self.settings_button)

        self.export_button = QPushButton("Export report")
        self.export_button.clicked.connect(self.export_report)
        layout.addWidget(self.export_button)

        self.profile_note = QLabel("")
        self.profile_note.setObjectName("Muted")
        column.addWidget(self.profile_note)
        return bar

    def _update_profile_note(self, *_args: object) -> None:
        kind, text = PROFILE_NOTES[self.profile.currentIndex()]
        forms = self.settings.allow_form_submission and kind == "active"
        if forms:
            text = "Sends attack-like strings and SUBMITS POST FORMS (enabled in Settings). " + (
                "Use a test system."
            )
        color = theme.SEVERITY[
            Severity.HIGH if forms else (Severity.MEDIUM if kind == "active" else Severity.INFO)
        ]
        label = "Active" if kind == "active" else "Passive"
        rate = f"{self.settings.rate:g} req/s" if self.settings.rate else "no rate limit"
        scope = f" · scope: {', '.join(self.settings.scope)}" if self.settings.scope else ""
        self.profile_note.setText(
            f"<span style='color:{color};font-weight:600'>{label}</span>"
            f" &nbsp;{html.escape(text)} &nbsp;<span style='color:{theme.MUTED}'>"
            f"({rate}{html.escape(scope)})</span>"
        )

    @staticmethod
    def _scrollable(page: QWidget) -> QScrollArea:
        """Wrap a page so it scrolls instead of being squeezed when the window is short."""
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setStyleSheet("QScrollArea { background: transparent; }")
        page.setObjectName("Root")
        area.setWidget(page)
        return area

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
        score_layout.addSpacing(4)
        score_layout.addWidget(self.ring, 0, Qt.AlignmentFlag.AlignHCenter)
        self.rating = QLabel("Run a scan to see the score.")
        self.rating.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.rating.setObjectName("Muted")
        self.rating.setWordWrap(True)
        score_layout.addWidget(self.rating)
        score_layout.addStretch(1)
        score_panel.setFixedWidth(250)
        score_panel.setMinimumHeight(score_panel.sizeHint().height())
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
        self.show_triaged = QCheckBox("Show marked")
        self.show_triaged.setToolTip("Also list findings marked false positive or accepted risk")
        self.show_triaged.toggled.connect(self._apply_filter)
        self.finding_count = QLabel("")
        self.finding_count.setObjectName("Muted")
        tools.addWidget(self.search, 1)
        tools.addWidget(self.sev_filter)
        tools.addWidget(self.owasp_filter)
        tools.addWidget(self.show_triaged)
        tools.addWidget(self.finding_count)
        layout.addLayout(tools)

        split = QSplitter(Qt.Orientation.Vertical)
        self.table = _table(["Severity", "OWASP", "Issue", "Category", "Location", "Status"])
        self.table.setItemDelegateForColumn(0, SeverityDelegate(self.table))
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setColumnWidth(0, 110)
        self.table.setSortingEnabled(True)
        hh.setSortIndicatorShown(True)
        self.table.itemSelectionChanged.connect(self._show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        detail_box = QWidget()
        detail_layout = QVBoxLayout(detail_box)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        triage_row = QHBoxLayout()
        self.mark_fp = QPushButton("Mark false positive")
        self.mark_accepted = QPushButton("Accept risk")
        self.mark_clear = QPushButton("Clear mark")
        for button, status in (
            (self.mark_fp, "false_positive"),
            (self.mark_accepted, "accepted"),
            (self.mark_clear, ""),
        ):
            button.setObjectName("Ghost")
            button.setEnabled(False)
            button.clicked.connect(lambda _=False, s=status: self._mark_selected(s))
            triage_row.addWidget(button)
        triage_note = QLabel("Marks are saved and hidden from later scans and reports.")
        triage_note.setObjectName("Muted")
        triage_row.addWidget(triage_note, 1)
        detail_layout.addLayout(triage_row)
        detail_layout.addWidget(self.detail, 1)
        split.addWidget(self.table)
        split.addWidget(detail_box)
        split.setSizes([420, 260])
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
        rows = owasp.summarise(self.active)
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

    def _build_recon(self) -> QWidget:
        page, layout = self._page(
            "Recon", "Technologies, WAF / CDN, and unlinked files found by content discovery"
        )
        self.recon_info = QLabel("")
        self.recon_info.setObjectName("Muted")
        self.recon_info.setWordWrap(True)
        layout.addWidget(self.recon_info)
        self.tech_table = _table(["Technology", "Version", "Category", "Seen in", "Known issues"])
        hh = self.tech_table.horizontalHeader()
        for col in range(4):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.tech_table, 1)
        self.discovery_info = QLabel("")
        self.discovery_info.setObjectName("Muted")
        layout.addWidget(self.discovery_info)
        self.discovery_table = _table(["Status", "Path", "Severity", "Why", "Size"])
        hh = self.discovery_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.discovery_table, 1)
        return page

    def _render_recon(self) -> None:
        recon = (self.result or {}).get("recon") or {}
        techs = recon.get("technologies") or []
        issues: dict[str, list[str]] = {}
        for item in recon.get("outdated") or []:
            issues.setdefault(item["name"], []).append(
                f"{item['advisory']} (fixed in {item['fixed_in']})"
            )
        self.tech_table.setRowCount(len(techs))
        for row, tech in enumerate(techs):
            known = ", ".join(issues.get(tech["name"], [])) if tech.get("version") else ""
            cells = (
                QTableWidgetItem(tech["name"]),
                QTableWidgetItem(tech.get("version") or "-"),
                QTableWidgetItem(tech.get("category", "")),
                QTableWidgetItem(tech.get("source", "")),
                QTableWidgetItem(known),
            )
            if known:
                cells[4].setForeground(_brush(theme.SEVERITY[Severity.MEDIUM]))
            for col, item in enumerate(cells):
                item.setToolTip(item.text())
                self.tech_table.setItem(row, col, item)
        waf = recon.get("waf") or {}
        products = ", ".join(w["product"] for w in waf.get("detected") or []) or "none seen"
        probe = waf.get("probe")
        probe_text = ""
        if probe:
            probe_text = (
                " · WAF test request: blocked"
                if probe.get("blocked")
                else " · WAF test request: not blocked"
            )
        if not self.result:
            self.recon_info.setText("No scan yet.")
        elif not recon:
            self.recon_info.setText("Recon was turned off in Settings.")
        else:
            self.recon_info.setText(f"WAF / CDN: {products}{probe_text}")

        discovery = (self.result or {}).get("discovery") or {}
        hits = discovery.get("hits") or []
        self.discovery_table.setRowCount(len(hits))
        for row, hit in enumerate(hits):
            sev = str(hit.get("severity"))
            cells = (
                QTableWidgetItem(str(hit.get("status"))),
                QTableWidgetItem(str(hit.get("path"))),
                QTableWidgetItem(sev),
                QTableWidgetItem(str(hit.get("reason"))),
                QTableWidgetItem(str(hit.get("length"))),
            )
            if sev in ("High", "Medium", "Low"):
                cells[2].setForeground(_brush(theme.SEVERITY[Severity(sev)]))
            for col, item in enumerate(cells):
                item.setToolTip(str(hit.get("url")) if col == 1 else item.text())
                self.discovery_table.setItem(row, col, item)
        if not discovery:
            self.discovery_info.setText(
                "Content discovery runs in Standard and Full scans." if self.result else ""
            )
        else:
            self.discovery_info.setText(
                f"Content discovery: {len(hits)} found from {discovery.get('words_tried', 0)} "
                f"paths ({discovery.get('wordlist', 'built-in')} wordlist)"
                + (
                    " · site answers 200 for missing pages; those were filtered"
                    if discovery.get("soft_404")
                    else ""
                )
            )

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

    def _build_history(self) -> QWidget:
        page, layout = self._page("History", "Earlier scans saved on this computer")
        self.history_table = _table(["Time", "Target", "Risk score", "Findings"])
        hh = self.history_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.history_table.cellDoubleClicked.connect(lambda row, _col: self._open_history(row))
        layout.addWidget(self.history_table, 1)
        row = QHBoxLayout()
        self.history_info = QLabel("")
        self.history_info.setObjectName("Muted")
        row.addWidget(self.history_info, 1)
        open_button = QPushButton("Open scan")
        open_button.clicked.connect(lambda: self._open_history(self.history_table.currentRow()))
        folder = QPushButton("Open folder")
        folder.setObjectName("Ghost")
        folder.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.history.folder)))
        )
        row.addWidget(open_button)
        row.addWidget(folder)
        layout.addLayout(row)
        return page

    def _render_history(self) -> None:
        self._history_entries = self.history.entries()
        self.history_table.setRowCount(len(self._history_entries))
        for row, entry in enumerate(self._history_entries):
            cells = (entry.time, entry.url, f"{entry.score:g}", str(entry.findings))
            for col, text in enumerate(cells):
                self.history_table.setItem(row, col, QTableWidgetItem(text))
        self.history_info.setText(
            f"{len(self._history_entries)} saved scan(s) in {self.history.folder}"
            if self._history_entries
            else "Finished scans are saved here automatically."
        )

    def _open_history(self, row: int) -> None:
        entries = getattr(self, "_history_entries", [])
        if not 0 <= row < len(entries):
            return
        try:
            result = History.load(entries[row].path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Open scan", f"Could not open the saved scan: {exc}")
            return
        self.profile_label = f"Saved scan ({entries[row].time})"
        self.show_result(result)
        self.nav.setCurrentRow(PAGES.index("Dashboard"))
        self.status.setText(f"Opened saved scan of {entries[row].url}.")

    def _previous_result(self, url: str) -> dict[str, Any] | None:
        host = urlparse(url).hostname
        for entry in self.history.entries():
            if urlparse(entry.url).hostname == host:
                try:
                    return History.load(entry.path)
                except (OSError, ValueError):
                    return None
        return None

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
        if options.advanced and options.allow_form_submission:
            answer = QMessageBox.warning(
                self,
                "Form submission is on",
                f"Active probes will submit POST forms on {target}. This can create records, "
                "send messages or lock accounts.\n\nContinue only on a test system or with "
                "the owner's approval.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        auth = " (authenticated)" if options.auth_headers or options.auth_cookies else ""
        self.log_view.appendPlainText(f"--- {label}{auth}: {target} ---")
        self.thread = ScanThread(target, options)
        self.thread.progress.connect(self.status.setText)
        self.thread.completed.connect(self._on_completed)
        self.thread.failed.connect(self._on_failed)
        self.thread.cancelled.connect(self._on_cancelled)
        self.thread.finished.connect(self._on_finished)
        self._set_busy(True)
        self.thread.start()

    def stop_scan(self) -> None:
        if self.thread and self.thread.isRunning():
            self.thread.stop()
            self.stop_button.setEnabled(False)
            self.status.setText("Stopping after the current request...")

    def edit_settings(self) -> None:
        dialog = SettingsDialog(self.settings, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.settings = dialog.settings()
            auth = bool(self.settings.auth_headers or self.settings.auth_cookies)
            self.settings_button.setText("Settings (auth)" if auth else "Settings")
            self._update_profile_note()
            self.status.setText("Scan settings saved.")

    def new_scan(self) -> None:
        if self.thread and self.thread.isRunning():
            return
        self.result = None
        self.findings = []
        self.active = []
        self.new_ids = set()
        self.compared = False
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
            "HTML report (*.html);;PDF report (*.pdf);;JSON (*.json);;Plain text (*.txt);;"
            "SARIF (*.sarif)",
        )
        if not path:
            return
        fmt = os.path.splitext(path)[1].lstrip(".").lower()
        if fmt not in ("html", "pdf", "json", "txt", "sarif"):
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
        self.stop_button.setVisible(busy)
        self.stop_button.setEnabled(busy)
        self.target_input.setEnabled(not busy)
        self.profile.setEnabled(not busy)
        self.export_button.setEnabled(not busy)
        self.settings_button.setEnabled(not busy)
        self.progress.setVisible(busy)

    def _on_completed(self, result: dict[str, Any]) -> None:
        previous = self._previous_result(str(result.get("url", "")))
        self.show_result(result, previous)
        try:
            self.history.save(result, len(self.active))
        except OSError as exc:
            logging.getLogger(__name__).warning("could not save the scan to history: %s", exc)
        self._render_history()
        counts = severity_counts(self.active)
        new = f", {len(self.new_ids)} new since the last scan" if self.compared else ""
        self.status.setText(
            f"Scan finished: {len(self.active)} findings "
            f"({counts[Severity.HIGH]} high, {counts[Severity.MEDIUM]} medium){new}."
        )

    def _on_cancelled(self) -> None:
        self.status.setText("Scan stopped. No results were saved.")
        self.log_view.appendPlainText("--- scan stopped by the user ---")

    def _on_failed(self, message: str) -> None:
        self.status.setText(message)
        QMessageBox.warning(self, "Scan failed", message)

    def _on_finished(self) -> None:
        self._set_busy(False)

    def show_result(self, result: dict[str, Any], previous: dict[str, Any] | None = None) -> None:
        """Display a scan result (also used by tests and for screenshots).

        With ``previous`` (an earlier scan of the same host), findings that were not
        in it are marked New.
        """
        self.result = result
        self.compared = previous is not None
        self.new_ids = set()
        if previous is not None:
            old = {fingerprint(f) for f in collect_findings(previous, include_triaged=True)}
            current = collect_findings(result, include_triaged=True)
            self.new_ids = {fingerprint(f) for f in current} - old
        self._apply_triage()

    def _apply_triage(self) -> None:
        """Recompute findings, hidden marks and the risk score from the triage store."""
        if self.result is None:
            return
        self.result["triage"] = self.triage.as_dict()
        self.findings = collect_findings(self.result, include_triaged=True)
        self.active = collect_findings(self.result)
        self.result["score"] = risk_score(self.active)
        self._render()

    def _selected_finding(self) -> Finding | None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        index = self.table.item(rows[0].row(), 0).data(INDEX_ROLE)
        return self.findings[int(index)] if index is not None else None

    def _mark_selected(self, status: str) -> None:
        f = self._selected_finding()
        if f is None or self.result is None:
            return
        self.triage.set(fingerprint(f), status, f.title, f.location)
        label = LABELS.get(status, "unmarked")
        self.status.setText(f"{f.title}: {label.lower() if status else label}.")
        self._apply_triage()

    # ------------------------------------------------------------------ rendering

    def _render(self) -> None:
        r = self.result
        counts = severity_counts(self.active)

        if r:
            score = float(r["score"])
            self.ring.set_score(score, score_label(score))
            total = sum(counts.values())
            worst = next((level for level in Severity if counts[level]), None)
            if total and worst is not None:
                self.rating.setText(
                    f"{total} finding{'s' if total != 1 else ''} · "
                    f"{counts[worst]} {worst.value.lower()}"
                )
            else:
                self.rating.setText("No findings")
        else:
            self.ring.set_score(None)
            self.rating.setText("Run a scan to see the score.")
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

        top = self.active[:6]
        self.top_table.setRowCount(len(top))
        for row, f in enumerate(top):
            for col, text in enumerate((f.severity.value, f.title, f.location)):
                self.top_table.setItem(row, col, QTableWidgetItem(text))
        self.top_table.setVisible(bool(top))
        self.top_empty.setVisible(not top)
        self.top_empty.setText("No findings." if r else "Enter a target above and start a scan.")

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self.findings))
        for row, f in enumerate(self.findings):
            mark = self.triage.status(fingerprint(f))
            status = LABELS.get(mark, "") or ("New" if fingerprint(f) in self.new_ids else "")
            cells = (f.severity.value, f.owasp or "-", f.title, f.category, f.location, status)
            for col, text in enumerate(cells):
                item = _SortItem(text)
                item.setToolTip(text)
                if col == 0:
                    item.setData(INDEX_ROLE, row)
                    item.setData(SORT_ROLE, f.severity.rank)
                if mark:
                    item.setForeground(_brush(theme.MUTED))
                elif col == 5 and status == "New":
                    item.setForeground(_brush(theme.ACCENT))
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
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
        self._render_recon()
        self._render_tls_cookies()

        findings_row = PAGES.index("Findings")
        self.nav.item(findings_row).setText(f"Findings  ({len(self.active)})" if r else "Findings")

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
        show_marked = self.show_triaged.isChecked()
        shown = 0
        for row in range(self.table.rowCount()):
            index = self.table.item(row, 0).data(INDEX_ROLE)
            f = self.findings[int(index)]
            haystack = " ".join((f.title, f.category, f.location, f.description)).lower()
            visible = (
                (level == "All severities" or f.severity.value == level)
                and (not code or f.owasp == code)
                and text in haystack
                and (show_marked or not self.triage.status(fingerprint(f)))
            )
            self.table.setRowHidden(row, not visible)
            shown += visible
        marked = len(self.findings) - len(self.active)
        extra = f" · {marked} marked" if marked else ""
        self.finding_count.setText(
            f"{shown} of {len(self.findings)}{extra}" if self.findings else ""
        )

    def _open_finding(self, row: int) -> None:
        """Select the ``row``-th active finding (as listed on the dashboard)."""
        self.nav.setCurrentRow(PAGES.index("Findings"))
        if not 0 <= row < len(self.active):
            return
        target = self.findings.index(self.active[row])
        for table_row in range(self.table.rowCount()):
            if self.table.item(table_row, 0).data(INDEX_ROLE) == target:
                self.table.selectRow(table_row)
                return

    def _empty_detail(self) -> str:
        msg = "Select a finding to see its details." if self.findings else "No findings to show."
        return f"<p style='color:{theme.MUTED}'>{msg}</p>"

    def _show_detail(self) -> None:
        f = self._selected_finding()
        for button in (self.mark_fp, self.mark_accepted, self.mark_clear):
            button.setEnabled(f is not None)
        if f is None:
            self.detail.setHtml(self._empty_detail())
            return
        mark = LABELS.get(self.triage.status(fingerprint(f)), "")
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
            + (f" &middot; <b>{e(mark)}</b>" if mark else "")
            + "</p>"
            f"<p><b>Location</b><br><code>{e(f.location)}</code></p>"
            f"<p><b>Description</b><br>{e(f.description)}</p>"
            + (f"<p><b>Recommendation</b><br>{e(f.recommendation)}</p>" if f.recommendation else "")
            + (f"<p><b>Evidence</b></p><ul>{evidence}</ul>" if evidence else "")
            + self._exchange_detail(f.exchange)
        )

    @staticmethod
    def _exchange_detail(exchange: dict[str, Any] | None) -> str:
        if not exchange:
            return ""
        from webaudit.reporting.exporter import _exchange_text

        request, response = _exchange_text(exchange)
        e = html.escape
        style = (
            f"background:#0b1017;padding:8px;border:1px solid {theme.MUTED};white-space:pre-wrap"
        )
        return (
            "<p><b>Request</b></p>"
            f"<pre style='{style}'>{e(request)}</pre>"
            "<p><b>Response</b></p>"
            f"<pre style='{style}'>{e(response)}</pre>"
        )

    # ------------------------------------------------------------------ dialogs

    def _show_authorised_use(self) -> None:
        QMessageBox.information(
            self,
            "Authorised use",
            "Only scan websites you own or have written permission to test.\n\n"
            "Quick and Standard scans only read: they request pages, sensitive paths and "
            "error URLs. Full scans send attack-like strings to parameters (XSS markers, "
            "quotes, redirect targets). POST forms are submitted only when enabled in "
            "Settings, because that can create records or lock accounts.\n\n"
            "Every scan obeys the request rate and allowed hosts set in Settings.",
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
            self.thread.stop()
            self.thread.wait(5000)
        super().closeEvent(event)


# Name used by earlier versions.
WebsiteScannerApp = MainWindow
