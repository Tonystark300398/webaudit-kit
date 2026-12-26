"""Colour palette and Qt style sheet for the desktop app (dark theme)."""

from __future__ import annotations

from webaudit.core.findings import Severity
from webaudit.reporting.exporter import SEVERITY_COLORS

BG = "#0f141b"
SURFACE = "#141b24"
PANEL = "#182130"
PANEL_ALT = "#1c2636"
LINE = "#263245"
TEXT = "#e6eaf0"
MUTED = "#8b95a7"
ACCENT = "#2dd4bf"
ACCENT_DARK = "#14b8a6"
PASS = "#46c37b"  # noqa: S105 (a colour, not a password)
FAIL = "#e5484d"

SEVERITY = {level: SEVERITY_COLORS[level] for level in Severity}


def score_color(score: float) -> str:
    if score >= 90:
        return PASS
    if score >= 70:
        return ACCENT
    if score >= 50:
        return SEVERITY_COLORS[Severity.MEDIUM]
    return FAIL


STYLESHEET = f"""
* {{ font-family: "Segoe UI", "Inter", sans-serif; font-size: 10pt; color: {TEXT}; }}
QMainWindow, QWidget#Root {{ background: {BG}; }}
QToolTip {{ background: {PANEL_ALT}; color: {TEXT}; border: 1px solid {LINE}; padding: 4px; }}

/* top bar */
QFrame#TopBar {{ background: {SURFACE}; border-bottom: 1px solid {LINE}; }}
QLabel#Brand {{ font-size: 13pt; font-weight: 700; letter-spacing: 1px; }}
QLabel#BrandAccent {{ font-size: 13pt; font-weight: 700; color: {ACCENT}; }}

QLineEdit, QComboBox, QPlainTextEdit, QTextBrowser {{
    background: {BG}; border: 1px solid {LINE}; border-radius: 6px; padding: 6px 10px;
    selection-background-color: {ACCENT_DARK}; selection-color: {BG};
}}
QLineEdit:focus, QComboBox:focus {{ border-color: {ACCENT}; }}
QLineEdit#Target {{ font-size: 10.5pt; padding: 7px 12px; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {PANEL}; border: 1px solid {LINE}; selection-background-color: {PANEL_ALT}; }}

QPushButton {{
    background: {PANEL_ALT}; border: 1px solid {LINE}; border-radius: 6px; padding: 7px 16px; font-weight: 600;
}}
QPushButton:hover {{ border-color: {MUTED}; }}
QPushButton:disabled {{ color: {MUTED}; background: {PANEL}; }}
QPushButton#Primary {{ background: {ACCENT}; color: {BG}; border: 1px solid {ACCENT}; }}
QPushButton#Primary:hover {{ background: {ACCENT_DARK}; border-color: {ACCENT_DARK}; }}
QPushButton#Primary:disabled {{ background: {PANEL_ALT}; color: {MUTED}; border-color: {LINE}; }}
QPushButton#Ghost {{ background: transparent; border: 1px solid {LINE}; font-weight: 500; padding: 5px 12px; }}

/* sidebar */
QListWidget#Nav {{ background: {SURFACE}; border: none; border-right: 1px solid {LINE}; padding: 10px 8px; outline: 0; }}
QListWidget#Nav::item {{ padding: 9px 12px; border-radius: 6px; margin: 2px 0; color: {MUTED}; }}
QListWidget#Nav::item:hover {{ background: {PANEL}; color: {TEXT}; }}
QListWidget#Nav::item:selected {{ background: {PANEL_ALT}; color: {TEXT}; border-left: 3px solid {ACCENT}; }}

/* panels */
QFrame#Panel {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 10px; }}
QLabel#PanelTitle {{ color: {MUTED}; font-size: 8.5pt; font-weight: 700; letter-spacing: 1px; }}
QLabel#PageTitle {{ font-size: 15pt; font-weight: 600; }}
QLabel#Muted {{ color: {MUTED}; }}
QLabel#StatValue {{ font-size: 11.5pt; font-weight: 600; }}
QLabel#Empty {{ color: {MUTED}; font-size: 11pt; }}

/* tables */
QTableWidget {{
    background: {PANEL}; alternate-background-color: {PANEL_ALT}; border: 1px solid {LINE}; border-radius: 8px;
    gridline-color: transparent; selection-background-color: #23324a; selection-color: {TEXT};
}}
QTableWidget::item {{ padding: 6px; border-bottom: 1px solid {LINE}; }}
QHeaderView::section {{
    background: {SURFACE}; color: {MUTED}; border: none; border-bottom: 1px solid {LINE};
    padding: 8px 6px; font-size: 8.5pt; font-weight: 700;
}}
QTableCornerButton::section {{ background: {SURFACE}; border: none; }}

QSplitter::handle {{ background: {LINE}; }}
QSplitter::handle:vertical {{ height: 1px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {LINE}; border-radius: 4px; min-height: 30px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {LINE}; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}

QStatusBar {{ background: {SURFACE}; border-top: 1px solid {LINE}; color: {MUTED}; }}
QStatusBar QLabel {{ color: {MUTED}; }}
QProgressBar {{ background: {BG}; border: 1px solid {LINE}; border-radius: 4px; max-height: 8px; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}

QMenuBar {{ background: {SURFACE}; border-bottom: 1px solid {LINE}; }}
QMenuBar::item {{ padding: 5px 10px; background: transparent; }}
QMenuBar::item:selected {{ background: {PANEL_ALT}; }}
QMenu {{ background: {PANEL}; border: 1px solid {LINE}; padding: 4px; }}
QMenu::item {{ padding: 6px 24px 6px 14px; border-radius: 4px; }}
QMenu::item:selected {{ background: {PANEL_ALT}; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 4px 8px; }}

QCheckBox::indicator {{ width: 16px; height: 16px; }}
QMessageBox, QDialog {{ background: {PANEL}; }}
"""
