"""Custom widgets: score ring, stat card, severity tiles and the severity badge delegate."""

from __future__ import annotations

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QVBoxLayout,
    QWidget,
)

from webaudit.core.findings import Severity
from webaudit.gui import theme


def panel(title: str | None = None) -> tuple[QFrame, QVBoxLayout]:
    """Return a rounded panel frame and its layout, with an optional small caps title."""
    frame = QFrame()
    frame.setObjectName("Panel")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(18, 14, 18, 16)
    layout.setSpacing(10)
    if title:
        label = QLabel(title.upper())
        label.setObjectName("PanelTitle")
        layout.addWidget(label)
    return frame, layout


class ScoreRing(QWidget):
    """Circular 0-100 gauge."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score: float | None = None
        self.setMinimumSize(150, 150)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.setFixedSize(160, 160)

    def set_score(self, score: float | None) -> None:
        self._score = score
        self.update()

    def paintEvent(self, event) -> None:
        side = min(self.width(), self.height())
        rect = QRectF(10, 10, side - 20, side - 20)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        track = QPen(QColor(theme.LINE), 12)
        track.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(track)
        p.drawArc(rect, 0, 360 * 16)

        if self._score is not None:
            arc = QPen(QColor(theme.score_color(self._score)), 12)
            arc.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(arc)
            p.drawArc(rect, 90 * 16, -int(360 * 16 * max(0.0, min(self._score, 100.0)) / 100))

        p.setPen(QColor(theme.TEXT))
        font = QFont(self.font())
        font.setPointSizeF(26)
        font.setWeight(QFont.Weight.Bold)
        p.setFont(font)
        text = "--" if self._score is None else f"{self._score:g}"
        p.drawText(rect.adjusted(0, -12, 0, -12), Qt.AlignmentFlag.AlignCenter, text)

        font.setPointSizeF(9)
        font.setWeight(QFont.Weight.Normal)
        p.setFont(font)
        p.setPen(QColor(theme.MUTED))
        p.drawText(rect.adjusted(0, 34, 0, 34), Qt.AlignmentFlag.AlignCenter, "/ 100")
        p.end()


class StatCard(QWidget):
    """Small label/value pair used in the dashboard overview grid."""

    def __init__(self, label: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        caption = QLabel(label.upper())
        caption.setObjectName("PanelTitle")
        self.value = QLabel("--")
        self.value.setObjectName("StatValue")
        self.value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.value.setWordWrap(True)
        layout.addWidget(caption)
        layout.addWidget(self.value)

    def set(self, text: str, color: str | None = None) -> None:
        self.value.setText(text)
        self.value.setStyleSheet(f"color: {color};" if color else "")


class SeverityTile(QFrame):
    """Count of findings for one severity, with a coloured accent bar."""

    def __init__(self, level: Severity, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        color = theme.SEVERITY[level]
        self.setStyleSheet(
            f"SeverityTile {{ background: {theme.BG}; border: 1px solid {theme.LINE};"
            f" border-left: 4px solid {color}; border-radius: 8px; }}"
        )
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        self.count = QLabel("0")
        self.count.setStyleSheet(
            f"font-size: 20pt; font-weight: 700; color: {color}; border: none;"
        )
        name = QLabel(level.value)
        name.setStyleSheet(f"color: {theme.MUTED}; border: none;")
        layout.addWidget(self.count)
        layout.addStretch(1)
        layout.addWidget(name)

    def set_count(self, n: int) -> None:
        self.count.setText(str(n))


class SeverityBar(QWidget):
    """Horizontal stacked bar showing the share of each severity."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._counts: dict[Severity, int] = {}
        self.setFixedHeight(10)

    def set_counts(self, counts: dict[Severity, int]) -> None:
        self._counts = counts
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(theme.LINE))
        p.drawRoundedRect(QRectF(self.rect()), 5, 5)
        total = sum(self._counts.values())
        x = 0.0
        for level in Severity:
            n = self._counts.get(level, 0)
            if not total or not n:
                continue
            w = self.width() * n / total
            p.setBrush(QColor(theme.SEVERITY[level]))
            p.drawRoundedRect(QRectF(x, 0, w, self.height()), 5, 5)
            x += w
        p.end()


class SeverityDelegate(QStyledItemDelegate):
    """Paints the severity column as a coloured pill."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor("#23324a"))
        text = str(index.data() or "")
        try:
            color = QColor(theme.SEVERITY[Severity(text)])
        except ValueError:
            super().paint(painter, option, index)
            return
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(option.font)
        font.setPointSizeF(8.5)
        font.setWeight(QFont.Weight.Bold)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 20
        pill = QRectF(option.rect.x() + 8, option.rect.center().y() - 10, width, 20)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawRoundedRect(pill, 10, 10)
        painter.setPen(QColor(theme.BG))
        painter.drawText(pill, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()
