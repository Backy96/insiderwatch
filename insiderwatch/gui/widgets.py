"""Спільні елементи інтерфейсу: картки, графіки, таблична модель."""
from __future__ import annotations

import os

os.environ.setdefault("QT_API", "pyside6")

import matplotlib

matplotlib.use("QtAgg")
import pandas as pd
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSize, QSortFilterProxyModel, Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from . import theme as T

matplotlib.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 9,
    "axes.edgecolor": T.AXIS, "axes.labelcolor": T.INK2, "axes.titlecolor": T.INK,
    "xtick.color": T.MUTED, "ytick.color": T.MUTED, "text.color": T.INK,
    "xtick.labelcolor": T.INK2, "ytick.labelcolor": T.INK2,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": T.GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "figure.facecolor": T.SURFACE, "axes.facecolor": T.SURFACE,
    "legend.frameon": False, "lines.linewidth": 2.0, "figure.dpi": 100,
})
import logging

logging.getLogger("matplotlib.font_manager").setLevel(logging.ERROR)


class Card(QFrame):
    """Біла картка з необов'язковим заголовком."""

    def __init__(self, title: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("card")
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(14, 12, 14, 12)
        self.box.setSpacing(8)
        self.title = QLabel(title)
        self.title.setObjectName("cardTitle")
        self.title.setWordWrap(True)
        if title:
            self.box.addWidget(self.title)

    def add(self, w: QWidget, stretch: int = 0) -> QWidget:
        self.box.addWidget(w, stretch)
        return w


class Kpi(Card):
    """Одне число з підписом."""

    def __init__(self, name: str, color: str | None = None):
        super().__init__()
        row = QHBoxLayout()
        row.setSpacing(8)
        if color:
            dot = QLabel()
            dot.setFixedSize(10, 10)
            dot.setStyleSheet(f"background:{color}; border-radius:5px;")
            row.addWidget(dot, 0, Qt.AlignVCenter)
        self.name = QLabel(name)
        self.name.setObjectName("kpiName")
        row.addWidget(self.name, 1)
        self.box.addLayout(row)
        self.value = QLabel("—")
        self.value.setObjectName("kpiValue")
        self.box.addWidget(self.value)

    def set(self, text: str) -> None:
        self.value.setText(text)


class Chart(FigureCanvasQTAgg):
    """Полотно matplotlib з одним або кількома графіками."""

    def __init__(self, rows: int = 1, cols: int = 1, height: int = 260):
        self.fig = Figure(layout="constrained")
        super().__init__(self.fig)
        self.axes = self.fig.subplots(rows, cols, squeeze=False).ravel().tolist()
        self.ax = self.axes[0]
        self._hint = QSize(420, height)
        self.setMinimumHeight(min(height, 180))

    def sizeHint(self) -> QSize:
        return self._hint

    def clear(self) -> None:
        for ax in self.axes:
            ax.clear()

    def empty(self, text: str = "Немає даних") -> None:
        self.clear()
        for ax in self.axes:
            ax.set_axis_off()
        self.ax.text(0.5, 0.5, text, ha="center", va="center", color=T.MUTED, transform=self.ax.transAxes)
        self.draw_idle()

    def done(self) -> None:
        for ax in self.axes:
            ax.set_axis_on()
            ax.tick_params(length=0)
        self.draw_idle()


class FrameModel(QAbstractTableModel):
    """Таблична модель над pandas.DataFrame.

    columns: [(назва стовпця df, заголовок, форматувальник або None)].
    Стовпець `severity`, якщо є, фарбується кольором рівня.
    """

    def __init__(self, df: pd.DataFrame, columns: list[tuple]):
        super().__init__()
        self.df, self.columns = df.reset_index(drop=True), columns

    def set_frame(self, df: pd.DataFrame) -> None:
        self.beginResetModel()
        self.df = df.reset_index(drop=True)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.df)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.columns[section][1]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        col, _, fmt = self.columns[index.column()]
        v = self.df.iat[index.row(), self.df.columns.get_loc(col)]
        if role == Qt.DisplayRole:
            return fmt(v) if fmt else str(v)
        if role == Qt.UserRole:                       # для сортування
            if col == "severity":
                return {"critical": 3, "high": 2, "medium": 1}.get(v, 0)
            return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else str(v)
        if col == "severity":
            if role == Qt.BackgroundRole:
                return QBrush(QColor(T.SEV_COLOR.get(v, T.SURFACE)))
            if role == Qt.ForegroundRole:
                return QBrush(QColor(T.SEV_TEXT.get(v, T.INK)))
            if role == Qt.TextAlignmentRole:
                return int(Qt.AlignCenter)
        if role == Qt.TextAlignmentRole and isinstance(v, (int, float)):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None


class AlertFilter(QSortFilterProxyModel):
    """Фільтр таблиці алертів: рівень, роль, текстовий пошук."""

    def __init__(self):
        super().__init__()
        self.severity = self.role_name = self.text = ""
        self.setSortRole(Qt.UserRole)

    def update(self, severity: str, role_name: str, text: str) -> None:
        self.severity, self.role_name, self.text = severity, role_name, text.strip().lower()
        self.invalidate()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:
        r = self.sourceModel().df.iloc[row]
        if self.severity and r["severity"] != self.severity:
            return False
        if self.role_name and r["role"] != self.role_name:
            return False
        if self.text:
            hay = f"{r['user']} {r['dept']} {r['date']} {r['rules']} {r['reasons']}".lower()
            return self.text in hay
        return True
