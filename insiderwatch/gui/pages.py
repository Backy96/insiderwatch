"""Сторінки головного вікна."""
from __future__ import annotations

import traceback
from pathlib import Path

import numpy as np
import pandas as pd
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout,
                               QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QSplitter,
                               QTableView, QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout,
                               QWidget)

from ..config import Config
from ..features import FEATURE_UA, FEATURES
from ..model import LOG, InsiderWatchModel, _fmt
from ..pipeline import Paths, step_detect, step_evaluate, step_generate, step_train
from ..rules import RULES_BY_ID
from ..security import SecurityError, check_index, check_siem_url, esc, plaintext_warning, safe_csv
from . import theme as T
from .widgets import AlertFilter, Card, Chart, FrameModel, Kpi


# ---------------------------------------------------------------------- дані
class AppData:
    """Усе, що показує інтерфейс: модель, оцінки, ознаки, метрики."""

    def __init__(self, base: Path):
        self.paths = Paths(base)
        self.model: InsiderWatchModel | None = None
        self.scores = pd.DataFrame()
        self.features = pd.DataFrame()
        self.labels: pd.DataFrame | None = None
        self.quality: dict | None = None
        self.source = ""

    @property
    def ready(self) -> bool:
        return self.model is not None and not self.scores.empty

    @property
    def alerts(self) -> pd.DataFrame:
        if not self.ready:
            return pd.DataFrame()
        a = self.scores[self.scores["severity"] != "none"]
        return a.sort_values("risk", ascending=False).reset_index(drop=True)

    def load(self) -> None:
        p = self.paths
        self.model, self.scores, self.features, self.quality, self.labels = None, pd.DataFrame(), pd.DataFrame(), None, None
        if not (p.model.exists() and p.scores.exists()):
            return
        self.model = InsiderWatchModel.load(p.model)
        s = pd.read_csv(p.scores, keep_default_na=False)
        s["severity"] = [self.model.severity(r) for r in s["risk"]]
        self.scores = s
        if p.features.exists():
            self.features = pd.read_csv(p.features)
        self.source = p.source.read_text(encoding="utf-8") if p.source.exists() else str(p.test_events)
        self.quality = step_evaluate(p, lambda _msg: None)
        if self.quality is not None:
            self.labels = pd.read_csv(p.labels)


def _page(title: str, subtitle: str = "") -> tuple[QWidget, QVBoxLayout, QLabel]:
    w = QWidget()
    w.setObjectName("page")
    box = QVBoxLayout(w)
    box.setContentsMargins(22, 18, 22, 18)
    box.setSpacing(12)
    h = QLabel(title)
    h.setObjectName("h1")
    box.addWidget(h)
    sub = QLabel(subtitle)
    sub.setObjectName("sub")
    sub.setTextFormat(Qt.PlainText)          # тут бувають імена файлів і дані: не як HTML
    sub.setWordWrap(True)
    box.addWidget(sub)
    return w, box, sub


def _table(view: QTableView) -> QTableView:
    view.setSelectionBehavior(QAbstractItemView.SelectRows)
    view.setSelectionMode(QAbstractItemView.SingleSelection)
    view.setEditTriggers(QAbstractItemView.NoEditTriggers)
    view.verticalHeader().setVisible(False)
    view.verticalHeader().setDefaultSectionSize(28)
    view.setShowGrid(False)
    view.setAlternatingRowColors(False)
    view.horizontalHeader().setHighlightSections(False)
    return view


def _day(d: str) -> str:
    return f"{d[8:10]}.{d[5:7]}"


ALERT_COLUMNS = [
    ("date", "Дата", None), ("user", "Працівник", None),
    ("role", "Роль", lambda v: T.ROLE_UA.get(v, v)), ("dept", "Підрозділ", None),
    ("risk", "Ризик", lambda v: f"{v:.1f}"),
    ("severity", "Рівень", lambda v: T.SEV_UA.get(v, v)), ("rules", "Правила", lambda v: v or "—"),
]


# --------------------------------------------------------------------- огляд
class OverviewPage(QWidget):
    open_user = Signal(str)

    def __init__(self):
        super().__init__()
        w, box, self.sub = _page("Огляд")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)
        row = QHBoxLayout()
        row.setSpacing(12)
        self.k_users, self.k_days = Kpi("Працівників"), Kpi("Оцінено пар «працівник × день»")
        self.k_sev = {s: Kpi(f"Алертів: {T.SEV_UA[s]}", T.SEV_COLOR[s]) for s in T.SEV_ORDER}
        self.k_thr = Kpi("Поріг тривоги, ризик")
        for k in (self.k_users, self.k_days, *self.k_sev.values(), self.k_thr):
            row.addWidget(k, 1)
        box.addLayout(row)

        charts = QHBoxLayout()
        charts.setSpacing(12)
        c1 = Card("Алерти за днями")
        self.by_day = c1.add(Chart(height=230), 1)
        c2 = Card("Працівники з найвищим ризиком")
        self.top = c2.add(Chart(height=230), 1)
        charts.addWidget(c1, 3)
        charts.addWidget(c2, 2)
        box.addLayout(charts, 3)

        c3 = Card("Найризикованіші події (подвійний клік відкриває профіль працівника)")
        self.model = FrameModel(pd.DataFrame(columns=[c[0] for c in ALERT_COLUMNS] + ["reasons"]),
                                ALERT_COLUMNS + [("reasons", "Причини", None)])
        self.table = _table(QTableView())
        self.table.setModel(self.model)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.doubleClicked.connect(lambda i: self.open_user.emit(self.model.df.at[i.row(), "user"]))
        c3.add(self.table, 1)
        box.addWidget(c3, 2)

    def refresh(self, d: AppData) -> None:
        if not d.ready:
            self.sub.setText("Даних ще немає. Перейдіть на сторінку «Дані та модель» і натисніть «Виконати все».")
            for k in (self.k_users, self.k_days, *self.k_sev.values(), self.k_thr):
                k.set("—")
            self.by_day.empty()
            self.top.empty()
            self.model.set_frame(self.model.df.iloc[0:0])
            return
        s, a = d.scores, d.alerts
        last = s["date"].max()
        self.sub.setText(f"Джерело: {Path(d.source).name} · період {_day(s['date'].min())}–{_day(last)}.{last[:4]}"
                         f" · алертів усього: {len(a)}")
        self.k_users.set(str(s["user"].nunique()))
        self.k_days.set(f"{len(s):,}".replace(",", " "))
        for sev, k in self.k_sev.items():
            k.set(str(int((a["severity"] == sev).sum())))
        self.k_thr.set(f"{d.model.thresholds['risk']:.1f}")

        # Алерти за днями: стовпчики, складені за рівнем критичності.
        ch = self.by_day
        ch.clear()
        days = sorted(s["date"].unique())
        x = np.arange(len(days))
        bottom = np.zeros(len(days))
        for sev in reversed(T.SEV_ORDER):
            cnt = a[a["severity"] == sev].groupby("date").size().reindex(days, fill_value=0).to_numpy()
            ch.ax.bar(x, cnt, bottom=bottom, width=0.72, color=T.SEV_COLOR[sev], label=T.SEV_UA[sev],
                      edgecolor=T.SURFACE, linewidth=1.2)
            bottom += cnt
        step = max(1, len(days) // 10)
        ch.ax.set_xticks(x[::step], [_day(v) for v in days[::step]])
        ch.ax.yaxis.get_major_locator().set_params(integer=True)
        ch.ax.grid(axis="x", visible=False)
        ch.ax.set_ylabel("алертів")
        ch.ax.legend(loc="upper left", ncols=3, fontsize=8.5, handlelength=1.2, columnspacing=1.2)
        ch.ax.set_ylim(0, max(bottom.max() * 1.25, 4))
        ch.done()

        # Топ працівників за найвищим ризиком.
        ch = self.top
        ch.clear()
        top = a.groupby("user").agg(risk=("risk", "max"), role=("role", "first")).nlargest(10, "risk").iloc[::-1]
        if top.empty:
            ch.empty("Алертів немає")
        else:
            y = np.arange(len(top))
            ch.ax.barh(y, top["risk"], height=0.62, color=T.BLUE)
            ch.ax.set_yticks(y, [f"{u} · {T.ROLE_UA.get(r, r)}" for u, r in zip(top.index, top["role"])])
            for yi, v in zip(y, top["risk"]):
                ch.ax.text(v + 1.5, yi, f"{v:.0f}", va="center", fontsize=8.5, color=T.INK2)
            ch.ax.set_xlim(0, 112)
            ch.ax.set_xlabel("найвищий ризик за період")
            ch.ax.grid(axis="y", visible=False)
            ch.done()
        self.model.set_frame(a.head(8))
        self.table.resizeColumnsToContents()


# -------------------------------------------------------------------- алерти
class AlertsPage(QWidget):
    open_user = Signal(str)

    def __init__(self):
        super().__init__()
        w, box, self.sub = _page("Алерти", "Дні роботи працівників, ризик яких перевищив поріг.")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)
        self.data: AppData | None = None

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.sev = QComboBox()
        self.sev.addItem("Усі рівні", "")
        for s in T.SEV_ORDER:
            self.sev.addItem(T.SEV_UA[s].capitalize(), s)
        self.role = QComboBox()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Пошук: працівник, підрозділ, правило, причина…")
        self.search.setClearButtonEnabled(True)
        self.count = QLabel()
        self.count.setObjectName("sub")
        self.export = QPushButton("Експорт у CSV…")
        bar.addWidget(self.sev)
        bar.addWidget(self.role)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.count)
        bar.addWidget(self.export)
        box.addLayout(bar)

        self.model = FrameModel(pd.DataFrame(columns=[c[0] for c in ALERT_COLUMNS]), ALERT_COLUMNS)
        self.proxy = AlertFilter()
        self.proxy.setSourceModel(self.model)
        self.table = _table(QTableView())
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(True)

        side = QWidget()
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.setOpenLinks(False)
        self.profile = QPushButton("Відкрити профіль працівника")
        self.profile.setObjectName("primary")
        self.profile.setEnabled(False)
        sl.addWidget(self.detail, 1)
        sl.addWidget(self.profile)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.table)
        split.addWidget(side)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([640, 420])
        box.addWidget(split, 1)

        for sig in (self.sev.currentIndexChanged, self.role.currentIndexChanged):
            sig.connect(self._filter)
        self.search.textChanged.connect(self._filter)
        self.table.selectionModel().currentRowChanged.connect(self._show)
        self.profile.clicked.connect(lambda: self._row() is not None and self.open_user.emit(self._row()["user"]))
        self.export.clicked.connect(self._export)

    def _row(self):
        i = self.table.currentIndex()
        return self.model.df.iloc[self.proxy.mapToSource(i).row()] if i.isValid() else None

    def _filter(self) -> None:
        self.proxy.update(self.sev.currentData() or "", self.role.currentData() or "", self.search.text())
        self.count.setText(f"Показано {self.proxy.rowCount()} з {self.model.rowCount()}")

    def _export(self) -> None:
        if self.model.rowCount() == 0:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Зберегти алерти", "alerts.csv", "CSV (*.csv)")
        if path:
            rows = [self.proxy.mapToSource(self.proxy.index(r, 0)).row() for r in range(self.proxy.rowCount())]
            safe_csv(self.model.df.iloc[rows]).to_csv(path, index=False, encoding="utf-8-sig")

    def _show(self, *_a) -> None:
        r = self._row()
        self.profile.setEnabled(r is not None)
        if r is None:
            self.detail.setHtml(f"<p style='color:{T.MUTED}'>Виберіть алерт у таблиці.</p>")
            return
        sev = r["severity"]
        rules = [x for x in str(r["rules"]).split(",") if x]
        mitre = sorted({t for rid in rules for t in RULES_BY_ID[rid].mitre})
        reasons = "".join(f"<li>{esc(x)}</li>" for x in str(r["reasons"]).split("; "))
        parts = [("Особистий профіль", r["s_stat"]), ("Порівняння з колегами", r["s_if"]),
                 ("Тренд за 5 днів", r["s_trend"]), ("Експертні правила", r["s_rule"])]
        bars = "".join(
            f"<tr><td style='padding:2px 10px 2px 0'>{n}</td>"
            f"<td><table cellspacing='0' cellpadding='0'><tr>"
            f"<td width='{max(int(v * 150), 1)}' height='10' bgcolor='{T.BLUE}'></td>"
            f"<td width='{150 - max(int(v * 150), 1)}' height='10' bgcolor='{T.GRID}'></td></tr></table></td>"
            f"<td style='padding-left:8px; color:{T.INK2}'>{v:.2f}</td></tr>" for n, v in parts)
        self.detail.setHtml(f"""
            <p style='font-size:13pt; font-weight:600; margin-bottom:2px'>{esc(r['user'])} · {esc(r['date'])}</p>
            <p style='color:{T.INK2}; margin-top:0'>{esc(T.ROLE_UA.get(r['role'], r['role']))}, {esc(r['dept'])}</p>
            <p><span style='background:{T.SEV_COLOR[sev]}; color:{T.SEV_TEXT[sev]}; font-weight:600'>
               &nbsp;{T.SEV_UA[sev].upper()}&nbsp;</span>
               &nbsp; ризик <b>{r['risk']:.1f}</b> зі 100</p>
            <p style='font-weight:600; margin-bottom:0'>Чому піднято тривогу</p><ul>{reasons}</ul>
            <p style='font-weight:600; margin-bottom:4px'>Внесок детекторів</p><table>{bars}</table>
            <p style='font-weight:600; margin-bottom:0'>MITRE ATT&amp;CK</p>
            <p style='margin-top:2px'>{esc(', '.join(mitre)) if mitre else 'правила не спрацювали, лише поведінкові відхилення'}</p>
        """)

    def refresh(self, d: AppData) -> None:
        self.data = d
        a = d.alerts if d.ready else pd.DataFrame(columns=[c[0] for c in ALERT_COLUMNS])
        self.model.set_frame(a)
        self.role.blockSignals(True)
        self.role.clear()
        self.role.addItem("Усі ролі", "")
        for r in sorted(a["role"].unique()) if len(a) else []:
            self.role.addItem(T.ROLE_UA.get(r, r), r)
        self.role.blockSignals(False)
        self._filter()
        self.table.sortByColumn(4, Qt.DescendingOrder)
        self.table.resizeColumnsToContents()
        if self.proxy.rowCount():
            self.table.selectRow(0)
        self._show()


# ---------------------------------------------------------------- працівник
class EmployeePage(QWidget):
    def __init__(self):
        super().__init__()
        w, box, self.sub = _page("Працівник", "Ризик і поведінкові показники працівника за днями.")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)
        self.d: AppData | None = None
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.user = QComboBox()
        self.user.setMinimumWidth(320)
        self.feature = QComboBox()
        self.feature.setMinimumWidth(320)
        for f in FEATURES:
            self.feature.addItem(FEATURE_UA[f].capitalize(), f)
        self.feature.setCurrentIndex(FEATURES.index("n_client_views"))
        bar.addWidget(QLabel("Працівник:"))
        bar.addWidget(self.user)
        bar.addSpacing(16)
        bar.addWidget(QLabel("Показник:"))
        bar.addWidget(self.feature)
        bar.addStretch(1)
        box.addLayout(bar)

        body = QHBoxLayout()
        body.setSpacing(12)
        left = QVBoxLayout()
        left.setSpacing(12)
        self.c_risk = Card("Ризик за днями")
        self.risk = self.c_risk.add(Chart(height=210), 1)
        self.c_feat = Card("Показник")
        self.feat = self.c_feat.add(Chart(height=210), 1)
        left.addWidget(self.c_risk, 1)
        left.addWidget(self.c_feat, 1)
        body.addLayout(left, 3)
        c = Card("Алерти працівника")
        self.info = c.add(QTextBrowser(), 1)
        self.info.setOpenLinks(False)
        body.addWidget(c, 2)
        box.addLayout(body, 1)
        self.user.currentIndexChanged.connect(self._draw)
        self.feature.currentIndexChanged.connect(self._draw)

    def select(self, user: str) -> None:
        i = self.user.findData(user)
        if i >= 0:
            self.user.setCurrentIndex(i)

    def refresh(self, d: AppData) -> None:
        self.d = d
        self.user.blockSignals(True)
        self.user.clear()
        if d.ready:
            g = d.scores.groupby("user").agg(risk=("risk", "max"), role=("role", "first"))
            for u, r in g.sort_values("risk", ascending=False).iterrows():
                self.user.addItem(f"{u} · {T.ROLE_UA.get(r['role'], r['role'])} · найвищий ризик {r['risk']:.0f}", u)
        self.user.blockSignals(False)
        self._draw()

    def _draw(self) -> None:
        d, u = self.d, self.user.currentData()
        if d is None or not d.ready or u is None:
            self.risk.empty()
            self.feat.empty()
            self.info.setHtml("")
            return
        s = d.scores[d.scores["user"] == u].sort_values("date")
        thr = d.model.thresholds["risk"]
        x = np.arange(len(s))
        step = max(1, len(s) // 9)
        ticks = (x[::step], [_day(v) for v in s["date"].iloc[::step]])

        ch = self.risk
        ch.clear()
        ch.ax.plot(x, s["risk"], color=T.BLUE, zorder=2)
        ch.ax.axhline(thr, color=T.MUTED, linestyle=(0, (4, 3)), linewidth=1.2, zorder=1)
        ch.ax.text(len(s) - 0.6, thr + 2.5, f"поріг {thr:.0f}", ha="right", fontsize=8.5, color=T.INK2)
        for sev in T.SEV_ORDER:
            m = (s["severity"] == sev).to_numpy()
            if m.any():
                ch.ax.scatter(x[m], s["risk"][m], s=64, color=T.SEV_COLOR[sev], edgecolor=T.SURFACE,
                              linewidth=1.6, zorder=3, label=f"алерт: {T.SEV_UA[sev]}")
        ch.ax.set_ylim(0, 105)
        ch.ax.set_xticks(*ticks)
        ch.ax.grid(axis="x", visible=False)
        ch.ax.set_ylabel("ризик, 0–100")
        if ch.ax.get_legend_handles_labels()[0]:
            ch.ax.legend(loc="upper left", ncols=3, fontsize=8.5)
        ch.done()

        f = self.feature.currentData()
        name = FEATURE_UA[f]
        self.c_feat.title.setText(f"Показник: {name}")
        ch = self.feat
        ch.clear()
        ft = d.features[d.features["user"] == u].sort_values("date") if len(d.features) else pd.DataFrame()
        if ft.empty:
            ch.empty("Ознаки не збережено: запустіть аналіз із цієї програми")
        else:
            med = d.model.user_med.get(u)
            if med is None:
                med = d.model.role_med[s["role"].iloc[0]]
            base = float(np.expm1(med[f]) if f in LOG else med[f])
            xf = np.arange(len(ft))
            sev = ft[["date"]].merge(s[["date", "severity"]], on="date", how="left")["severity"].fillna("none")
            ch.ax.bar(xf, ft[f], width=0.7, color=T.BLUE, edgecolor=T.SURFACE, linewidth=1.0, zorder=2)
            ch.ax.axhline(base, color=T.INK2, linestyle=(0, (4, 3)), linewidth=1.2, zorder=3)
            top = max(float(ft[f].max()), base, 1e-9)
            ch.ax.set_ylim(0, top * 1.22)
            ch.ax.text(len(ft) - 0.6, base + top * 0.035, f"звично {_fmt(f, base)}", ha="right",
                       fontsize=8.5, color=T.INK2, zorder=4)
            for xi in xf[(sev != "none").to_numpy()]:
                ch.ax.text(xi, float(ft[f].iloc[xi]) + top * 0.03, "▲", ha="center", fontsize=8,
                           color=T.SEV_COLOR["critical"])
            ch.ax.set_xticks(xf[::step], [_day(v) for v in ft["date"].iloc[::step]])
            ch.ax.grid(axis="x", visible=False)
            ch.ax.set_ylabel(name if len(name) < 34 else name[:32] + "…")
            ch.done()

        a = s[s["severity"] != "none"].sort_values("risk", ascending=False)
        role = s["role"].iloc[0]
        html = [f"<p style='font-size:12pt; font-weight:600; margin-bottom:0'>{esc(u)}</p>",
                f"<p style='color:{T.INK2}; margin-top:2px'>{esc(T.ROLE_UA.get(role, role))}, {esc(s['dept'].iloc[0])}<br>"
                f"днів у періоді: {len(s)} · алертів: {len(a)} · ▲ на графіку показника позначає день алерту</p>"]
        if a.empty:
            html.append(f"<p style='color:{T.MUTED}'>За період тривог не було.</p>")
        for r in a.itertuples():
            reasons = "".join(f"<li>{esc(x)}</li>" for x in str(r.reasons).split("; "))
            html.append(f"<p style='margin-bottom:0'><b>{esc(r.date)}</b> &nbsp;"
                        f"<span style='background:{T.SEV_COLOR[r.severity]}; color:{T.SEV_TEXT[r.severity]}'>"
                        f"&nbsp;{T.SEV_UA[r.severity]}&nbsp;</span> &nbsp;ризик {r.risk:.1f}</p><ul>{reasons}</ul>")
        self.info.setHtml("".join(html))


# -------------------------------------------------------------------- якість
class QualityPage(QWidget):
    def __init__(self):
        super().__init__()
        w, box, self.sub = _page("Якість моделі")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)
        top = QHBoxLayout()
        top.setSpacing(12)
        c1 = Card("Порівняння детекторів")
        self.det = c1.add(self._grid(["Детектор", "Prec.", "Recall", "F1", "AUC", "TP", "FP", "FN"]), 1)
        c2 = Card("ROC- і PR-криві")
        self.curves = c2.add(Chart(cols=2, height=200), 1)
        top.addWidget(c1, 1)
        top.addWidget(c2, 1)
        box.addLayout(top, 4)
        c3 = Card("Виявлення за сценаріями (комбінована модель)")
        self.sc = c3.add(self._grid(["Сценарій", "Суть", "Днів виявлено", "Інцидентів виявлено", "Медіанний ризик"]), 1)
        self.sc.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        box.addWidget(c3, 5)

    @staticmethod
    def _grid(headers: list[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        _table(t)
        t.setSelectionMode(QAbstractItemView.NoSelection)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        t.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        return t

    @staticmethod
    def _fill(t: QTableWidget, rows: list[list[str]]) -> None:
        t.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, v in enumerate(row):
                it = QTableWidgetItem(v)
                if j and not (t.columnCount() == 5 and j == 1):
                    it.setTextAlignment(Qt.AlignCenter)
                t.setItem(i, j, it)

    def refresh(self, d: AppData) -> None:
        q = d.quality
        if not d.ready or q is None:
            self.sub.setText("Метрики доступні лише для розміченого синтетичного набору. "
                             "Для власного журналу еталонної розмітки немає.")
            self._fill(self.det, [])
            self._fill(self.sc, [])
            self.curves.empty("Немає розмітки")
            return
        self.sub.setText(f"Тестовий період: {q['n_user_days']} пар «працівник × день», зловмисних {q['n_malicious']} "
                         f"({100 * q['n_malicious'] / q['n_user_days']:.1f}%). Дані синтетичні, тому оцінка оптимістична.")
        self._fill(self.det, [[n, f"{m['precision']:.3f}", f"{m['recall']:.3f}", f"{m['f1']:.3f}",
                               f"{m['roc_auc']:.3f}", str(m["tp"]), str(m["fp"]), str(m["fn"])]
                              for n, m in q["detectors"].items()])
        self._fill(self.sc, [[n, T.SCENARIO_UA.get(n, ""), f"{m['days_detected']} / {m['days']}",
                              f"{m['incidents_detected']} / {m['incidents']}", f"{m['median_risk']:.1f}"]
                             for n, m in q["scenarios"].items()])
        from sklearn.metrics import precision_recall_curve, roc_curve
        df = d.scores.merge(d.labels, on=["user", "date"], how="left")
        y = df["scenario"].notna().to_numpy(dtype=int)
        ch = self.curves
        ch.clear()
        roc, pr = ch.axes
        for col, name, color in (("risk", "Комбінована модель", T.BLUE), ("risk_base", "Без тренду", T.ORANGE)):
            fpr, tpr, _ = roc_curve(y, df[col])
            roc.plot(fpr, tpr, color=color, label=name)
            p, r, _ = precision_recall_curve(y, df[col])
            pr.plot(r, p, color=color, label=name)
        roc.plot([0, 1], [0, 1], color=T.AXIS, linewidth=1, linestyle=(0, (4, 3)))
        roc.set_xlabel("частка хибних тривог (FPR)")
        roc.set_ylabel("частка виявлених (TPR)")
        roc.set_title("ROC", fontsize=9.5, loc="left")
        pr.set_xlabel("recall")
        pr.set_ylabel("precision")
        pr.set_title("Precision–Recall", fontsize=9.5, loc="left")
        for ax in (roc, pr):
            ax.set_xlim(-0.02, 1.02)
            ax.set_ylim(0, 1.05)
        roc.legend(loc="lower right", fontsize=8.5)
        ch.done()


# -------------------------------------------------------------- дані/модель
class Worker(QThread):
    log = Signal(str)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self) -> None:
        try:
            self.fn(self.log.emit)
        except Exception:                     # показуємо помилку в журналі, а не падаємо
            self.failed.emit(traceback.format_exc())


class PipelinePage(QWidget):
    changed = Signal()

    def __init__(self, paths: Paths):
        super().__init__()
        self.paths, self.worker = paths, None
        w, box, self.sub = _page("Дані та модель",
                                 "Генерація навчального журналу, навчання моделі та аналіз подій. "
                                 f"Робоча тека: {paths.base}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)
        row = QHBoxLayout()
        row.setSpacing(12)

        g1 = QGroupBox("Параметри")
        form = QFormLayout(g1)
        self.seed = QSpinBox()
        self.seed.setRange(1, 9999)
        self.seed.setValue(42)
        self.budget = QDoubleSpinBox()
        self.budget.setRange(0.1, 10.0)
        self.budget.setSingleStep(0.1)
        self.budget.setDecimals(1)
        self.budget.setValue(1.0)
        self.budget.setSuffix(" %")
        self.window = QSpinBox()
        self.window.setRange(3, 10)
        self.window.setValue(5)
        self.window.setSuffix(" дн.")
        form.addRow("Seed генератора:", self.seed)
        form.addRow("Бюджет хибних тривог:", self.budget)
        form.addRow("Вікно тренду:", self.window)
        row.addWidget(g1, 1)

        g2 = QGroupBox("Синтетичний набір")
        grid = QGridLayout(g2)
        self.b_all = QPushButton("Виконати все")
        self.b_all.setObjectName("primary")
        self.b_gen = QPushButton("1. Згенерувати дані")
        self.b_train = QPushButton("2. Навчити модель")
        self.b_det = QPushButton("3. Виявити аномалії")
        grid.addWidget(self.b_all, 0, 0, 1, 3)
        grid.addWidget(self.b_gen, 1, 0)
        grid.addWidget(self.b_train, 1, 1)
        grid.addWidget(self.b_det, 1, 2)
        hint = QLabel("60 працівників, 90 днів: 60 днів на навчання, 30 на перевірку з 9 сценаріями атак.")
        hint.setObjectName("sub")
        hint.setWordWrap(True)
        grid.addWidget(hint, 2, 0, 1, 3)
        row.addWidget(g2, 2)

        g3 = QGroupBox("Власний журнал подій (JSON Lines)")
        v = QVBoxLayout(g3)
        line = QHBoxLayout()
        self.file = QLineEdit()
        self.file.setPlaceholderText("Шлях до файла .jsonl")
        self.b_browse = QPushButton("Огляд…")
        line.addWidget(self.file, 1)
        line.addWidget(self.b_browse)
        v.addLayout(line)
        self.b_file = QPushButton("Проаналізувати файл навченою моделлю")
        v.addWidget(self.b_file)
        row.addWidget(g3, 2)
        box.addLayout(row)

        self.bar = QProgressBar()
        self.bar.setRange(0, 1)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        box.addWidget(self.bar)
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setPlaceholderText("Тут з'явиться журнал виконання.")
        box.addWidget(self.out, 1)

        self.buttons = [self.b_all, self.b_gen, self.b_train, self.b_det, self.b_file]
        self.b_all.clicked.connect(lambda: self._run(self._all))
        self.b_gen.clicked.connect(lambda: self._run(lambda log: step_generate(self._cfg(), self.paths, log, force=True)))
        self.b_train.clicked.connect(lambda: self._run(lambda log: step_train(self._cfg(), self.paths, log)))
        self.b_det.clicked.connect(lambda: self._run(self._detect))
        self.b_file.clicked.connect(self._run_file)
        self.b_browse.clicked.connect(self._browse)

    def _cfg(self) -> Config:
        return Config(seed=self.seed.value(), fp_budget=self.budget.value() / 100.0,
                      trend_window=self.window.value(),
                      trend_min_days=min(3, self.window.value()))

    def _all(self, log) -> None:
        cfg = self._cfg()
        step_generate(cfg, self.paths, log)
        step_train(cfg, self.paths, log)
        self._detect(log)

    def _detect(self, log) -> None:
        step_detect(self.paths, log)
        step_evaluate(self.paths, log)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Журнал подій", str(self.paths.base), "JSON Lines (*.jsonl *.json);;Усі файли (*)")
        if path:
            self.file.setText(path)

    def _run_file(self) -> None:
        path = Path(self.file.text().strip())
        if not path.is_file():
            self.out.appendPlainText("Вкажіть наявний файл журналу.")
            return
        self._run(lambda log: step_detect(self.paths, log, path))

    def _run(self, fn) -> None:
        if self.worker is not None:
            return
        for b in self.buttons:
            b.setEnabled(False)
        self.bar.setRange(0, 0)
        self.worker = Worker(fn)
        self.worker.log.connect(self.out.appendPlainText)
        self.worker.failed.connect(lambda tb: self.out.appendPlainText("ПОМИЛКА:\n" + tb))
        self.worker.finished.connect(self._done)
        self.worker.start()

    def _done(self) -> None:
        self.worker = None
        self.bar.setRange(0, 1)
        for b in self.buttons:
            b.setEnabled(True)
        self.changed.emit()


# ------------------------------------------------------------ реальні дані
SIEM_TEXT = {
    "wazuh": {
        "folder": "Тека або файл: архіви Wazuh (.json, .json.gz) чи журнал у форматі модуля (.jsonl)",
        "sample": "Створити тестовий архів у форматі Wazuh",
        "hint": "Тестовий архів — це синтетичний банк, записаний так, як його зберіг би сервер Wazuh: "
                "добові файли ossec-archive-*.json.gz і довідник employees.csv.",
        "conn": "2. Підключення до Wazuh (індексатор)",
        "about": "події з індексатора Wazuh, алерти — через правила local_rules.xml",
    },
    "elastic": {
        "folder": "Тека або файл: вивантаження з Elastic (.ndjson, .json, .gz) чи журнал у форматі модуля (.jsonl)",
        "sample": "Створити тестовий архів у форматі Elastic",
        "hint": "Тестовий архів — це синтетичний банк у схемі ECS, як його зберігають Elastic Agent і Winlogbeat: "
                "добові файли ecs-events-*.ndjson.gz і довідник employees.csv.",
        "conn": "2. Підключення до Elasticsearch",
        "about": "події з Elasticsearch (схема ECS), алерти — через правила Elastic Security",
    },
}


class RealPage(QWidget):
    """Режим «Реальні дані»: імпорт подій із файлів або з SIEM (Wazuh, Elastic), навчання, аналіз."""
    changed = Signal()

    def __init__(self, paths: Paths, demo_paths: Paths):
        super().__init__()
        from ..realdata import RealStore

        self.paths, self.demo_paths, self.worker = paths, demo_paths, None
        self.store = RealStore(paths)
        self._stats: dict | None = None
        w, box, self.sub = _page("Дані та модель: реальні дані",
                                 "Події надходять із файлів журналів або напряму з SIEM, зводяться до формату "
                                 f"модуля і накопичуються у сховищі. Робоча тека: {paths.base}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(w)

        from PySide6.QtCore import QSettings
        self.settings = QSettings("InsiderWatch", "InsiderWatch")
        top = QHBoxLayout()
        top.addWidget(QLabel("SIEM:"))
        self.siem = QComboBox()
        self.siem.addItem("Wazuh", "wazuh")
        self.siem.addItem("Elastic", "elastic")
        self.siem.setMinimumWidth(130)
        top.addWidget(self.siem)
        top.addSpacing(8)
        self.siem_about = QLabel()
        self.siem_about.setObjectName("sub")
        top.addWidget(self.siem_about, 1)
        box.addLayout(top)

        grid = QGridLayout()
        grid.setSpacing(12)

        g1 = QGroupBox("1. Імпорт із файлів")
        v = QVBoxLayout(g1)
        line = QHBoxLayout()
        self.folder = QLineEdit()

        self.b_folder = QPushButton("Огляд…")
        line.addWidget(self.folder, 1)
        line.addWidget(self.b_folder)
        v.addLayout(line)
        row = QHBoxLayout()
        self.b_import = QPushButton("Імпортувати")
        self.b_import.setObjectName("primary")
        self.b_sample = QPushButton()
        row.addWidget(self.b_import)
        row.addWidget(self.b_sample)
        v.addLayout(row)
        self.hint = hint = QLabel()
        hint.setObjectName("sub")
        hint.setWordWrap(True)
        v.addWidget(hint)
        grid.addWidget(g1, 0, 0)

        self.g2 = g2 = QGroupBox()
        self.form = form = QFormLayout(g2)
        self.url = QLineEdit("https://localhost:9200")
        self.w_user = QLineEdit("admin")
        self.w_pass = QLineEdit()
        self.w_pass.setEchoMode(QLineEdit.Password)
        self.w_pass.setPlaceholderText("не зберігається")
        self.api_key = QLineEdit()
        self.api_key.setEchoMode(QLineEdit.Password)
        self.api_key.setPlaceholderText("замість логіна й пароля; не зберігається")
        self.index = QLineEdit("wazuh-archives-*")
        self.insecure = QCheckBox("Не перевіряти сертифікат (лише тестовий стенд)")
        self.b_pull = QPushButton("Забрати нові події")
        form.addRow("Адреса:", self.url)
        form.addRow("Користувач:", self.w_user)
        form.addRow("Пароль:", self.w_pass)
        form.addRow("API-ключ:", self.api_key)
        form.addRow("Індекс:", self.index)
        form.addRow("", self.insecure)
        form.addRow("", self.b_pull)
        grid.addWidget(g2, 0, 1, 2, 1)

        g3 = QGroupBox("3. Довідник працівників і модель")
        v = QVBoxLayout(g3)
        line = QHBoxLayout()
        self.people = QLineEdit()
        self.people.setPlaceholderText("employees.csv зі стовпцями user, role, dept")
        self.b_people = QPushButton("Огляд…")
        self.b_people_load = QPushButton("Завантажити")
        line.addWidget(self.people, 1)
        line.addWidget(self.b_people)
        line.addWidget(self.b_people_load)
        v.addLayout(line)
        line = QHBoxLayout()
        self.train_days = QSpinBox()
        self.train_days.setRange(7, 365)
        self.train_days.setValue(60)
        self.train_days.setSuffix(" діб")
        self.budget = QDoubleSpinBox()
        self.budget.setRange(0.1, 10.0)
        self.budget.setSingleStep(0.1)
        self.budget.setDecimals(1)
        self.budget.setValue(1.0)
        self.budget.setSuffix(" %")
        self.b_run = QPushButton("Навчити й проаналізувати")
        self.b_run.setObjectName("primary")
        line.addWidget(QLabel("Навчальний період: перші"))
        line.addWidget(self.train_days)
        line.addSpacing(12)
        line.addWidget(QLabel("Бюджет хибних тривог:"))
        line.addWidget(self.budget)
        line.addStretch(1)
        line.addWidget(self.b_run)
        v.addLayout(line)
        grid.addWidget(g3, 1, 0)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        box.addLayout(grid)

        self.info = QLabel()
        self.info.setTextFormat(Qt.PlainText)
        self.info.setObjectName("sub")
        box.addWidget(self.info)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        box.addWidget(self.bar)
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setPlaceholderText("Тут з'явиться журнал виконання.")
        box.addWidget(self.out, 1)

        self.buttons = [self.b_import, self.b_sample, self.b_pull, self.b_people_load, self.b_run]
        self.controls = [self.siem]
        self.b_folder.clicked.connect(self._pick_folder)
        self.b_people.clicked.connect(self._pick_people)
        self.b_import.clicked.connect(self._import)
        self.b_sample.clicked.connect(lambda: self._run(self._sample))
        self.b_pull.clicked.connect(self._pull)
        self.b_people_load.clicked.connect(self._people)
        self.b_run.clicked.connect(lambda: self._run(self._analyze))
        saved = self.settings.value("siem", "wazuh")
        self.siem.setCurrentIndex(max(0, self.siem.findData(saved)))
        self._apply_siem(self.siem.currentData(), first=True)
        self.siem.currentIndexChanged.connect(lambda _i: self._apply_siem(self.siem.currentData()))
        self._show_stats(self.store.stats())

    # ---- вибір SIEM
    def _apply_siem(self, siem: str, first: bool = False) -> None:
        from ..siem_client import SIEMS

        t = SIEM_TEXT[siem]
        self.siem_about.setText(t["about"])
        self.folder.setPlaceholderText(t["folder"])
        self.b_sample.setText(t["sample"])
        self.hint.setText(t["hint"])
        self.g2.setTitle(t["conn"])
        self.form.setRowVisible(self.api_key, siem == "elastic")
        # Значення за замовчуванням міняємо, лише якщо користувач їх не редагував.
        defaults_index = {v[1] for v in SIEMS.values()}
        defaults_user = {v[3] for v in SIEMS.values()}
        if first or self.index.text().strip() in defaults_index or not self.index.text().strip():
            self.index.setText(SIEMS[siem][1])
        if first or self.w_user.text().strip() in defaults_user or not self.w_user.text().strip():
            self.w_user.setText(SIEMS[siem][3])
        self.settings.setValue("siem", siem)

    # ---- вибір шляхів
    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Тека з журналами", str(self.demo_paths.base))
        if path:
            self.folder.setText(path)

    def _pick_people(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Довідник працівників", str(self.demo_paths.base), "CSV (*.csv)")
        if path:
            self.people.setText(path)

    # ---- дії
    def _import(self) -> None:
        path = Path(self.folder.text().strip())
        if not self.folder.text().strip() or not path.exists():
            self.out.appendPlainText("Вкажіть наявну теку або файл із журналами.")
            return
        self._run(lambda log: self.store.import_path(path, log))

    def _people(self) -> None:
        path = Path(self.people.text().strip())
        if not path.is_file():
            self.out.appendPlainText("Вкажіть наявний файл employees.csv.")
            return
        self._run(lambda log: self.store.set_directory(path, log))

    def _pull(self) -> None:
        from ..siem_client import make_client

        siem = self.siem.currentData()
        try:
            url = check_siem_url(self.url.text())
            index = check_index(self.index.text()) if self.index.text().strip() else None
        except SecurityError as e:
            self.out.appendPlainText(str(e))
            return
        warn = plaintext_warning(url)
        if warn:
            self.out.appendPlainText("Увага: " + warn)
        client = make_client(siem, url=url, user=self.w_user.text().strip(),
                             password=self.w_pass.text(), index=index,
                             verify_tls=not self.insecure.isChecked(),
                             api_key=self.api_key.text() if siem == "elastic" else "")
        self._run(lambda log: (log(f"{client.title}: підключаюся до {client.url}, індекс {client.index}…"),
                               self.store.pull(siem, client.fetch, client.doc_time, log, client.title)))

    def _sample(self, log) -> None:
        from ..adapters import export_sample

        siem = self.siem.currentData()
        demo = self.demo_paths
        if not (demo.train_events.exists() and demo.test_events.exists()):
            step_generate(Config(), demo, log)
        out = demo.base / f"sample_{siem}"
        log(f"Записую синтетичний журнал у форматі {self.siem.currentText()}…")
        c = export_sample(siem, [demo.train_events, demo.test_events], out)
        log(f"Готово: {c['events']} подій у {c['days']} добових файлах, {c['users']} працівників -> {out}")
        self._sample_dir = out

    def _analyze(self, log) -> None:
        cfg = Config(fp_budget=self.budget.value() / 100.0)
        self.store.split(self.train_days.value(), log)
        step_train(cfg, self.paths, log)
        step_detect(self.paths, log)

    def _run(self, fn) -> None:
        if self.worker is not None:
            return
        for b in self.buttons + self.controls:
            b.setEnabled(False)
        self.bar.setRange(0, 0)
        self._sample_dir = None

        def job(log):
            try:
                fn(log)
            finally:
                self._stats = self.store.stats()

        self.worker = Worker(job)
        self.worker.log.connect(self.out.appendPlainText)
        self.worker.failed.connect(lambda tb: self.out.appendPlainText("ПОМИЛКА: " + tb.strip().splitlines()[-1]))
        self.worker.finished.connect(self._done)
        self.worker.start()

    def _show_stats(self, s: dict | None) -> None:
        if not s or not s.get("events"):
            self.info.setText("Сховище порожнє.")
        else:
            n = f"{s['events']:,}".replace(",", " ")
            self.info.setText(f"У сховищі: {n} подій · {s['users']} працівників · {s['first']} — {s['last']} ({s['days']} діб)")

    def _done(self) -> None:
        self.worker = None
        self.bar.setRange(0, 1)
        for b in self.buttons + self.controls:
            b.setEnabled(True)
        if getattr(self, "_sample_dir", None):
            self.folder.setText(str(self._sample_dir))
            self.people.setText(str(self._sample_dir / "employees.csv"))
        self._show_stats(self._stats)
        self.changed.emit()
