"""Головне вікно програми. Запуск: python -m insiderwatch gui"""
from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QComboBox, QHBoxLayout, QLabel, QListWidget, QMainWindow,
                               QPushButton, QSplashScreen, QStackedWidget, QVBoxLayout, QWidget)

from . import theme as T

# Важкі бібліотеки (pandas, scikit-learn, matplotlib) імпортуються в MainWindow,
# уже після показу заставки: так користувач одразу бачить, що програма запускається.


class MainWindow(QMainWindow):
    def __init__(self, base: Path, user=None, store=None):
        super().__init__()
        self.user, self.store, self.signed_out = user, store, False
        self.setWindowTitle("InsiderWatch: виявлення зловмисних дій працівників банку")
        self.resize(1320, 840)
        from .pages import (AlertsPage, AppData, EmployeePage, OverviewPage, PipelinePage, QualityPage,
                            RealPage)
        # Два незалежні режими з окремими робочими теками: штучні дані й реальні.
        self.datas = {"demo": AppData(base), "real": AppData(base / "real")}
        self.mode = "demo"

        self.overview, self.alerts = OverviewPage(), AlertsPage()
        self.employee, self.quality = EmployeePage(), QualityPage()
        self.pipeline = PipelinePage(self.datas["demo"].paths)
        self.real = RealPage(self.datas["real"].paths, self.datas["demo"].paths)
        self.sources = QStackedWidget()
        self.sources.addWidget(self.pipeline)
        self.sources.addWidget(self.real)
        pages = [("Огляд", self.overview), ("Алерти", self.alerts), ("Працівник", self.employee),
                 ("Якість моделі", self.quality), ("Дані та модель", self.sources)]

        side = QWidget()
        side.setFixedWidth(210)
        side.setObjectName("side")
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(0)
        brand = QLabel("InsiderWatch")
        brand.setObjectName("brand")
        sub = QLabel("поведінкова аналітика для SIEM")
        sub.setObjectName("brandSub")
        self.mode_box = QComboBox()
        self.mode_box.setObjectName("mode")
        self.mode_box.addItem("Режим: демо (штучні дані)", "demo")
        self.mode_box.addItem("Режим: реальні дані", "real")
        holder = QWidget()
        holder.setObjectName("side")
        hl = QVBoxLayout(holder)
        hl.setContentsMargins(12, 4, 12, 10)
        hl.addWidget(self.mode_box)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.stack = QStackedWidget()
        for name, page in pages:
            self.nav.addItem(name)
            self.stack.addWidget(page)
        sl.addWidget(brand)
        sl.addWidget(sub)
        sl.addWidget(holder)
        sl.addWidget(self.nav, 1)
        if user is not None:
            sl.addWidget(self._user_box())

        root = QWidget()
        lay = QHBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(side)
        lay.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.mode_box.currentIndexChanged.connect(lambda _i: self.set_mode(self.mode_box.currentData()))
        self.overview.open_user.connect(self.open_user)
        self.alerts.open_user.connect(self.open_user)
        self.pipeline.changed.connect(self.reload)
        self.real.changed.connect(self.reload)
        self.reload()
        self.nav.setCurrentRow(0 if self.data.ready else 4)

    def _user_box(self) -> QWidget:
        from ..auth import ROLE_UA
        box = QWidget()
        box.setObjectName("side")
        v = QVBoxLayout(box)
        v.setContentsMargins(12, 6, 12, 12)
        v.setSpacing(4)
        who = QLabel(f"{self.user.login} · {ROLE_UA[self.user.role]}")
        who.setTextFormat(Qt.PlainText)
        who.setObjectName("sideUser")
        v.addWidget(who)
        buttons = [("Змінити пароль", self._change_password)]
        if self.user.role == "admin":
            buttons.append(("Користувачі", self._manage_users))
        buttons.append(("Вийти", self._sign_out))
        for text, fn in buttons:
            b = QPushButton(text)
            b.setObjectName("sideButton")
            b.clicked.connect(fn)
            v.addWidget(b)
        return box

    def _change_password(self) -> None:
        from .login import ChangePasswordDialog
        ChangePasswordDialog(self.store, self.user.login).exec()

    def _manage_users(self) -> None:
        from .login import UsersDialog
        UsersDialog(self.store, self.user.login).exec()

    def _sign_out(self) -> None:
        self.store.audit("logout", "success", self.user.login)
        self.signed_out = True
        self.close()

    def closeEvent(self, ev) -> None:
        if self.user is not None and not self.signed_out:
            self.store.audit("logout", "success", self.user.login, reason="window-closed")
            self.signed_out = True
        super().closeEvent(ev)

    @property
    def data(self):
        return self.datas[self.mode]

    def set_mode(self, mode: str) -> None:
        self.mode = mode
        self.sources.setCurrentIndex(0 if mode == "demo" else 1)
        self.reload()
        if not self.data.ready:
            self.nav.setCurrentRow(4)

    def open_user(self, user: str) -> None:
        self.employee.select(user)
        self.nav.setCurrentRow(2)

    def reload(self) -> None:
        try:
            self.data.load()
        except Exception as e:                 # пошкоджені або несумісні файли результатів
            self.statusBar().showMessage(f"Не вдалося прочитати результати: {e}")
            return
        for page in (self.overview, self.alerts, self.employee, self.quality):
            page.refresh(self.data)
        d = self.data
        self.statusBar().showMessage(
            f"Модель навчена · оцінено {len(d.scores)} пар · алертів {len(d.alerts)} · файл алертів для SIEM: {d.paths.alerts}"
            if d.ready else "Модель ще не навчена")
        self.setWindowTitle(("InsiderWatch · демо, штучні дані" if self.mode == "demo"
                             else "InsiderWatch · реальні дані") + " · виявлення зловмисних дій працівників банку")


def make_app() -> QApplication:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(T.QSS)
    return app


def make_splash() -> QSplashScreen:
    pix = QPixmap(460, 200)
    pix.fill(QColor(T.NAV))
    p = QPainter(pix)
    p.setPen(QColor("#ffffff"))
    p.setFont(QFont("Segoe UI", 20, QFont.DemiBold))
    p.drawText(pix.rect().adjusted(32, 44, -32, 0), Qt.AlignLeft | Qt.AlignTop, "InsiderWatch")
    p.setPen(QColor("#8fa0b3"))
    p.setFont(QFont("Segoe UI", 10))
    p.drawText(pix.rect().adjusted(32, 92, -32, 0), Qt.AlignLeft | Qt.AlignTop,
               "поведінкова аналітика для SIEM")
    p.drawText(pix.rect().adjusted(32, 0, -32, -28), Qt.AlignLeft | Qt.AlignBottom,
               "Завантаження бібліотек і результатів…")
    p.end()
    return QSplashScreen(pix)


def main(base: str | Path | None = None) -> int:
    from ..auth import UserStore
    from .login import AdminWatch, IdleGuard, show_security_summary, sign_in

    base = Path(base) if base else Path.cwd()
    app = make_app()
    store = UserStore(base)
    user = sign_in(store)                  # без входу жодні дані не завантажуються
    if user is None:
        return 0
    splash = make_splash()
    splash.show()
    app.processEvents()
    win = MainWindow(base, user, store)
    win.guard = IdleGuard(win, store, user)
    win.show()
    splash.finish(win)
    if user.role == "admin":
        show_security_summary(win, store, user)
        win.watch = AdminWatch(win, store, user)
    return app.exec()
