"""Вхід у програму, автоблокування після бездіяльності і керування користувачами."""
from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QMessageBox, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout)

from ..auth import IDLE_MINUTES, ROLE_UA, ROLES, AuthError, User, UserStore


def _pw() -> QLineEdit:
    e = QLineEdit()
    e.setEchoMode(QLineEdit.Password)
    e.setMaxLength(128)
    return e


class _Base(QDialog):
    def __init__(self, title: str, intro: str = ""):
        super().__init__()
        self.setWindowTitle(f"InsiderWatch · {title}")
        self.setMinimumWidth(400)
        self.lay = QVBoxLayout(self)
        h = QLabel(title)
        h.setObjectName("h1")
        self.lay.addWidget(h)
        if intro:
            t = QLabel(intro)
            t.setWordWrap(True)
            t.setObjectName("sub")
            self.lay.addWidget(t)
        self.form = QFormLayout()
        self.lay.addLayout(self.form)
        self.err = QLabel()
        self.err.setTextFormat(Qt.PlainText)
        self.err.setWordWrap(True)
        self.err.setStyleSheet("color:#b42318")
        self.lay.addWidget(self.err)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self._ok)
        self.buttons.rejected.connect(self.reject)
        self.buttons.button(QDialogButtonBox.Ok).setText("Зберегти")
        self.buttons.button(QDialogButtonBox.Cancel).setText("Скасувати")
        self.lay.addWidget(self.buttons)

    def _ok(self) -> None:
        try:
            self.submit()
        except AuthError as e:
            self.err.setText(str(e))
            return
        self.accept()

    def submit(self) -> None:
        raise NotImplementedError


class SetupDialog(_Base):
    """Перший запуск: створити обліковий запис адміністратора."""
    def __init__(self, store: UserStore):
        super().__init__("Перший запуск",
                         "Створіть обліковий запис адміністратора. Без входу програма не покаже жодних даних. "
                         "Пароль: щонайменше 10 символів, літери й цифри.")
        self.store = store
        self.buttons.button(QDialogButtonBox.Ok).setText("Створити й увійти")
        self.login, self.p1, self.p2 = QLineEdit("admin"), _pw(), _pw()
        self.form.addRow("Логін:", self.login)
        self.form.addRow("Пароль:", self.p1)
        self.form.addRow("Ще раз:", self.p2)
        self.user: User | None = None

    def submit(self) -> None:
        if self.p1.text() != self.p2.text():
            raise AuthError("Паролі не збігаються")
        login = self.login.text().strip()
        self.store.add_user(login, self.p1.text(), "admin", actor=login)
        self.user = self.store.authenticate(login, self.p1.text())


class LoginDialog(_Base):
    def __init__(self, store: UserStore, login: str = "", locked: bool = False):
        super().__init__("Розблокування" if locked else "Вхід",
                         f"Сеанс заблоковано через {IDLE_MINUTES} хв бездіяльності. Введіть пароль."
                         if locked else "Увійдіть, щоб переглянути дані про дії працівників.")
        self.store = store
        self.login, self.pw = QLineEdit(login), _pw()
        self.login.setMaxLength(32)
        if locked:
            self.login.setReadOnly(True)
        self.form.addRow("Логін:", self.login)
        self.form.addRow("Пароль:", self.pw)
        (self.pw if login else self.login).setFocus()
        self.buttons.button(QDialogButtonBox.Ok).setText("Увійти")
        self.buttons.button(QDialogButtonBox.Cancel).setText("Вийти з програми" if locked else "Скасувати")
        self.user: User | None = None

    def submit(self) -> None:
        try:
            self.user = self.store.authenticate(self.login.text().strip(), self.pw.text())
        finally:
            self.pw.clear()


class ChangePasswordDialog(_Base):
    def __init__(self, store: UserStore, login: str, forced: bool = False):
        super().__init__("Зміна пароля", "Адміністратор видав тимчасовий пароль: задайте власний."
                         if forced else "Пароль: щонайменше 10 символів, літери й цифри.")
        self.store, self.who = store, login
        self.old, self.p1, self.p2 = _pw(), _pw(), _pw()
        self.form.addRow("Поточний пароль:", self.old)
        self.form.addRow("Новий пароль:", self.p1)
        self.form.addRow("Ще раз:", self.p2)

    def submit(self) -> None:
        if self.p1.text() != self.p2.text():
            raise AuthError("Нові паролі не збігаються")
        self.store.change_own_password(self.who, self.old.text(), self.p1.text())


class UsersDialog(QDialog):
    """Для адміністратора: додати, змінити роль, скинути пароль, розблокувати, видалити."""
    def __init__(self, store: UserStore, actor: str):
        super().__init__()
        self.store, self.actor = store, actor
        self.setWindowTitle("InsiderWatch · Користувачі")
        self.resize(620, 360)
        lay = QVBoxLayout(self)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Логін", "Роль", "Останній вхід", "Стан"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.table)
        row = QHBoxLayout()
        for text, fn in [("Додати", self._add), ("Роль", self._role), ("Скинути пароль", self._reset),
                         ("Розблокувати", self._unlock), ("Видалити", self._delete)]:
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        row.addStretch(1)
        close = QPushButton("Закрити")
        close.clicked.connect(self.accept)
        row.addWidget(close)
        lay.addLayout(row)
        self.refresh()

    def refresh(self) -> None:
        users = self.store.users()
        self.table.setRowCount(len(users))
        for i, u in enumerate(users):
            state = "заблоковано" if u.locked_until else ("змінити пароль" if u.must_change else "активний")
            for j, v in enumerate([u.login, ROLE_UA[u.role], u.last_login.replace("T", " ")[:16] or "—", state]):
                self.table.setItem(i, j, QTableWidgetItem(v))

    def _sel(self) -> str | None:
        r = self.table.currentRow()
        return self.table.item(r, 0).text() if r >= 0 else None

    def _do(self, fn) -> None:
        try:
            fn()
        except AuthError as e:
            QMessageBox.warning(self, "InsiderWatch", str(e))
        self.refresh()

    def _ask_password(self, title: str) -> str | None:
        pw, ok = QInputDialog.getText(self, title, "Тимчасовий пароль (користувач змінить його під час входу):",
                                      QLineEdit.Password)
        return pw if ok else None

    def _add(self) -> None:
        login, ok = QInputDialog.getText(self, "Новий користувач", "Логін:")
        if not ok:
            return
        role, ok = QInputDialog.getItem(self, "Новий користувач", "Роль:", [ROLE_UA[r] for r in ROLES], 1, False)
        if not ok:
            return
        pw = self._ask_password("Новий користувач")
        if pw is not None:
            r = {v: k for k, v in ROLE_UA.items()}[role]
            self._do(lambda: self.store.add_user(login.strip(), pw, r, self.actor, must_change=True))

    def _role(self) -> None:
        u = self._sel()
        if not u:
            return
        role, ok = QInputDialog.getItem(self, "Роль", f"Роль для {u}:", [ROLE_UA[r] for r in ROLES], 0, False)
        if ok:
            self._do(lambda: self.store.set_role(u, {v: k for k, v in ROLE_UA.items()}[role], self.actor))

    def _reset(self) -> None:
        u = self._sel()
        if u:
            pw = self._ask_password(f"Пароль для {u}")
            if pw is not None:
                self._do(lambda: self.store.set_password(u, pw, self.actor, must_change=True))

    def _unlock(self) -> None:
        u = self._sel()
        if u:
            self._do(lambda: self.store.unlock(u, self.actor))

    def _delete(self) -> None:
        u = self._sel()
        if not u:
            return
        if u == self.actor:
            QMessageBox.warning(self, "InsiderWatch", "Не можна видалити власний обліковий запис")
            return
        if QMessageBox.question(self, "InsiderWatch", f"Видалити користувача {u}?") == QMessageBox.Yes:
            self._do(lambda: self.store.delete_user(u, self.actor))


def sign_in(store: UserStore) -> User | None:
    """Перший запуск (створення адміністратора) або звичайний вхід; None — користувач відмовився."""
    if not store.is_initialized():
        d = SetupDialog(store)
        return d.user if d.exec() == QDialog.Accepted else None
    d = LoginDialog(store)
    if d.exec() != QDialog.Accepted:
        return None
    user = d.user
    if user.must_change:
        c = ChangePasswordDialog(store, user.login, forced=True)
        if c.exec() != QDialog.Accepted:
            store.audit("logout", "success", user.login, reason="password-change-declined")
            return None
    return user


class IdleGuard(QObject):
    """Після IDLE_MINUTES без миші й клавіатури ховає вікно і просить пароль знову."""
    def __init__(self, win, store: UserStore, user: User, minutes: int = IDLE_MINUTES):
        super().__init__(win)
        self.win, self.store, self.user = win, store, user
        self.timer = QTimer(self)
        self.timer.setInterval(minutes * 60 * 1000)
        self.timer.timeout.connect(self.lock)
        self.locked = False
        QApplication.instance().installEventFilter(self)
        self.timer.start()

    def eventFilter(self, obj, ev) -> bool:
        if not self.locked and ev.type() in (QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.Wheel,
                                             QEvent.MouseMove):
            self.timer.start()
        return False

    def lock(self) -> None:
        if self.locked:
            return
        self.locked = True
        self.timer.stop()
        self.store.audit("session-locked", "success", self.user.login, reason="idle")
        self.win.centralWidget().setVisible(False)
        d = LoginDialog(self.store, self.user.login, locked=True)
        if d.exec() == QDialog.Accepted:
            self.win.centralWidget().setVisible(True)
            self.locked = False
            self.timer.start()
        else:
            self.store.audit("logout", "success", self.user.login, reason="idle-lock")
            self.win.signed_out = True
            self.win.close()


def show_security_summary(parent, store: UserStore, user: User) -> None:
    """Адміністраторові під час входу: події безпеки з його попереднього входу."""
    if user.role != "admin":
        return
    recs, _ = store.read_audit()
    items = store.notable(recs, getattr(user, "prev_login", ""))
    if items:
        box = QMessageBox(QMessageBox.Warning, "InsiderWatch · Події безпеки",
                          "З вашого попереднього входу:\n\n" + "\n".join("• " + x for x in items[-20:]),
                          QMessageBox.Ok, parent)
        box.setTextFormat(Qt.PlainText)
        box.exec()


class AdminWatch(QObject):
    """Поки адміністратор у програмі, раз на 15 с перевіряє журнал аудиту і одразу
    повідомляє про блокування облікових записів та зміни прав інших користувачів."""
    def __init__(self, win, store: UserStore, user: User, seconds: int = 15):
        super().__init__(win)
        self.win, self.store, self.user = win, store, user
        _, self.offset = store.read_audit()
        self.timer = QTimer(self)
        self.timer.setInterval(seconds * 1000)
        self.timer.timeout.connect(self.check)
        self.timer.start()

    def check(self) -> list[str]:
        recs, self.offset = self.store.read_audit(self.offset)
        recs = [r for r in recs if r.get("source_user", {}).get("name") != self.user.login]   # не про власні дії
        items = [x for x in self.store.notable(recs) if not x.startswith("Хибні спроби")]
        if items:
            self.win.statusBar().showMessage("Подія безпеки: " + items[-1], 60000)
            box = QMessageBox(QMessageBox.Warning, "InsiderWatch · Подія безпеки", "\n".join(items),
                              QMessageBox.Ok, self.win)
            box.setTextFormat(Qt.PlainText)
            box.setModal(False)
            box.show()
            self.box = box
        return items
