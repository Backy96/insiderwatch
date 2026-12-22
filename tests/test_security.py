"""Захист: вхід, блокування, аудит, екранування, CSV, підпис моделі, параметри SIEM."""
import json
import os

import pandas as pd
import pytest

from insiderwatch.auth import MAX_FAILS, AuthError, UserStore
from insiderwatch.security import (SecurityError, check_index, check_siem_url, esc, safe_csv, sign_file,
                           verify_file)

PW = "Kyiv2026secure"


def test_password_stored_as_salted_hash(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    s.add_user("anna", PW + "1", "analyst")
    raw = (tmp_path / "security" / "users.json").read_text(encoding="utf-8")
    assert PW not in raw
    a, b = json.loads(raw)["users"]
    assert a["salt"] != b["salt"] and a["hash"] != b["hash"]
    assert s.authenticate("admin", PW).role == "admin"


def test_password_policy(tmp_path):
    s = UserStore(tmp_path)
    for bad in ["short1", "onlyletterslong", "1234567890123", "admin2026xyz"]:
        with pytest.raises(AuthError):
            s.add_user("admin", bad, "admin")


def test_same_message_for_unknown_user_and_bad_password(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    msgs = []
    for login, pw in [("nobody", PW), ("admin", "wrong-password1")]:
        with pytest.raises(AuthError) as e:
            s.authenticate(login, pw)
        msgs.append(str(e.value))
    assert msgs[0] == msgs[1]


def test_lockout_and_unlock(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    s.add_user("anna", PW, "analyst")
    for _ in range(MAX_FAILS):
        with pytest.raises(AuthError):
            s.authenticate("anna", "wrong-password1")
    with pytest.raises(AuthError, match="заблоковано"):
        s.authenticate("anna", PW)               # навіть правильний пароль не пускає
    s.unlock("anna", "admin")
    assert s.authenticate("anna", PW).login == "anna"


def test_last_admin_protected(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    with pytest.raises(AuthError):
        s.delete_user("admin")
    with pytest.raises(AuthError):
        s.set_role("admin", "analyst")


def test_audit_log_is_ecs_json(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    s.authenticate("admin", PW)
    with pytest.raises(AuthError):
        s.authenticate("admin", "wrong-password1")
    recs = [json.loads(x) for x in (tmp_path / "security" / "audit.log").read_text(encoding="utf-8").splitlines()]
    outcomes = [(r["event"]["action"], r["event"]["outcome"]) for r in recs]
    assert ("login", "success") in outcomes and ("login", "failure") in outcomes
    assert all("@timestamp" in r and r["user"]["name"] == "admin" for r in recs)
    assert PW not in (tmp_path / "security" / "audit.log").read_text(encoding="utf-8")


def test_html_escape():
    assert esc("<img src=x onerror=alert(1)>") == "&lt;img src=x onerror=alert(1)&gt;"
    assert esc('a"b') == "a&quot;b"


def test_csv_formula_injection():
    df = pd.DataFrame({"user": ["=HYPERLINK(\"http://evil\")", "+cmd", "@SUM(A1)", "ivan", "-2.5"],
                       "risk": [1.0, 2.0, 3.0, 4.0, 5.0]})
    out = safe_csv(df)
    assert list(out["user"]) == ["'=HYPERLINK(\"http://evil\")", "'+cmd", "'@SUM(A1)", "ivan", "-2.5"]
    assert list(out["risk"]) == [1.0, 2.0, 3.0, 4.0, 5.0]


def test_model_signature(tmp_path):
    m = tmp_path / "models" / "m.joblib"
    m.parent.mkdir()
    m.write_bytes(b"model-bytes")
    sign_file(m)
    verify_file(m)
    m.write_bytes(b"evil-pickle")                # підміна файлу
    with pytest.raises(SecurityError):
        verify_file(m)
    os.remove(str(m) + ".sig")
    with pytest.raises(SecurityError):
        verify_file(m)


def test_pipeline_model_is_signed_and_checked(tmp_path):
    from insiderwatch.config import Config
    from insiderwatch.model import InsiderWatchModel
    from insiderwatch.pipeline import Paths, step_generate, step_train

    p, log = Paths(tmp_path), []
    step_generate(Config(seed=3, n_days=35, train_days=21), p, log.append)
    step_train(Config(seed=3, n_days=35, train_days=21), p, log.append)
    InsiderWatchModel.load(p.model)
    with open(p.model, "ab") as f:
        f.write(b"\x00")
    with pytest.raises(SecurityError):
        InsiderWatchModel.load(p.model)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "https://u:p@siem", "https://siem/_cat?x=1",
                                 "javascript:alert(1)", "siem.bank.local"])
def test_bad_siem_url(url):
    with pytest.raises(SecurityError):
        check_siem_url(url)


def test_siem_url_and_index_ok():
    assert check_siem_url("https://siem.bank.local:9200/") == "https://siem.bank.local:9200"
    assert check_index("logs-*,winlogbeat-*") == "logs-*,winlogbeat-*"
    for bad in ["../_cluster", "logs/_delete_by_query", "a b", "logs-*?pretty"]:
        with pytest.raises(SecurityError):
            check_index(bad)


def test_gui_detail_escapes_html(tmp_path):
    pytest.importorskip("PySide6")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from insiderwatch.config import Config
    from insiderwatch.gui.app import MainWindow, make_app
    from insiderwatch.pipeline import Paths, step_detect, step_generate, step_train

    p, cfg, log = Paths(tmp_path), Config(seed=7, n_days=42, train_days=28), []
    step_generate(cfg, p, log.append)
    step_train(cfg, p, log.append)
    step_detect(p, log.append)
    s = pd.read_csv(p.scores, keep_default_na=False)
    evil = "<b>x</b><img src='file:///c:/x.png'>"
    s.loc[s["risk"].idxmax(), "dept"] = evil
    s.to_csv(p.scores, index=False)
    app = make_app()
    win = MainWindow(tmp_path)
    app.processEvents()
    win.alerts.table.selectRow(0)
    win.alerts._show()
    text = win.alerts.detail.toPlainText()
    assert evil in text                          # показано як текст, а не виконано як розмітку


def test_admin_sees_lockout_since_last_login(tmp_path):
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    s.add_user("anna", PW, "analyst")
    s.authenticate("admin", PW)
    for _ in range(MAX_FAILS):
        with pytest.raises(AuthError):
            s.authenticate("anna", "wrong-password1")
    u = s.authenticate("admin", PW)
    recs, _ = s.read_audit()
    items = s.notable(recs, u.prev_login)
    assert any("anna заблоковано" in x for x in items)
    assert any(x.startswith("Хибні спроби входу: anna — 5") for x in items)


def test_admin_watch_live(tmp_path):
    pytest.importorskip("PySide6")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QMainWindow, QWidget
    from insiderwatch.gui.app import make_app
    from insiderwatch.gui.login import AdminWatch

    app = make_app()
    s = UserStore(tmp_path)
    s.add_user("admin", PW, "admin")
    s.add_user("anna", PW, "analyst")
    admin = s.authenticate("admin", PW)
    win = QMainWindow()
    win.setCentralWidget(QWidget())
    w = AdminWatch(win, s, admin)
    assert w.check() == []                       # старі події не показуються
    for _ in range(MAX_FAILS):
        with pytest.raises(AuthError):
            s.authenticate("anna", "wrong-password1")
    items = w.check()
    assert len(items) == 1 and "anna заблоковано" in items[0]
    assert "anna" in win.statusBar().currentMessage()
    assert w.check() == []                       # те саме вдруге не показується
