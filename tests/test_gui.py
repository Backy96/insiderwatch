"""Димовий тест інтерфейсу: вікно відкривається і без даних, і з результатами."""
import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
pytest.importorskip("matplotlib")

from insiderwatch.config import Config
from insiderwatch.pipeline import Paths, step_detect, step_evaluate, step_generate, step_train


def test_window_empty_and_with_results(tmp_path):
    from insiderwatch.gui.app import MainWindow, make_app

    app = make_app()
    win = MainWindow(tmp_path)                     # порожня тека: має відкритись сторінка даних
    assert not win.data.ready and win.nav.currentRow() == 4

    paths, cfg, log = Paths(tmp_path), Config(seed=7, n_days=42, train_days=28), []
    step_generate(cfg, paths, log.append)
    step_train(cfg, paths, log.append)
    step_detect(paths, log.append)
    assert step_evaluate(paths, log.append) is not None

    win.reload()
    app.processEvents()
    assert win.data.ready and len(win.data.alerts) > 0
    assert win.alerts.model.rowCount() == len(win.data.alerts)
    user = win.data.alerts.iloc[0]["user"]
    win.open_user(user)
    assert win.nav.currentRow() == 2 and win.employee.user.currentData() == user
    win.alerts.proxy.update("critical", "", "")
    assert 0 < win.alerts.proxy.rowCount() <= win.alerts.model.rowCount()
    assert win.quality.det.rowCount() == 6 and win.quality.sc.rowCount() == 9


def test_real_page_siem_switch(tmp_path):
    from insiderwatch.gui.app import MainWindow, make_app

    app = make_app()
    win = MainWindow(tmp_path)
    page = win.real
    before = page.siem.currentData()
    try:
        page.siem.setCurrentIndex(page.siem.findData("elastic"))
        app.processEvents()
        assert page.index.text() == "logs-*,winlogbeat-*" and page.w_user.text() == "elastic"
        assert page.form.isRowVisible(page.api_key) and "Elastic" in page.b_sample.text()
        page.index.setText("my-index-*")                              # власне значення не перетирається
        page.siem.setCurrentIndex(page.siem.findData("wazuh"))
        app.processEvents()
        assert page.index.text() == "my-index-*" and page.w_user.text() == "admin"
        assert not page.form.isRowVisible(page.api_key) and "Wazuh" in page.g2.title()
    finally:
        page.siem.setCurrentIndex(page.siem.findData(before))
