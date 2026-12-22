"""Точка входу для зібраної програми (PyInstaller) і для запуску подвійним кліком.

Робоча тека (data/, models/, output/) — поруч із виконуваним файлом.
`--selftest` проганяє конвеєр у тимчасовій теці й відкриває вікно без показу:
так можна перевірити, що у збірку потрапили всі бібліотеки.
"""
import multiprocessing
import sys
from pathlib import Path


def selftest() -> int:
    import os
    import tempfile

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from insiderwatch.config import Config
    from insiderwatch.gui.app import MainWindow, make_app
    from insiderwatch.pipeline import Paths, step_detect, step_evaluate, step_generate, step_train

    with tempfile.TemporaryDirectory() as tmp:
        paths, cfg, log = Paths(Path(tmp)), Config(seed=7, n_days=42, train_days=28), []
        step_generate(cfg, paths, log.append)
        step_train(cfg, paths, log.append)
        step_detect(paths, log.append)
        ok = step_evaluate(paths, log.append) is not None
        app = make_app()
        win = MainWindow(Path(tmp))
        app.processEvents()
        ok = ok and win.data.ready and len(win.data.alerts) > 0
        # вхід: scrypt, сховище користувачів, діалог входу
        from insiderwatch.auth import UserStore
        from insiderwatch.gui.login import LoginDialog
        store = UserStore(Path(tmp))
        store.add_user("selftest", "Check2026pass", "admin")
        ok = ok and store.authenticate("selftest", "Check2026pass").role == "admin"
        LoginDialog(store)
    Path(sys.executable if getattr(sys, "frozen", False) else __file__).with_name(
        "selftest_result.txt").write_text("OK\n" if ok else "FAILED\n" + "\n".join(log), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    from insiderwatch.gui.app import main

    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
    sys.exit(main(base))
