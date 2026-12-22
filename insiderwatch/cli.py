"""Командний інтерфейс: python -m insiderwatch <команда>."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

from .alerts import build_alerts, write_alerts
from .config import Config
from .evaluate import evaluate, report_md, save_report
from .features import build_features, load_events
from .generator import generate
from .model import InsiderWatchModel


def cmd_generate(a) -> None:
    cfg = Config(seed=a.seed)
    c = generate(cfg, a.out)
    print(f"Згенеровано: навчальних подій {c['train']}, тестових {c['test']}, "
          f"зловмисних пар «працівник × день» {c['malicious_user_days']} -> {a.out}/")


def cmd_train(a) -> None:
    cfg = Config()
    feats, hosts, days = build_features(load_events(a.events), cfg)
    model = InsiderWatchModel(cfg).fit(feats)
    model.known_hosts, model.days_seen = hosts, days
    model.save(a.model)
    print(f"Навчено на {len(feats)} парах «працівник × день», "
          f"{feats['user'].nunique()} працівників. Поріг тривоги: {model.thresholds['risk']:.1f}. "
          f"Модель -> {a.model}")


def cmd_detect(a) -> pd.DataFrame:
    model = InsiderWatchModel.load(a.model)
    feats, hosts, days = build_features(load_events(a.events), model.cfg,
                                        model.known_hosts, model.days_seen)
    scores = model.score(feats)
    alerts = build_alerts(scores, model)
    write_alerts(alerts, a.alerts)
    Path(a.scores).parent.mkdir(parents=True, exist_ok=True)
    scores.to_csv(a.scores, index=False)
    feats.to_csv(Path(a.scores).with_name("features.csv"), index=False)   # для графічного інтерфейсу
    Path(a.scores).with_name("source.txt").write_text(str(Path(a.events).resolve()), encoding="utf-8")
    by = pd.Series([x["insiderwatch"]["severity"] for x in alerts]).value_counts().to_dict()
    print(f"Оцінено {len(scores)} пар, алертів: {len(alerts)} {by} -> {a.alerts}")
    for x in alerts[: a.top]:
        u = x["insiderwatch"]
        print(f"  [{u['severity']:8}] {u['risk_score']:5.1f}  {u['user']} {u['date']}  {u['reasons'][:110]}")
    return scores


def cmd_evaluate(a) -> None:
    model = InsiderWatchModel.load(a.model)
    res = evaluate(pd.read_csv(a.scores, keep_default_na=False), pd.read_csv(a.labels), model)
    save_report(res, a.report)
    print(report_md(res))
    print(f"Звіт -> {a.report}")


def cmd_demo(a) -> None:
    cmd_generate(a)
    a.events = f"{a.out}/train_events.jsonl"
    cmd_train(a)
    a.events = f"{a.out}/test_events.jsonl"
    cmd_detect(a)
    a.labels = f"{a.out}/labels.csv"
    cmd_evaluate(a)


def cmd_export_wazuh(a) -> None:
    from .adapters import export_wazuh_sample
    c = export_wazuh_sample([Path(f"{a.data}/train_events.jsonl"), Path(f"{a.data}/test_events.jsonl")], Path(a.out))
    print(f"Архів у форматі Wazuh: {c['events']} подій, {c['days']} добових файлів, "
          f"{c['users']} працівників у employees.csv -> {a.out}/")


def cmd_export_elastic(a) -> None:
    from .adapters import export_ecs_sample
    c = export_ecs_sample([Path(f"{a.data}/train_events.jsonl"), Path(f"{a.data}/test_events.jsonl")], Path(a.out))
    print(f"Вивантаження у форматі Elastic (ECS): {c['events']} подій, {c['days']} добових файлів, "
          f"{c['users']} працівників у employees.csv -> {a.out}/")


def cmd_gui(a) -> None:
    try:
        from .gui.app import main as gui_main
    except ImportError as e:
        raise SystemExit(f"Для інтерфейсу потрібні PySide6 і matplotlib: pip install -r requirements.txt ({e})")
    raise SystemExit(gui_main(a.dir))


def cmd_users(a) -> None:
    """Керування користувачами з консолі (зокрема відновлення доступу адміністратора)."""
    import getpass

    from .auth import ROLE_UA, AuthError, UserStore

    store = UserStore(a.dir)
    actor = f"cli:{getpass.getuser()}"

    def ask() -> str:
        p1 = getpass.getpass("Пароль: ")
        if p1 != getpass.getpass("Ще раз: "):
            raise AuthError("Паролі не збігаються")
        return p1

    try:
        if a.action == "list":
            for u in store.users():
                state = "заблоковано" if u.locked_until else "активний"
                print(f"{u.login:20} {ROLE_UA[u.role]:15} {state:12} останній вхід: {u.last_login or '—'}")
        elif a.action == "add":
            store.add_user(a.login, ask(), a.role, actor, must_change=a.temporary)
        elif a.action == "passwd":
            store.set_password(a.login, ask(), actor, must_change=a.temporary)
        elif a.action == "role":
            store.set_role(a.login, a.role, actor)
        elif a.action == "unlock":
            store.unlock(a.login, actor)
        elif a.action == "delete":
            store.delete_user(a.login, actor)
        if a.action != "list":
            print("Готово.")
    except AuthError as e:
        raise SystemExit(f"Помилка: {e}")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")      # кирилиця в консолі Windows
    p = argparse.ArgumentParser(prog="insiderwatch", description="Модуль InsiderWatch для SIEM (Wazuh, Elastic)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, *names):
        opts = {
            "out": dict(default="data", help="тека для синтетичних даних"),
            "seed": dict(type=int, default=42),
            "events": dict(help="журнал подій, JSON Lines"),
            "model": dict(default="models/insiderwatch_model.joblib"),
            "alerts": dict(default="output/alerts.jsonl", help="файл алертів для SIEM (Wazuh або Elastic)"),
            "scores": dict(default="output/scores.csv"),
            "labels": dict(default="data/labels.csv"),
            "report": dict(default="output/report.md"),
            "top": dict(type=int, default=10, help="скільки алертів показати"),
        }
        for n in names:
            sp.add_argument(f"--{n}", **opts[n])

    sp = sub.add_parser("generate", help="згенерувати синтетичний журнал"); common(sp, "out", "seed")
    sp.set_defaults(fn=cmd_generate)
    sp = sub.add_parser("train", help="навчити модель на «чистому» періоді")
    common(sp, "events", "model"); sp.set_defaults(fn=cmd_train, events="data/train_events.jsonl")
    sp = sub.add_parser("detect", help="оцінити події та записати алерти")
    common(sp, "events", "model", "alerts", "scores", "top")
    sp.set_defaults(fn=cmd_detect, events="data/test_events.jsonl")
    sp = sub.add_parser("evaluate", help="порахувати метрики за розміткою")
    common(sp, "scores", "labels", "model", "report"); sp.set_defaults(fn=cmd_evaluate)
    sp = sub.add_parser("demo", help="увесь ланцюжок: generate -> train -> detect -> evaluate")
    common(sp, "out", "seed", "model", "alerts", "scores", "report", "top"); sp.set_defaults(fn=cmd_demo)

    sp = sub.add_parser("export-wazuh", help="вивантажити синтетичний журнал у форматі архіву Wazuh")
    sp.add_argument("--data", default="data", help="тека із синтетичними даними")
    sp.add_argument("--out", default="sample_wazuh", help="куди записати архів")
    sp.set_defaults(fn=cmd_export_wazuh)
    sp = sub.add_parser("export-elastic", help="вивантажити синтетичний журнал у форматі Elastic (ECS)")
    sp.add_argument("--data", default="data", help="тека із синтетичними даними")
    sp.add_argument("--out", default="sample_elastic", help="куди записати вивантаження")
    sp.set_defaults(fn=cmd_export_elastic)
    sp = sub.add_parser("users", help="користувачі програми: list, add, passwd, role, unlock, delete")
    sp.add_argument("action", choices=["list", "add", "passwd", "role", "unlock", "delete"])
    sp.add_argument("login", nargs="?", default="")
    sp.add_argument("--role", choices=["admin", "analyst"], default="analyst")
    sp.add_argument("--temporary", action="store_true", help="змусити змінити пароль під час першого входу")
    sp.add_argument("--dir", default=".", help="робоча тека програми")
    sp.set_defaults(fn=cmd_users)
    sp = sub.add_parser("gui", help="відкрити графічний інтерфейс")
    sp.add_argument("--dir", default=".", help="робоча тека з data/, models/, output/")
    sp.set_defaults(fn=cmd_gui)

    a = p.parse_args(argv)
    a.fn(a)
    return 0
