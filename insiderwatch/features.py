"""Перетворення сирих подій на поведінкові ознаки «працівник × день»."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from .config import Config

FEATURES = [
    "n_events", "n_failed_logins", "n_hosts", "n_new_hosts",
    "off_hours_events", "first_hour", "last_hour",
    "n_client_views", "n_distinct_clients", "view_op_ratio",
    "n_payments", "sum_amount", "max_amount", "n_near_threshold", "n_night_payments",
    "n_approvals", "n_self_approved",
    "n_exports", "export_records",
    "n_limit_changes", "n_dormant_unlocks", "n_dormant_then_pay",
    "n_password_resets", "n_db_queries", "db_records",
]

# Людські назви ознак — для пояснень в алертах.
FEATURE_UA = {
    "n_events": "кількість дій", "n_failed_logins": "невдалі входи",
    "n_hosts": "кількість робочих станцій", "n_new_hosts": "нові робочі станції",
    "off_hours_events": "дії в неробочий час",
    "first_hour": "час першої дії", "last_hour": "час останньої дії",
    "n_client_views": "перегляди клієнтів", "n_distinct_clients": "унікальні клієнти",
    "view_op_ratio": "переглядів на одну операцію",
    "n_payments": "створені платежі", "sum_amount": "сума платежів",
    "max_amount": "найбільший платіж", "n_near_threshold": "платежі трохи нижче порога фінмоніторингу",
    "n_night_payments": "нічні платежі", "n_approvals": "підтвердження платежів",
    "n_self_approved": "власні платежі, підтверджені самостійно",
    "n_exports": "вивантаження звітів", "export_records": "вивантажені записи",
    "n_limit_changes": "зміни лімітів", "n_dormant_unlocks": "розблокування неактивних рахунків",
    "n_dormant_then_pay": "платежі з щойно розблокованих рахунків",
    "n_password_resets": "скидання паролів", "n_db_queries": "запити до БД",
    "db_records": "записи, отримані з БД",
}

EVENT_COLUMNS = ["ts", "user", "role", "dept", "host", "src_ip", "action", "status",
                 "object", "account", "amount", "records"]


def load_events(path: str | Path) -> pd.DataFrame:
    """Читає журнал подій у форматі JSON Lines."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    for c in EVENT_COLUMNS:
        if c not in df.columns:
            df[c] = np.nan
    df["ts"] = pd.to_datetime(df["ts"])
    df["amount"] = pd.to_numeric(df["amount"]).fillna(0.0)
    df["records"] = pd.to_numeric(df["records"]).fillna(0).astype(int)
    return df[EVENT_COLUMNS]


def build_features(ev: pd.DataFrame, cfg: Config,
                   known_hosts: dict[str, set[str]] | None = None,
                   days_seen: dict[str, int] | None = None
                   ) -> tuple[pd.DataFrame, dict[str, set[str]], dict[str, int]]:
    """Агрегує події у вектор ознак на кожну пару (працівник, день).

    known_hosts / days_seen — стан, накопичений раніше (під час навчання):
    з яких робочих станцій працівник уже заходив і скільки днів історії має.
    Повертає оновлений стан, щоб модуль міг працювати інкрементно.
    """
    known_hosts = {u: set(h) for u, h in (known_hosts or {}).items()}
    days_seen = dict(days_seen or {})
    ev = ev.copy()
    ev["date"] = ev["ts"].dt.date
    h = ev["ts"].dt.hour + ev["ts"].dt.minute / 60.0
    a = ev["action"]
    pay = a == "payment_create"
    view = a.isin(["client_view", "account_view"])
    night = (h >= cfg.night_start) | (h < cfg.night_end)
    ev["hour"] = h
    ev["off"] = (h < cfg.work_start) | (h >= cfg.work_end) | (ev["ts"].dt.dayofweek >= 5)
    ev["client"] = ev["object"].where(view)
    ev["pay_amount"] = ev["amount"].where(pay, 0.0)
    flags = {
        "n_failed_logins": a == "login_failed",
        "n_client_views": view,
        "n_payments": pay,
        "n_near_threshold": pay & (ev["amount"] >= cfg.near_threshold_from * cfg.fm_threshold)
                                & (ev["amount"] < cfg.fm_threshold),
        "n_night_payments": pay & night,
        "n_approvals": a == "payment_approve",
        "n_exports": a == "report_export",
        "n_limit_changes": a == "limit_change",
        "n_dormant_unlocks": a == "dormant_unlock",
        "n_password_resets": a == "password_reset",
        "n_db_queries": a == "db_query",
    }
    for name, mask in flags.items():
        ev[name] = mask.astype(int)
    ev["export_records"] = ev["records"].where(a == "report_export", 0)
    ev["db_records"] = ev["records"].where(a == "db_query", 0)

    key = ["user", "date"]
    g = ev.groupby(key, sort=True)
    f = g.agg(
        role=("role", "first"), dept=("dept", "first"),
        n_events=("action", "size"),
        n_hosts=("host", "nunique"),
        off_hours_events=("off", "sum"),
        first_hour=("hour", "min"), last_hour=("hour", "max"),
        n_distinct_clients=("client", "nunique"),
        sum_amount=("pay_amount", "sum"), max_amount=("pay_amount", "max"),
        export_records=("export_records", "sum"), db_records=("db_records", "sum"),
        **{name: (name, "sum") for name in flags},
    )
    f["off_hours_events"] = f["off_hours_events"].astype(int)
    f["view_op_ratio"] = f["n_client_views"] / (1.0 + f["n_payments"] + f["n_approvals"])

    # Платіж створив і підтвердив один і той самий працівник.
    cr = ev.loc[pay, ["user", "object"]].drop_duplicates()
    ap = ev.loc[a == "payment_approve", ["user", "date", "object"]]
    self_ap = ap.merge(cr, on=["user", "object"]).groupby(key).size()
    f["n_self_approved"] = self_ap.reindex(f.index, fill_value=0).astype(int)

    # Платіж із рахунку, який цей самий працівник розблокував того ж дня.
    un = ev.loc[a == "dormant_unlock", ["user", "date", "account"]].drop_duplicates()
    dp = ev.loc[pay, ["user", "date", "account"]].merge(un, on=["user", "date", "account"])
    f["n_dormant_then_pay"] = dp.groupby(key).size().reindex(f.index, fill_value=0).astype(int)

    # Нові робочі станції: рахуємо в хронологічному порядку, оновлюючи стан.
    hosts = g["host"].agg(lambda s: set(s.dropna()))
    new = []
    for (user, _), hs in sorted(hosts.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        seen = known_hosts.setdefault(user, set())
        n_days = days_seen.get(user, 0)
        new.append(((user, _), len(hs - seen) if n_days >= cfg.warmup_days else 0))
        seen |= hs
        days_seen[user] = n_days + 1
    f["n_new_hosts"] = pd.Series(dict(new)).reindex(f.index).astype(int)

    f = f.reset_index()
    f["date"] = f["date"].astype(str)
    return f[["user", "date", "role", "dept"] + FEATURES], known_hosts, days_seen
