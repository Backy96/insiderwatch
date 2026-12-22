"""Експертні правила: відомі схеми зловживань, які не потребують навчання."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    weight: float                 # внесок у ризик, 0..1
    mitre: tuple[str, ...]
    check: Callable[[pd.DataFrame, pd.DataFrame], pd.Series]
    # check(f, base): f — ознаки дня, base — звичні (медіанні) значення працівника


RULES: list[Rule] = [
    Rule("R1", "Платіж створено і підтверджено однією особою", 0.90, ("T1657", "T1565"),
         lambda f, b: f["n_self_approved"] >= 1),
    Rule("R2", "Платіж із щойно розблокованого неактивного рахунку", 0.85, ("T1657",),
         lambda f, b: f["n_dormant_then_pay"] >= 1),
    Rule("R3", "Серія платежів трохи нижче порога фінмоніторингу", 0.70, ("T1657",),
         lambda f, b: f["n_near_threshold"] >= 3),
    Rule("R4", "Серія невдалих входів і вхід з нової робочої станції", 0.80, ("T1110", "T1078"),
         lambda f, b: (f["n_failed_logins"] >= 5) & (f["n_new_hosts"] >= 1)),
    Rule("R5", "Платежі вночі", 0.60, ("T1078",),
         lambda f, b: (f["n_night_payments"] >= 1) & (f["role"] != "it_admin")),
    Rule("R6", "Масове вивантаження звітів", 0.70, ("T1213", "T1567"),
         lambda f, b: (f["export_records"] >= 5000)
                      & (f["export_records"] >= 10 * (b["export_records"] + 1))),
    Rule("R7", "Масове скидання паролів", 0.50, ("T1098",),
         lambda f, b: (f["n_password_resets"] >= 6)
                      & (f["n_password_resets"] > 3 * (b["n_password_resets"] + 1))),
    Rule("R8", "Масова вибірка даних напряму з БД", 0.70, ("T1213", "T1005"),
         lambda f, b: (f["db_records"] >= 20000)
                      & (f["db_records"] >= 10 * (b["db_records"] + 1))),
]
RULES_BY_ID = {r.id: r for r in RULES}


def apply_rules(f: pd.DataFrame, base: pd.DataFrame) -> tuple[np.ndarray, list[list[str]]]:
    """Повертає оцінку правил (noisy-OR ваг) і перелік правил, що спрацювали."""
    keep = np.ones(len(f))
    fired: list[list[str]] = [[] for _ in range(len(f))]
    for r in RULES:
        hit = r.check(f, base).to_numpy(dtype=bool)
        keep[hit] *= 1.0 - r.weight
        for i in np.flatnonzero(hit):
            fired[i].append(r.id)
    return 1.0 - keep, fired
