"""Поведінкова модель: особистий профіль + порівняння з колегами + правила.

Три незалежні детектори дають оцінки 0..1, які об'єднуються у єдиний ризик 0..100:

1. Статистичний профіль — наскільки день відрізняється від звичної поведінки
   САМЕ ЦЬОГО працівника (робастні z-оцінки: медіана та MAD).
2. Isolation Forest — наскільки день нетиповий для працівників ТІЄЇ Ж ролі.
3. Правила — відомі схеми зловживань (rules.py).
4. Тренд — слабкі, але стійкі відхилення кілька днів поспіль (ковзне вікно).
   Ловить «повільні» сценарії, які в межах одного дня губляться в шумі.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .config import Config
from .features import FEATURES, FEATURE_UA
from .rules import RULES_BY_ID, apply_rules
from .security import sign_file, verify_file

# Ознаки з «важким хвостом» — рахуємо в логарифмічній шкалі.
LOG = {"n_events", "n_client_views", "n_distinct_clients", "view_op_ratio", "n_payments",
       "sum_amount", "max_amount", "n_approvals", "n_exports", "export_records",
       "n_db_queries", "db_records", "off_hours_events"}
# Мінімальний масштаб відхилення, щоб MAD = 0 не давав нескінченних z-оцінок.
FLOOR = {f: (0.25 if f in LOG else 1.0) for f in FEATURES}
# Якщо дія для працівника зазвичай відсутня (медіана 0), одна поява ще не аномалія:
# беремо ширший масштаб, і z росте лише з обсягом.
ZERO_FLOOR = 1.0
# Рідкісну, але звичну для колег поведінку (робота у вихідний, нічне чергування)
# не вважаємо сильним відхиленням: масштаб не менший за третину відстані до
# 99-го перцентиля ролі.
TAIL_Q, TAIL_DIV = 0.99, 3.0
# Для часу першої дії підозрілим є раніший час, для решти ознак — більше значення.
SIGN = {f: 1.0 for f in FEATURES}
SIGN["first_hour"] = -1.0

Z_CLIP, Z_FREE, Z_TAU, TOP_K = 12.0, 2.0, 4.0, 3
# Тренд: денні z-оцінки обрізаються до ±TREND_CLIP, щоб одноденний сплеск не
# «світився» у вікні ще кілька днів; далі середнє за вікно * sqrt(n).
TREND_CLIP, TREND_FREE, TREND_TAU, TREND_TOP, TREND_Q = 3.0, 3.0, 2.0, 2, 0.995
COMPONENTS = ["risk", "risk_base", "s_stat", "s_if", "s_trend", "s_rule"]


def _transform(f: pd.DataFrame) -> pd.DataFrame:
    x = f[FEATURES].astype(float).copy()
    for c in LOG:
        x[c] = np.log1p(x[c])
    return x


def _mad(x: pd.DataFrame) -> pd.Series:
    return (x - x.median()).abs().median() * 1.4826


def _fmt(name: str, v: float) -> str:
    """Значення ознаки для пояснення: час як ГГ:ХХ, великі числа з розрядами."""
    if name in ("first_hour", "last_hour"):
        m = int(round(float(v) * 60))
        return f"{m // 60:02d}:{m % 60:02d}"
    v = float(v)
    if abs(v) >= 1000:
        return f"{v:,.0f}".replace(",", " ")
    return f"{v:.0f}" if v == int(v) else f"{v:.1f}"


class InsiderWatchModel:
    def __init__(self, cfg: Config | None = None):
        self.cfg = cfg or Config()
        self.user_med: dict[str, pd.Series] = {}
        self.user_scale: dict[str, pd.Series] = {}
        self.role_med: dict[str, pd.Series] = {}
        self.role_scale: dict[str, pd.Series] = {}
        self.forests: dict[str, IsolationForest] = {}
        self.if_norm: dict[str, tuple[float, float]] = {}
        self.thresholds: dict[str, float] = {}
        self.trend_scale: dict[str, np.ndarray] = {}    # нормування тренду за роллю та ознакою
        self.recent: dict[str, list[np.ndarray]] = {}   # останні дні кожного працівника для тренду
        self.known_hosts: dict[str, set[str]] = {}
        self.days_seen: dict[str, int] = {}

    # ------------------------------------------------------------------- fit
    def fit(self, f: pd.DataFrame) -> "InsiderWatchModel":
        f = f.reset_index(drop=True)
        cfg, x = self.cfg, _transform(f)
        floor, sign = pd.Series(FLOOR)[FEATURES], pd.Series(SIGN)[FEATURES]
        is_log = pd.Series({c: c in LOG for c in FEATURES})

        def scale_for(med: pd.Series, mad: pd.Series, role_mad: pd.Series, tail: pd.Series) -> pd.Series:
            fl = floor.where(~(is_log & (med == 0)), ZERO_FLOOR)
            spread = ((tail - med * sign) / TAIL_DIV).clip(lower=0.0)
            return pd.concat([mad, 0.5 * role_mad, fl, spread], axis=1).max(axis=1)

        for role, idx in f.groupby("role").groups.items():
            xr = x.loc[idx]
            role_mad, tail = _mad(xr), (xr * sign).quantile(TAIL_Q)
            self.role_med[role] = xr.median()
            self.role_scale[role] = scale_for(self.role_med[role], role_mad, role_mad, tail)
            forest = IsolationForest(n_estimators=cfg.if_trees, random_state=cfg.seed, n_jobs=1)
            forest.fit(xr.to_numpy())
            raw = -forest.score_samples(xr.to_numpy())
            q50, q99 = np.quantile(raw, [0.5, 0.99])
            self.forests[role], self.if_norm[role] = forest, (float(q50), float(max(q99 - q50, 1e-6)))
            for user, uidx in f.loc[idx].groupby("user").groups.items():
                if len(uidx) < cfg.min_user_days:
                    continue                      # замало історії — працюватиме профіль ролі
                xu = x.loc[uidx]
                self.user_med[user] = xu.median()
                self.user_scale[user] = scale_for(self.user_med[user], _mad(xu), role_mad, tail)
        # Пороги тривоги калібруються без розмітки: за бюджетом хибних тривог
        # на навчальному періоді.
        # Прохід 1: поріг для моделі без тренду. Прохід 2: тренд, у вікно якого
        # не потрапляють дні, на які тривогу вже піднято (щоб інцидент не «тягнувся»).
        s, _ = self._score(f, {}, explain=False)
        self.thresholds["risk_base"] = float(np.quantile(s["risk_base"], 1.0 - cfg.fp_budget))
        self.trend_scale = {}
        s, self.recent = self._score(f, {}, explain=False)
        for c in COMPONENTS:
            self.thresholds[c] = float(np.quantile(s[c], 1.0 - cfg.fp_budget))
        self.thresholds["s_rule"] = 0.0       # будь-яке правило — вже тривога
        return self

    # ----------------------------------------------------------------- score
    def _baseline(self, f: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
        med, scale = [], []
        for user, role in zip(f["user"], f["role"]):
            if user in self.user_med:
                med.append(self.user_med[user]); scale.append(self.user_scale[user])
            elif role in self.role_med:
                med.append(self.role_med[role]); scale.append(self.role_scale[role])
            else:
                raise ValueError(f"Невідома роль '{role}': модель на ній не навчалась")
        return (pd.DataFrame(med, index=f.index)[FEATURES],
                pd.DataFrame(scale, index=f.index)[FEATURES])

    def score(self, f: pd.DataFrame) -> pd.DataFrame:
        """Оцінює кожен рядок (працівник, день). Повертає таблицю з ризиком і поясненнями.

        Дані вважаються продовженням навчального періоду: тренд спирається на
        останні дні працівника, збережені в моделі.
        """
        return self._score(f, self.recent)[0]

    def _trend(self, f: pd.DataFrame, zs: np.ndarray, recent: dict[str, list[np.ndarray]]
               ) -> tuple[np.ndarray, dict[str, list[np.ndarray]]]:
        """z-оцінка середнього відхилення за ковзне вікно для кожної ознаки."""
        w, need = self.cfg.trend_window, self.cfg.trend_min_days
        zt = np.zeros_like(zs)
        new_recent = {u: list(v) for u, v in recent.items()}
        for user, idx in f.groupby("user").groups.items():
            idx = sorted(idx, key=lambda i: f.at[i, "date"])
            buf = new_recent.get(user, [])[-(w - 1):] if w > 1 else []
            for i in idx:
                buf.append(zs[i])
                buf = buf[-w:]
                if len(buf) >= need:
                    zt[i] = np.mean(buf, axis=0) * np.sqrt(len(buf))
            new_recent[user] = buf[-(w - 1):] if w > 1 else []
        return zt, new_recent

    def _score(self, f: pd.DataFrame, recent: dict[str, list[np.ndarray]], explain: bool = True
               ) -> tuple[pd.DataFrame, dict[str, list[np.ndarray]]]:
        cfg = self.cfg
        f = f.reset_index(drop=True)
        x = _transform(f)
        med, scale = self._baseline(f)

        # 1) статистичний профіль
        zs = ((x - med) / scale * pd.Series(SIGN)).to_numpy()
        z = np.clip(zs, 0.0, Z_CLIP)
        order = np.argsort(-z, axis=1)[:, :TOP_K]
        z_agg = np.take_along_axis(z, order, axis=1).mean(axis=1)
        s_stat = 1.0 - np.exp(-np.maximum(z_agg - Z_FREE, 0.0) / Z_TAU)

        # 2) Isolation Forest у групі колег
        s_if = np.zeros(len(f))
        for role, idx in f.groupby("role").groups.items():
            raw = -self.forests[role].score_samples(x.loc[idx].to_numpy())
            q50, span = self.if_norm[role]
            s_if[idx] = np.clip((raw - q50) / (2.0 * span), 0.0, 1.0)

        # 3) правила (порівнюють із звичними значеннями у вихідній шкалі)
        base = med.copy()
        for c in LOG:
            base[c] = np.expm1(base[c])
        s_rule, fired = apply_rules(f, base)

        # 4) тренд за ковзним вікном
        keep = (1.0 - cfg.w_stat * s_stat) * (1.0 - cfg.w_if * s_if) * (1.0 - s_rule)
        risk_base = 100.0 * (1.0 - keep)
        zc = np.clip(zs, -TREND_CLIP, TREND_CLIP)
        if "risk_base" in self.thresholds:
            zc[risk_base >= self.thresholds["risk_base"]] = 0.0
        zt, new_recent = self._trend(f, zc, recent)
        if not self.trend_scale:
            # Навчання: для «шумних» ознак (важкі хвости, рідкісні події) тренд
            # нормується так, щоб його 99.5-й перцентиль у ролі не перевищував поріг.
            for role, idx in f.groupby("role").groups.items():
                q = np.quantile(zt[idx], TREND_Q, axis=0)
                self.trend_scale[role] = np.maximum(q / TREND_FREE, 1.0)
        for role, idx in f.groupby("role").groups.items():
            zt[idx] /= self.trend_scale[role]
        t_order = np.argsort(-zt, axis=1)[:, :TREND_TOP]
        t_agg = np.take_along_axis(zt, t_order, axis=1).mean(axis=1)
        s_trend = 1.0 - np.exp(-np.maximum(t_agg - TREND_FREE, 0.0) / TREND_TAU)

        out = f[["user", "date", "role", "dept"]].copy()
        out["risk"] = 100.0 * (1.0 - keep * (1.0 - cfg.w_trend * s_trend))
        out["risk_base"] = risk_base                         # без тренду — для порівняння
        out["s_stat"], out["s_if"], out["s_trend"], out["s_rule"] = s_stat, s_if, s_trend, s_rule
        out["rules"] = [",".join(r) for r in fired]
        out["reasons"] = [""] * len(f) if not explain else [
            self._explain(f.iloc[i], base.iloc[i], z[i], order[i], fired[i],
                          zt[i], t_order[i] if s_trend[i] > 0 else [])
            for i in range(len(f))]
        return out, new_recent

    def _explain(self, row: pd.Series, base: pd.Series, z: np.ndarray, top: np.ndarray,
                 fired: list[str], zt: np.ndarray, t_top) -> str:
        parts = [f"{rid}: {RULES_BY_ID[rid].title}" for rid in fired]
        for j in top:
            if z[j] < Z_FREE:
                continue
            name = FEATURES[j]
            parts.append(f"{FEATURE_UA[name]}: {_fmt(name, row[name])} "
                         f"(звично {_fmt(name, base[name])}, z={z[j]:.1f})")
        for j in t_top:
            if zt[j] < TREND_FREE:
                continue
            name = FEATURES[j]
            how = "раніше" if name == "first_hour" else "вище"
            parts.append(f"тренд за {self.cfg.trend_window} дн.: {FEATURE_UA[name]} стабільно {how} "
                         f"звичного {_fmt(name, base[name])} (z={zt[j]:.1f})")
        return "; ".join(parts) or "нетипове для ролі поєднання показників (Isolation Forest)"

    def severity(self, risk: float) -> str:
        if risk < self.thresholds["risk"]:
            return "none"
        if risk >= self.cfg.sev_critical:
            return "critical"
        return "high" if risk >= self.cfg.sev_high else "medium"

    # ------------------------------------------------------------------- i/o
    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        sign_file(path)                      # HMAC-підпис: див. insiderwatch/security.py

    @staticmethod
    def load(path: str | Path) -> "InsiderWatchModel":
        verify_file(path)                    # pickle не відкривається без правильного підпису
        return joblib.load(path)
