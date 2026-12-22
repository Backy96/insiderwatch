"""Оцінка якості на розмічених даних: метрики, порівняння детекторів, сценарії."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from .model import InsiderWatchModel

NAMES = {"risk": "Комбінована модель", "risk_base": "Комбінована без тренду",
         "s_stat": "Лише статистичний профіль", "s_if": "Лише Isolation Forest",
         "s_trend": "Лише тренд (ковзне вікно)", "s_rule": "Лише правила"}


def _prf(y: np.ndarray, pred: np.ndarray) -> dict[str, float]:
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": r,
            "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0}


def evaluate(scores: pd.DataFrame, labels: pd.DataFrame, model: InsiderWatchModel) -> dict:
    df = scores.merge(labels, on=["user", "date"], how="left")
    df["scenario"] = df["scenario"].fillna("")
    y = (df["scenario"] != "").to_numpy(dtype=int)
    res: dict = {"n_user_days": int(len(df)), "n_malicious": int(y.sum()),
                 "n_labels_without_activity": int(len(labels) - y.sum()), "detectors": {}}
    for c, title in NAMES.items():
        s = df[c].to_numpy()
        thr = model.thresholds[c]
        pred = s > thr if thr <= 0 else s >= thr
        m = _prf(y, pred)
        m["roc_auc"] = float(roc_auc_score(y, s))
        m["pr_auc"] = float(average_precision_score(y, s))
        m["threshold"] = model.thresholds[c]
        res["detectors"][title] = m
    # За сценаріями: частка виявлених днів та інцидентів (інцидент = працівник + сценарій).
    alert = df["risk"].to_numpy() >= model.thresholds["risk"]
    df["alert"] = alert
    mal = df[df["scenario"] != ""]
    res["scenarios"] = {
        sc: {"days": int(len(g)), "days_detected": int(g["alert"].sum()),
             "incidents": int(g["user"].nunique()),
             "incidents_detected": int(g.groupby("user")["alert"].any().sum()),
             "median_risk": float(g["risk"].median())}
        for sc, g in mal.groupby("scenario")
    }
    fp = df[(df["scenario"] == "") & df["alert"]].sort_values("risk", ascending=False)
    res["false_positives"] = fp[["user", "date", "role", "risk", "reasons"]].to_dict("records")
    return res


def report_md(res: dict) -> str:
    L = ["# Звіт про якість виявлення", "",
         f"Тестовий період: {res['n_user_days']} пар «працівник × день», "
         f"з них зловмисних — {res['n_malicious']} "
         f"({100 * res['n_malicious'] / res['n_user_days']:.1f}%).", "",
         "## Порівняння детекторів", "",
         "| Детектор | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | TP | FP | FN |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for name, m in res["detectors"].items():
        L.append(f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                 f"{m['fpr']:.4f} | {m['roc_auc']:.3f} | {m['pr_auc']:.3f} | "
                 f"{m['tp']} | {m['fp']} | {m['fn']} |")
    L += ["", "## Комбінована модель за сценаріями", "",
          "| Сценарій | Днів виявлено | Інцидентів виявлено | Медіанний ризик |", "|---|---|---|---|"]
    for sc, m in res["scenarios"].items():
        L.append(f"| {sc} | {m['days_detected']} / {m['days']} | "
                 f"{m['incidents_detected']} / {m['incidents']} | {m['median_risk']:.1f} |")
    L += ["", f"## Хибні тривоги ({len(res['false_positives'])})", ""]
    for r in res["false_positives"]:
        L.append(f"- {r['user']} ({r['role']}), {r['date']}, ризик {r['risk']:.1f}: {r['reasons']}")
    return "\n".join(L) + "\n"


def save_report(res: dict, path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(report_md(res), encoding="utf-8")
