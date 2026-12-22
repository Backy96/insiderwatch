"""Формування алертів у форматі JSON Lines для SIEM.

Один і той самий файл забирають обидві підтримувані SIEM:
  * Wazuh — агент читає його через <localfile> з log_format=json, вбудований
    JSON-декодер розкладає поля (insiderwatch.user, insiderwatch.risk_score, ...), а правила з
    wazuh/local_rules.xml перетворюють їх на алерти;
  * Elastic — Filebeat або Elastic Agent (elastic/filebeat-insiderwatch.yml) пише записи
    в індекс insiderwatch-alerts, а правила виявлення з elastic/insiderwatch_detection_rules.ndjson
    створюють на їх основі алерти Elastic Security.
Значення-масиви свідомо записані рядками: так вони надійно потрапляють у поля
декодера Wazuh і однаково шукаються в Kibana.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from .model import InsiderWatchModel
from .rules import RULES_BY_ID

INTEGRATION = "insiderwatch"


def build_alerts(scores: pd.DataFrame, model: InsiderWatchModel) -> list[dict]:
    alerts = []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for r in scores.itertuples(index=False):
        sev = model.severity(r.risk)
        if sev == "none":
            continue
        rule_ids = [x for x in r.rules.split(",") if x]
        mitre = sorted({t for rid in rule_ids for t in RULES_BY_ID[rid].mitre})
        alerts.append({
            "timestamp": now,
            "integration": INTEGRATION,
            "insiderwatch": {
                "user": r.user, "role": r.role, "dept": r.dept, "date": r.date,
                "risk_score": round(float(r.risk), 1),
                "severity": sev,
                "score_profile": round(float(r.s_stat), 3),
                "score_peers": round(float(r.s_if), 3),
                "score_trend": round(float(r.s_trend), 3),
                "score_rules": round(float(r.s_rule), 3),
                "rules": ",".join(rule_ids) or "none",
                "mitre": ",".join(mitre) or "none",
                "reasons": r.reasons,
            },
        })
    return sorted(alerts, key=lambda a: -a["insiderwatch"]["risk_score"])


def write_alerts(alerts: list[dict], path: str | Path, append: bool = False) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a" if append else "w", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
