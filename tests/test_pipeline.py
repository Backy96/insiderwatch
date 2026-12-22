"""Тести: ознаки на ручних подіях і наскрізний прогін на малому наборі."""
import json

import pandas as pd
import pytest

from insiderwatch.alerts import build_alerts
from insiderwatch.config import Config
from insiderwatch.evaluate import evaluate
from insiderwatch.features import EVENT_COLUMNS, build_features, load_events
from insiderwatch.generator import generate
from insiderwatch.model import InsiderWatchModel


def _events(rows):
    df = pd.DataFrame(rows)
    for c in EVENT_COLUMNS:
        if c not in df.columns:
            df[c] = None
    df["ts"] = pd.to_datetime(df["ts"])
    df["amount"] = pd.to_numeric(df["amount"]).fillna(0.0)
    df["records"] = pd.to_numeric(df["records"]).fillna(0).astype(int)
    return df[EVENT_COLUMNS]


def _row(ts, action, **kw):
    return {"ts": ts, "user": "u1", "role": "teller", "dept": "b1", "host": "WS1",
            "src_ip": "10.0.0.1", "action": action, "status": "ok", **kw}


def test_features_detect_fraud_patterns():
    ev = _events([
        _row("2026-06-01T09:00:00", "login"),
        _row("2026-06-01T10:00:00", "payment_create", object="P1", account="A1", amount=399_000),
        _row("2026-06-01T10:05:00", "payment_approve", object="P1", amount=399_000),
        _row("2026-06-01T11:00:00", "dormant_unlock", account="A2"),
        _row("2026-06-01T11:10:00", "payment_create", object="P2", account="A2", amount=1000),
        _row("2026-06-01T23:30:00", "payment_create", object="P3", account="A3", amount=400_000),
    ])
    f, hosts, days = build_features(ev, Config())
    r = f.iloc[0]
    assert len(f) == 1 and r["n_payments"] == 3
    assert r["n_self_approved"] == 1          # P1 створив і підтвердив u1
    assert r["n_dormant_then_pay"] == 1       # A2 розблоковано і використано
    assert r["n_near_threshold"] == 1         # 399 000 — так, 400 000 — уже ні
    assert r["n_night_payments"] == 1 and r["off_hours_events"] == 1
    assert hosts == {"u1": {"WS1"}} and days == {"u1": 1}


def test_new_host_counted_only_after_warmup():
    cfg = Config(warmup_days=2)
    rows = [_row(f"2026-06-0{d}T09:00:00", "login") for d in (1, 2, 3)]
    rows.append(_row("2026-06-04T09:00:00", "login", host="WS-OTHER"))
    f, _, _ = build_features(_events(rows), cfg)
    assert f["n_new_hosts"].tolist() == [0, 0, 0, 1]


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    cfg = Config(seed=7, n_days=42, train_days=28)
    generate(cfg, d)
    feats, hosts, days = build_features(load_events(d / "train_events.jsonl"), cfg)
    model = InsiderWatchModel(cfg).fit(feats)
    test, _, _ = build_features(load_events(d / "test_events.jsonl"), cfg, hosts, days)
    scores = model.score(test)
    return model, scores, pd.read_csv(d / "labels.csv")


def test_end_to_end_quality(pipeline):
    model, scores, labels = pipeline
    res = evaluate(scores, labels, model)
    combined = res["detectors"]["Комбінована модель"]
    assert combined["roc_auc"] > 0.85
    assert combined["fpr"] < 0.05
    for sc in ("self_approval", "structuring", "dormant_abuse", "account_takeover"):
        m = res["scenarios"][sc]
        assert m["incidents_detected"] == m["incidents"], sc


def test_alerts_are_valid_wazuh_json(pipeline):
    model, scores, _ = pipeline
    alerts = build_alerts(scores, model)
    assert alerts
    for a in alerts:
        a = json.loads(json.dumps(a, ensure_ascii=False))
        assert a["integration"] == "insiderwatch"
        u = a["insiderwatch"]
        assert u["severity"] in {"medium", "high", "critical"}
        assert 0 <= u["risk_score"] <= 100
        assert all(not isinstance(v, (list, dict)) for v in u.values())  # лише плоскі поля


def test_trend_accumulates_weak_persistent_deviation():
    """Відхилення 2σ щодня саме по собі не тривога, але за 5 днів дає z ≈ 4.5."""
    import numpy as np

    model = InsiderWatchModel(Config())
    f = pd.DataFrame({"user": ["u1"] * 6, "date": [f"2026-06-0{d}" for d in range(1, 7)]})
    zs = np.zeros((6, 2))
    zs[:, 0] = 2.0          # стабільне слабке відхилення
    zs[5, 1] = 3.0          # одноденний сплеск
    zt, recent = model._trend(f, zs, {})
    assert zt[1, 0] == 0.0                              # замало днів у вікні
    assert zt[4, 0] == pytest.approx(2.0 * 5 ** 0.5)    # накопичилось
    assert zt[5, 1] < 1.5                               # сплеск не дає тренду
    assert len(recent["u1"]) == model.cfg.trend_window - 1
