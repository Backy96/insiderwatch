"""Кроки конвеєра як функції — спільні для графічного інтерфейсу та сценаріїв."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

import pandas as pd

from .alerts import build_alerts, write_alerts
from .config import Config
from .evaluate import evaluate, save_report
from .features import build_features, load_events
from .generator import generate
from .model import InsiderWatchModel

Log = Callable[[str], None]


@dataclass
class Paths:
    base: Path

    @property
    def data(self) -> Path: return self.base / "data"
    @property
    def train_events(self) -> Path: return self.data / "train_events.jsonl"
    @property
    def test_events(self) -> Path: return self.data / "test_events.jsonl"
    @property
    def labels(self) -> Path: return self.data / "labels.csv"
    @property
    def model(self) -> Path: return self.base / "models" / "insiderwatch_model.joblib"
    @property
    def alerts(self) -> Path: return self.base / "output" / "alerts.jsonl"
    @property
    def scores(self) -> Path: return self.base / "output" / "scores.csv"
    @property
    def features(self) -> Path: return self.base / "output" / "features.csv"
    @property
    def report(self) -> Path: return self.base / "output" / "report.md"
    @property
    def source(self) -> Path: return self.base / "output" / "source.txt"


GENERATOR_KEYS = ("seed", "start_date", "n_days", "train_days", "fm_threshold")


def step_generate(cfg: Config, p: Paths, log: Log, force: bool = False) -> None:
    """Генерує журнал. Якщо набір із такими самими параметрами вже є, генерація пропускається."""
    meta_path = p.data / "generator.json"
    meta = {k: asdict(cfg)[k] for k in GENERATOR_KEYS}
    files = (p.train_events, p.test_events, p.labels)
    if not force and meta_path.exists() and all(f.exists() for f in files):
        if json.loads(meta_path.read_text(encoding="utf-8")) == meta:
            log(f"Синтетичний журнал із seed {cfg.seed} уже є, повторна генерація не потрібна.")
            return
    log("Генерую синтетичний журнал…")
    c = generate(cfg, p.data)
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    n = lambda v: f"{v:,}".replace(",", " ")
    log(f"Готово: навчальних подій {n(c['train'])}, тестових {n(c['test'])}, "
        f"зловмисних пар «працівник × день» {c['malicious_user_days']}.")


def step_train(cfg: Config, p: Paths, log: Log, events: Path | None = None) -> InsiderWatchModel:
    src = events or p.train_events
    log(f"Навчаю модель на {src.name}…")
    feats, hosts, days = build_features(load_events(src), cfg)
    model = InsiderWatchModel(cfg).fit(feats)
    model.known_hosts, model.days_seen = hosts, days
    model.save(p.model)
    log(f"Готово: {len(feats)} пар «працівник × день», {feats['user'].nunique()} працівників, "
        f"поріг тривоги {model.thresholds['risk']:.1f}.")
    return model


def step_detect(p: Paths, log: Log, events: Path | None = None) -> pd.DataFrame:
    src = events or p.test_events
    log(f"Аналізую {src.name}…")
    model = InsiderWatchModel.load(p.model)
    feats, _, _ = build_features(load_events(src), model.cfg, model.known_hosts, model.days_seen)
    known = feats["role"].isin(set(model.role_med))
    if not known.all():                      # ролі, яких не було в навчальному періоді, оцінити нічим
        log(f"Пропущено {int((~known).sum())} пар «працівник × день»: ролі "
            f"{sorted(set(feats.loc[~known, 'role']))} не траплялися під час навчання.")
        feats = feats[known].reset_index(drop=True)
    scores = model.score(feats)
    alerts = build_alerts(scores, model)
    write_alerts(alerts, p.alerts)
    p.scores.parent.mkdir(parents=True, exist_ok=True)
    scores.to_csv(p.scores, index=False)
    feats.to_csv(p.features, index=False)
    p.source.write_text(str(Path(src).resolve()), encoding="utf-8")
    log(f"Готово: оцінено {len(scores)} пар, алертів {len(alerts)}. Файл алертів для SIEM: {p.alerts}")
    return scores


def step_evaluate(p: Paths, log: Log) -> dict | None:
    """Метрики рахуються лише тоді, коли аналізувався розмічений тестовий набір."""
    if not (p.labels.exists() and p.scores.exists() and p.model.exists()):
        return None
    if p.source.exists() and Path(p.source.read_text(encoding="utf-8")).resolve() != p.test_events.resolve():
        return None
    model = InsiderWatchModel.load(p.model)
    res = evaluate(pd.read_csv(p.scores, keep_default_na=False), pd.read_csv(p.labels), model)
    save_report(res, p.report)
    c = res["detectors"]["Комбінована модель"]
    log(f"Якість: precision {c['precision']:.2f}, recall {c['recall']:.2f}, ROC-AUC {c['roc_auc']:.2f}.")
    return res
