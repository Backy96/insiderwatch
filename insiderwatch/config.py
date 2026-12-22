"""Єдине місце для всіх параметрів модуля."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Config:
    # --- синтетичні дані ---
    seed: int = 42
    start_date: str = "2026-06-01"   # понеділок
    n_days: int = 90                 # загальна тривалість журналу
    train_days: int = 60             # перші N днів — «чистий» період для навчання

    # --- доменні константи ---
    fm_threshold: float = 400_000.0  # поріг фінансового моніторингу, грн
    near_threshold_from: float = 0.90  # «трохи нижче порога» = [0.9*T, T)
    work_start: int = 7              # робочий час: [work_start, work_end)
    work_end: int = 20
    night_start: int = 23            # ніч: [night_start, night_end)
    night_end: int = 5

    # --- модель ---
    warmup_days: int = 5             # перші дні користувача: нові хости не рахуються
    min_user_days: int = 10          # менше днів історії -> беремо профіль ролі
    if_trees: int = 200
    w_stat: float = 0.8              # вага статистичного профілю в noisy-OR
    w_if: float = 0.6                # вага Isolation Forest у noisy-OR
    w_trend: float = 0.8             # вага детектора тренду в noisy-OR
    trend_window: int = 5            # ковзне вікно, робочих днів працівника
    trend_min_days: int = 3          # менше днів у вікні -> тренд не оцінюється
    fp_budget: float = 0.01          # допустима частка тривог на навчальному періоді

    # --- рівні критичності (ризик 0..100) ---
    sev_high: float = 60.0
    sev_critical: float = 80.0
