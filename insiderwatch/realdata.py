"""Режим «Реальні дані»: сховище подій, імпорт із файлів і з SIEM (Wazuh або Elastic), поділ на періоди."""
from __future__ import annotations

import csv
import json
import shutil
from datetime import date, timedelta
from pathlib import Path
from typing import Callable, Iterable

from .adapters import normalize, read_json_lines
from .pipeline import Paths

Log = Callable[[str], None]
SUFFIXES = (".json", ".jsonl", ".ndjson", ".gz")


class RealStore:
    """Нормалізовані події, накопичені з усіх джерел, у теці <робоча тека>/store."""

    def __init__(self, paths: Paths):
        self.paths = paths
        self.root = paths.base / "store"
        self.events = self.root / "events.jsonl"
        self.registry = self.root / "imported.json"       # які файли вже імпортовано
        self.state = self.root / "state.json"             # позиція в індексі кожної SIEM
        self.directory = self.root / "employees.csv"

    # ------------------------------------------------------------- службове
    def _read_json(self, path: Path, default):
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default

    @staticmethod
    def _key(e: dict) -> tuple:
        return (e["ts"], e["user"], e["action"], e.get("object", ""), e.get("host", ""))

    def _known(self) -> set:
        return {self._key(e) for e in read_json_lines(self.events)} if self.events.exists() else set()

    def add(self, docs: Iterable[dict], known: set | None = None) -> tuple[int, int, int]:
        """Додає записи. Повертає (додано, пропущено як дублікати, не розпізнано).

        known — ключі подій, які вже є у сховищі; передається, коли імпортується
        багато файлів поспіль, щоб не перечитувати сховище для кожного.
        """
        self.root.mkdir(parents=True, exist_ok=True)
        known = self._known() if known is None else known
        added = dup = unknown = 0
        with open(self.events, "a", encoding="utf-8") as f:
            for doc in docs:
                e = normalize(doc)
                if e is None:
                    unknown += 1
                    continue
                k = self._key(e)
                if k in known:
                    dup += 1
                    continue
                known.add(k)
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
                added += 1
        return added, dup, unknown

    # --------------------------------------------------------------- джерела
    def import_path(self, src: Path, log: Log) -> int:
        """Імпортує файл або всі файли журналів із теки (разом із вкладеними)."""
        src = Path(src)
        files = [src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file() and p.suffix in SUFFIXES)
        if not files:
            raise FileNotFoundError(f"У {src} немає файлів .json, .jsonl, .ndjson або .gz")
        done = self._read_json(self.registry, {})
        total, known, verbose = 0, None, len(files) <= 10
        fresh = dups = skipped = 0
        for i, path in enumerate(files, 1):
            sig = f"{path.stat().st_size}:{int(path.stat().st_mtime)}"
            if done.get(str(path)) == sig:
                continue                                   # цей файл уже імпортовано і він не змінився
            if known is None:
                known = self._known()
            added, dup, unknown = self.add(read_json_lines(path), known)
            done[str(path)] = sig
            total, fresh, dups, skipped = total + added, fresh + 1, dups + dup, skipped + unknown
            if verbose:
                log(f"{path.name}: додано {added}, дублікатів {dup}, не стосується працівників {unknown}")
            elif i % 20 == 0:
                log(f"Оброблено файлів: {i} з {len(files)}…")
        if fresh and not verbose:
            log(f"Файлів: {fresh}, дублікатів {dups}, записів не про дії працівників {skipped}.")
        self.registry.write_text(json.dumps(done, ensure_ascii=False), encoding="utf-8")
        log(f"Імпорт завершено: нових подій {total}." if total else "Нових подій немає: усі файли вже імпортовано.")
        return total

    def pull(self, siem: str, fetch: Callable[[str | None], Iterable[dict]],
             doc_time: Callable[[dict], str | None], log: Log, title: str = "") -> int:
        """Забирає з SIEM події, новіші за останню отриману з цієї SIEM."""
        state = self._read_json(self.state, {})
        key = f"{siem}_since"
        since = last = state.get(key)

        def stream():
            nonlocal last
            for doc in fetch(since):
                ts = doc_time(doc)
                if ts and (last is None or ts > last):
                    last = ts
                yield doc

        added, dup, unknown = self.add(stream())
        if last:
            self.root.mkdir(parents=True, exist_ok=True)
            state[key] = last
            self.state.write_text(json.dumps(state), encoding="utf-8")
        log(f"{title or siem}: додано {added}, дублікатів {dup}, не стосується працівників {unknown}.")
        return added

    def pull_wazuh(self, fetch: Callable[[str | None], Iterable[dict]], log: Log) -> int:
        """Сумісність зі старим викликом."""
        return self.pull("wazuh", fetch, lambda d: d.get("timestamp"), log, "Wazuh")

    def set_directory(self, src: Path, log: Log) -> int:
        """Копіює довідник працівників (user, role, dept) у сховище."""
        people = self._load_directory(Path(src))
        self.root.mkdir(parents=True, exist_ok=True)
        if Path(src).resolve() != self.directory.resolve():
            shutil.copyfile(src, self.directory)
        log(f"Довідник працівників: {len(people)} записів.")
        return len(people)

    @staticmethod
    def _load_directory(path: Path) -> dict[str, tuple[str, str]]:
        if not path.exists():
            return {}
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        if rows and not {"user", "role"} <= set(rows[0]):
            raise ValueError("У довіднику мають бути стовпці user, role і (необов'язково) dept")
        return {r["user"].strip().lower(): (r["role"].strip(), (r.get("dept") or "").strip()) for r in rows}

    # ------------------------------------------------------------ підсумки
    def stats(self) -> dict:
        if not self.events.exists():
            return {"events": 0}
        n, users, first, last = 0, set(), "9999", "0000"
        for e in read_json_lines(self.events):
            n += 1
            users.add(e["user"])
            first, last = min(first, e["ts"]), max(last, e["ts"])
        if not n:
            return {"events": 0}
        days = (date.fromisoformat(last[:10]) - date.fromisoformat(first[:10])).days + 1
        return {"events": n, "users": len(users), "first": first[:10], "last": last[:10], "days": days}

    def split(self, train_days: int, log: Log) -> dict:
        """Ділить сховище на навчальний період (перші train_days діб) і період аналізу.

        Ролі та підрозділи беруться з довідника; працівники, яких у ньому немає,
        потрапляють у групу «unknown».
        """
        events = sorted(read_json_lines(self.events), key=lambda e: e["ts"]) if self.events.exists() else []
        if not events:
            raise ValueError("Сховище порожнє: спершу імпортуйте події.")
        people = self._load_directory(self.directory)
        border = (date.fromisoformat(events[0]["ts"][:10]) + timedelta(days=train_days)).isoformat()
        self.paths.data.mkdir(parents=True, exist_ok=True)
        counts, unknown = {"train": 0, "test": 0}, set()
        with open(self.paths.train_events, "w", encoding="utf-8") as ftr, \
                open(self.paths.test_events, "w", encoding="utf-8") as fte:
            for e in events:
                role, dept = people.get(e["user"], (e.get("role") or "", e.get("dept") or ""))
                if not role:
                    role = "unknown"
                    unknown.add(e["user"])
                e["role"], e["dept"] = role, dept
                part = "train" if e["ts"] < border else "test"
                (ftr if part == "train" else fte).write(json.dumps(e, ensure_ascii=False) + "\n")
                counts[part] += 1
        if not counts["test"]:
            raise ValueError(f"Після {train_days} діб навчання не лишилося подій для аналізу: "
                             f"зменште навчальний період або імпортуйте новіші події.")
        log(f"Навчання: до {border} ({counts['train']} подій). Аналіз: від {border} ({counts['test']} подій).")
        if unknown:
            log(f"Увага: {len(unknown)} працівників немає в довіднику, вони в групі «unknown».")
        return {**counts, "border": border, "unknown_users": len(unknown)}
