"""Генератор синтетичного журналу дій працівників банку.

Імітує події, які АБС / ДБО / Active Directory віддають у SIEM: входи,
перегляди карток клієнтів, платежі, підтвердження, вивантаження звітів,
адміністративні дії. У тестовий період додаються сценарії зловмисних дій
з розміткою (labels.csv), якої модель не бачить.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

from .config import Config

# Середня кількість дій за робочий день для кожної ролі.
ROLES: dict[str, dict] = {
    "teller": dict(count=24, weekend=0.03,
                   rates={"client_view": 35, "account_view": 22, "payment_create": 14}),
    "credit_officer": dict(count=12, weekend=0.01,
                           rates={"client_view": 18, "account_view": 10, "report_export": 1.2}),
    "back_office": dict(count=10, weekend=0.02,
                        rates={"payment_approve": 45, "payment_create": 2, "account_view": 12,
                               "report_export": 0.8, "dormant_unlock": 0.05}),
    "manager": dict(count=4, weekend=0.02,
                    rates={"client_view": 8, "payment_approve": 6, "report_export": 1.5,
                           "limit_change": 0.4}),
    "compliance": dict(count=4, weekend=0.01,
                       rates={"client_view": 30, "account_view": 20, "report_export": 3}),
    "it_admin": dict(count=6, weekend=0.10,
                     rates={"db_query": 25, "config_change": 1.0, "password_reset": 1.5}),
}

EXPORT_MEDIAN = {"credit_officer": 80, "back_office": 200, "manager": 300, "compliance": 1500}
DB_TABLES = ["sys_log", "jobs", "sessions", "params", "audit", "users"]
SENSITIVE_TABLES = ["clients", "cards", "accounts"]
N_BRANCHES = 4
CLIENTS_PER_BRANCH = 600

# Сценарії зловмисних дій: (назва, ролі-кандидати, тривалість у днях, у робочий час?)
SCENARIOS = [
    ("data_snooping", ["teller", "credit_officer"], (1, 2), True),
    ("slow_snooping", ["teller", "credit_officer"], (5, 5), True),
    ("off_hours", ["teller", "back_office"], (2, 2), False),
    ("mass_export", ["credit_officer", "manager"], (1, 2), True),
    ("structuring", ["teller"], (3, 3), True),
    ("self_approval", ["back_office", "manager"], (2, 2), True),
    ("dormant_abuse", ["back_office"], (1, 2), True),
    ("account_takeover", ["teller", "credit_officer", "compliance"], (1, 1), False),
    ("admin_abuse", ["it_admin"], (2, 2), True),
]
INCIDENTS_PER_SCENARIO = 2


@dataclass
class User:
    name: str
    role: str
    dept: str
    branch: int            # 0 = головний офіс
    host: str
    ip: str
    mult: float            # особиста інтенсивність роботи
    shift: float           # зсув початку робочого дня, год
    rates: dict[str, float] = field(default_factory=dict)
    clients: np.ndarray | None = None
    client_p: np.ndarray | None = None


class Generator:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.rng = np.random.default_rng(cfg.seed)
        self.start = datetime.fromisoformat(cfg.start_date)
        self.events: list[dict] = []
        self.labels: set[tuple[str, str, str]] = set()
        self.pay_seq = 0
        self.all_clients = np.array(
            [f"C{b}{i:04d}" for b in range(1, N_BRANCHES + 1) for i in range(CLIENTS_PER_BRANCH)]
        )
        self.users = self._make_users()

    # ------------------------------------------------------------------ users
    def _make_users(self) -> list[User]:
        rng, users, n = self.rng, [], 0
        for role, spec in ROLES.items():
            for i in range(spec["count"]):
                n += 1
                if role in ("teller", "credit_officer", "manager"):
                    branch = i % N_BRANCHES + 1
                    dept = f"branch-{branch:02d}"
                else:
                    branch = 0
                    dept = {"back_office": "hq-ops", "compliance": "hq-compliance",
                            "it_admin": "hq-it"}[role]
                u = User(name=f"u{n:03d}", role=role, dept=dept, branch=branch,
                         host=f"WS-{branch:02d}{n:03d}", ip=f"10.{branch}.0.{n}",
                         mult=float(rng.lognormal(0, 0.25)), shift=float(rng.normal(0, 0.5)))
                u.rates = {a: r * u.mult * float(rng.lognormal(0, 0.2))
                           for a, r in spec["rates"].items()}
                # З якими клієнтами працівник зазвичай має справу
                if branch:
                    pool = self.all_clients[(branch - 1) * CLIENTS_PER_BRANCH: branch * CLIENTS_PER_BRANCH]
                    if role == "credit_officer":
                        pool = rng.choice(pool, 150, replace=False)
                else:
                    pool = self.all_clients
                w = 1.0 / np.arange(1, len(pool) + 1) ** 0.6   # частина клієнтів звертається частіше
                u.clients, u.client_p = rng.permutation(pool), w / w.sum()
                users.append(u)
        return users

    # ---------------------------------------------------------------- helpers
    def _ev(self, ts: datetime, u: User, action: str, *, obj: str = "", account: str = "",
            amount: float = 0.0, records: int = 0, status: str = "ok",
            host: str | None = None, ip: str | None = None) -> None:
        e = {"ts": ts.isoformat(timespec="seconds"), "user": u.name, "role": u.role,
             "dept": u.dept, "host": host or u.host, "src_ip": ip or u.ip,
             "action": action, "status": status}
        if obj:
            e["object"] = obj
        if account:
            e["account"] = account
        if amount:
            e["amount"] = round(float(amount), 2)
        if records:
            e["records"] = int(records)
        self.events.append(e)

    def _at(self, day: datetime, hour: float) -> datetime:
        return day + timedelta(seconds=int(hour * 3600))

    def _times(self, day: datetime, lo: float, hi: float, n: int) -> list[datetime]:
        return [self._at(day, h) for h in np.sort(self.rng.uniform(lo, hi, n))]

    def _client(self, u: User) -> str:
        return str(self.rng.choice(u.clients, p=u.client_p))

    def _foreign_client(self, u: User) -> str:
        """Клієнт, з яким працівник за посадою не працює (інше відділення)."""
        while True:
            c = str(self.rng.choice(self.all_clients))
            if not u.branch or not c.startswith(f"C{u.branch}"):
                return c

    def _payment_id(self) -> str:
        self.pay_seq += 1
        return f"P{self.pay_seq:07d}"

    def _amount(self) -> float:
        return float(min(self.rng.lognormal(np.log(8000), 1.2), 2_500_000))

    @staticmethod
    def _acc(client: str) -> str:
        return "UA26" + client[1:].zfill(10)

    # ------------------------------------------------------------ normal day
    def _month_end(self, day: datetime) -> bool:
        """Останні два робочі дні місяця — пікове навантаження бек-офісу."""
        d, left = day + timedelta(days=1), 0
        while d.month == day.month:
            left += d.weekday() < 5
            d += timedelta(days=1)
        return left < 2

    def _normal_day(self, u: User, day: datetime, pending: list, forced: bool) -> None:
        rng, spec = self.rng, ROLES[u.role]
        weekend = day.weekday() >= 5
        if u.role == "it_admin" and rng.random() < 0.08:        # чергування: нічні роботи
            h0 = rng.uniform(22, 23.5)
            self._ev(self._at(day, h0), u, "login")
            for t in self._times(day, h0 + 0.05, h0 + 2.5, int(rng.integers(2, 7))):
                self._ev(t, u, "db_query", obj=str(rng.choice(DB_TABLES)),
                         records=int(rng.lognormal(np.log(200), 1.0)))
            self._ev(self._at(day, h0 + 2.6), u, "logout")
        if not forced:
            if weekend and rng.random() > spec["weekend"]:
                return
            if not weekend and rng.random() < 0.06:              # відпустка / лікарняний
                return
        factor = float(rng.lognormal(0, 0.15)) * (0.4 if weekend else 1.0)
        if u.role in ("back_office", "manager") and self._month_end(day):
            factor *= 1.6
        lo = 9.0 + u.shift + rng.normal(0, 0.25)
        hi = 18.0 + u.shift + rng.normal(0, 0.4)
        host = ip = None
        if rng.random() < 0.03:                                  # підміняє колегу за чужим ПК
            mates = [m for m in self.users if m.dept == u.dept and m is not u]
            if mates:
                m = mates[int(rng.integers(len(mates)))]
                host, ip = m.host, m.ip
        kw = dict(host=host, ip=ip)
        for _ in range(int(rng.poisson(0.15))):
            self._ev(self._at(day, lo - rng.uniform(0.01, 0.05)), u, "login_failed",
                     status="fail", **kw)
        self._ev(self._at(day, lo), u, "login", **kw)
        for action, rate in u.rates.items():
            if action == "payment_approve":
                continue                                         # після всіх створень
            for t in self._times(day, lo + 0.05, hi - 0.05, int(rng.poisson(rate * factor))):
                if action in ("client_view", "account_view"):
                    self._ev(t, u, action, obj=self._client(u), **kw)
                elif action == "payment_create":
                    pid, c, amt = self._payment_id(), self._client(u), self._amount()
                    self._ev(t, u, action, obj=pid, account=self._acc(c), amount=amt, **kw)
                    pending.append((pid, t, u.name, amt))
                elif action == "report_export":
                    self._ev(t, u, action, obj=f"report_{int(rng.integers(1, 30)):02d}",
                             records=int(rng.lognormal(np.log(EXPORT_MEDIAN[u.role]), 0.7)) + 1, **kw)
                elif action == "db_query":
                    self._ev(t, u, action, obj=str(rng.choice(DB_TABLES)),
                             records=int(rng.lognormal(np.log(200), 1.0)), **kw)
                elif action == "dormant_unlock":
                    self._ev(t, u, action, account=self._acc(self._client(u)), **kw)
                elif action == "limit_change":
                    self._ev(t, u, action, obj=self._client(u), **kw)
                else:                                            # config_change, password_reset
                    self._ev(t, u, action, obj=f"u{int(rng.integers(1, 61)):03d}", **kw)
        self._ev(self._at(day, hi), u, "logout", **kw)

    def _approvals(self, day: datetime, pending: list) -> None:
        rng = self.rng
        for u in self.users:
            rate = u.rates.get("payment_approve")
            if not rate or not pending:
                continue
            mine = [e for e in self.events[self._day_from:] if e["user"] == u.name and e["action"] == "login"]
            if not mine:
                continue
            factor = 1.6 if self._month_end(day) else 1.0
            pool = [p for p in pending if p[2] != u.name]
            k = min(int(rng.poisson(rate * factor)), len(pool))
            for i in rng.choice(len(pool), k, replace=False):
                pid, t, _, amt = pool[int(i)]
                self._ev(t + timedelta(minutes=float(rng.uniform(2, 60))), u,
                         "payment_approve", obj=pid, amount=amt)

    # ---------------------------------------------------------------- attacks
    def _attack(self, u: User, day: datetime, sc: str) -> None:
        rng = self.rng
        lo, hi = 9.5 + u.shift, 17.5 + u.shift
        if sc == "data_snooping":
            for t in self._times(day, lo, hi, int(rng.poisson(250))):
                self._ev(t, u, "client_view", obj=self._foreign_client(u))
        elif sc == "slow_snooping":
            for t in self._times(day, lo, hi, int(rng.poisson(35))):
                self._ev(t, u, "client_view", obj=self._foreign_client(u))
        elif sc == "off_hours":
            h0 = rng.uniform(23.0, 23.6)
            self._ev(self._at(day, h0), u, "login")
            for t in self._times(day, h0 + 0.05, h0 + 2.0, int(rng.integers(10, 21))):
                self._ev(t, u, "account_view", obj=self._client(u))
            for t in self._times(day, h0 + 0.3, h0 + 2.0, int(rng.integers(2, 5))):
                self._ev(t, u, "payment_create", obj=self._payment_id(),
                         account=self._acc(self._client(u)), amount=rng.uniform(40_000, 180_000))
            self._ev(self._at(day, h0 + 2.1), u, "logout")
        elif sc == "mass_export":
            for t in self._times(day, lo, hi, int(rng.integers(3, 7))):
                self._ev(t, u, "report_export", obj="clients_full",
                         records=int(rng.uniform(8_000, 60_000)))
        elif sc == "structuring":
            c = self._client(u)
            for t in self._times(day, lo, hi, int(rng.integers(5, 10))):
                self._ev(t, u, "payment_create", obj=self._payment_id(), account=self._acc(c),
                         amount=rng.uniform(0.93, 0.998) * self.cfg.fm_threshold)
        elif sc == "self_approval":
            for t in self._times(day, lo, hi, int(rng.integers(2, 5))):
                pid, amt = self._payment_id(), rng.uniform(50_000, 300_000)
                self._ev(t, u, "payment_create", obj=pid, account=self._acc(self._client(u)), amount=amt)
                self._ev(t + timedelta(minutes=float(rng.uniform(1, 5))), u, "payment_approve",
                         obj=pid, amount=amt)
        elif sc == "dormant_abuse":
            for t in self._times(day, lo, hi, int(rng.integers(1, 4))):
                acc = self._acc(self._foreign_client(u))
                self._ev(t, u, "dormant_unlock", account=acc)
                self._ev(t + timedelta(minutes=float(rng.uniform(2, 20))), u, "payment_create",
                         obj=self._payment_id(), account=acc, amount=rng.uniform(20_000, 150_000))
        elif sc == "account_takeover":
            h0 = rng.uniform(19.0, 21.0)
            host, ip = f"WS-EXT{int(rng.integers(100, 999))}", f"10.99.{int(rng.integers(1, 250))}.{int(rng.integers(1, 250))}"
            kw = dict(host=host, ip=ip)
            for i in range(int(rng.integers(6, 16))):
                self._ev(self._at(day, h0 + i * 0.004), u, "login_failed", status="fail", **kw)
            self._ev(self._at(day, h0 + 0.1), u, "login", **kw)
            for t in self._times(day, h0 + 0.12, h0 + 1.5, int(rng.integers(30, 81))):
                self._ev(t, u, "account_view", obj=str(rng.choice(self.all_clients)), **kw)
            for t in self._times(day, h0 + 0.5, h0 + 1.5, int(rng.integers(1, 4))):
                self._ev(t, u, "payment_create", obj=self._payment_id(),
                         account=self._acc(str(rng.choice(self.all_clients))),
                         amount=rng.uniform(60_000, 350_000), **kw)
            self._ev(self._at(day, h0 + 1.55), u, "logout", **kw)
        elif sc == "admin_abuse":
            for t in self._times(day, lo, hi, int(rng.integers(3, 9))):
                self._ev(t, u, "db_query", obj=str(rng.choice(SENSITIVE_TABLES)),
                         records=int(rng.uniform(20_000, 200_000)))
            for t in self._times(day, lo, hi, int(rng.integers(6, 13))):
                self._ev(t, u, "password_reset", obj=f"u{int(rng.integers(1, 61)):03d}")
            for t in self._times(day, lo, hi, 2):
                self._ev(t, u, "limit_change", obj=str(rng.choice(self.all_clients)))
        self.labels.add((u.name, day.date().isoformat(), sc))
        if sc == "off_hours":   # нічна сесія переходить на наступну добу
            self.labels.add((u.name, (day + timedelta(days=1)).date().isoformat(), sc))

    def _plan_attacks(self) -> dict[tuple[str, int], str]:
        rng, cfg = self.rng, self.cfg
        test = list(range(cfg.train_days, cfg.n_days))
        biz = [d for d in test if (self.start + timedelta(days=d)).weekday() < 5]
        used: set[str] = set()
        plan: dict[tuple[str, int], str] = {}
        for sc, roles, (dmin, dmax), _ in SCENARIOS:
            for _ in range(INCIDENTS_PER_SCENARIO):
                cands = [u for u in self.users if u.role in roles and u.name not in used]
                u = cands[int(rng.integers(len(cands)))]
                used.add(u.name)
                n = int(rng.integers(dmin, dmax + 1))
                i0 = int(rng.integers(0, len(biz) - n + 1))
                for d in biz[i0:i0 + n]:
                    plan[(u.name, d)] = sc
        return plan

    # -------------------------------------------------------------------- run
    def run(self) -> None:
        plan = self._plan_attacks()
        in_hours = {s[0] for s in SCENARIOS if s[3]}
        for d in range(self.cfg.n_days):
            day = self.start + timedelta(days=d)
            self._day_from, pending = len(self.events), []
            for u in self.users:
                sc = plan.get((u.name, d))
                self._normal_day(u, day, pending, forced=sc in in_hours)
            self._approvals(day, pending)
            for u in self.users:
                sc = plan.get((u.name, d))
                if sc:
                    self._attack(u, day, sc)
        self.events.sort(key=lambda e: e["ts"])

    def save(self, out_dir: str | Path) -> dict[str, int]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        split = (self.start + timedelta(days=self.cfg.train_days)).isoformat(timespec="seconds")
        counts = {"train": 0, "test": 0}
        with open(out / "train_events.jsonl", "w", encoding="utf-8") as ftr, \
                open(out / "test_events.jsonl", "w", encoding="utf-8") as fte:
            for e in self.events:
                part = "train" if e["ts"] < split else "test"
                (ftr if part == "train" else fte).write(json.dumps(e, ensure_ascii=False) + "\n")
                counts[part] += 1
        with open(out / "labels.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["user", "date", "scenario"])
            w.writerows(sorted(self.labels))
        counts["malicious_user_days"] = len(self.labels)
        return counts


def generate(cfg: Config, out_dir: str | Path) -> dict[str, int]:
    g = Generator(cfg)
    g.run()
    return g.save(out_dir)
