"""Адаптери: перетворення записів SIEM на події модуля і назад.

Модуль працює зі своїм плоским форматом (див. features.EVENT_COLUMNS). Тут
описано, які записи SIEM якій дії працівника відповідають. Підтримуються два
формати зберігання:
  * Wazuh — документ із полями `timestamp`, `agent`, `rule`, `decoder`,
    `data` (розібрані поля) та `full_log`;
  * Elastic (Elastic Security / ELK) — документ у схемі ECS: `@timestamp`,
    `event.*`, `user.*`, `host.*`, `source.*`, для Windows ще `winlog.*`.
Формат визначається автоматично для кожного запису.

Підтримувані джерела:
  * журнал безпеки Windows / Active Directory (події 4624, 4625, 4634, 4647, 4724);
  * вхід через SSH/PAM на Linux (групи правил authentication_success / _failed);
  * журнали банківських застосунків (АБС, ДБО) у JSON, де в `data` є `user` і `action`.
"""
from __future__ import annotations

import csv
import gzip
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

ACTIONS = {"login", "login_failed", "logout", "client_view", "account_view", "payment_create",
           "payment_approve", "report_export", "limit_change", "dormant_unlock", "password_reset",
           "db_query", "config_change"}

# Типи входу Windows, які означають роботу людини за комп'ютером:
# 2 — інтерактивний, 7 — розблокування, 10 — віддалений робочий стіл, 11 — кешовані дані.
HUMAN_LOGON_TYPES = {"2", "7", "10", "11"}
WINDOWS_EVENTS = {"4624": "login", "4625": "login_failed", "4634": "logout", "4647": "logout",
                  "4724": "password_reset"}
SYSTEM_ACCOUNTS = {"system", "anonymous logon", "local service", "network service", "-", ""}


def _num(v, cast=float, default=0):
    try:
        return cast(float(v))
    except (TypeError, ValueError):
        return default


def _event(ts: str, user: str, action: str, host: str = "", src_ip: str = "", status: str = "ok",
           obj: str = "", account: str = "", amount=0.0, records=0, role: str = "", dept: str = "") -> dict:
    e = {"ts": str(ts)[:19], "user": str(user).lower(), "role": role, "dept": dept,
         "host": host, "src_ip": src_ip, "action": action, "status": status}
    if obj:
        e["object"] = str(obj)
    if account:
        e["account"] = str(account)
    if _num(amount):
        e["amount"] = round(_num(amount), 2)
    if _num(records, int):
        e["records"] = _num(records, int)
    return e


def detect_format(doc: dict) -> str:
    """'module' — формат модуля, 'wazuh' — документ Wazuh, 'ecs' — документ Elastic (ECS), '' — невідомо."""
    if "ts" in doc and "user" in doc and "action" in doc:
        return "module"
    if "@timestamp" in doc and any(k == "event" or k.startswith(("event.", "ecs", "winlog")) for k in doc):
        return "ecs"
    if "timestamp" in doc and ("agent" in doc or "data" in doc or "rule" in doc):
        return "wazuh"
    return ""


def from_wazuh(doc: dict) -> dict | None:
    """Документ Wazuh -> подія модуля. None, якщо запис не описує дію працівника."""
    data = doc.get("data") or {}
    agent = doc.get("agent") or {}
    ts = doc.get("timestamp", "")
    if not ts or doc.get("integration") == "insiderwatch" or data.get("integration") == "insiderwatch":
        return None                                   # власні алерти модуля не є вхідними подіями

    win = data.get("win") or {}
    if win:
        system, ed = win.get("system") or {}, win.get("eventdata") or {}
        action = WINDOWS_EVENTS.get(str(system.get("eventID", "")))
        if action is None:
            return None
        host = ed.get("workstationName") or agent.get("name") or str(system.get("computer", "")).split(".")[0]
        ip = ed.get("ipAddress") or agent.get("ip") or ""
        if action == "password_reset":                # хто скинув пароль і кому
            user, obj = ed.get("subjectUserName", ""), ed.get("targetUserName", "")
        else:
            user, obj = ed.get("targetUserName", ""), ""
            if action in ("login", "login_failed") and str(ed.get("logonType", "2")) not in HUMAN_LOGON_TYPES:
                return None                           # мережеві та службові входи — шум
        if user.lower() in SYSTEM_ACCOUNTS or user.endswith("$"):
            return None                               # системні та машинні облікові записи
        return _event(ts, user, action, host, "" if ip in ("-", "::1", "127.0.0.1") else ip,
                      "fail" if action == "login_failed" else "ok", obj)

    if data.get("user") and data.get("action") in ACTIONS:   # журнал банківського застосунку
        return _event(ts, data["user"], data["action"],
                      data.get("host") or agent.get("name", ""),
                      data.get("src_ip") or data.get("srcip") or agent.get("ip", ""),
                      data.get("status", "ok"), data.get("object", ""), data.get("account", ""),
                      data.get("amount", 0), data.get("records", 0),
                      data.get("role", ""), data.get("dept", ""))

    groups = set((doc.get("rule") or {}).get("groups") or [])
    user = data.get("dstuser") or data.get("srcuser") or ""
    if user and groups & {"authentication_success", "authentication_failed", "authentication_failures"}:
        ok = "authentication_success" in groups
        return _event(ts, user, "login" if ok else "login_failed", agent.get("name", ""),
                      data.get("srcip", ""), "ok" if ok else "fail")
    return None


# ------------------------------------------------------------------- Elastic
def _get(doc: dict, path: str, default=""):
    """Поле ECS за шляхом 'a.b.c'; працює і з вкладеними об'єктами, і з ключами-з-крапками."""
    if path in doc:
        return doc[path]
    cur = doc
    parts = path.split(".")
    for i, p in enumerate(parts):
        if not isinstance(cur, dict):
            return default
        rest = ".".join(parts[i:])
        if rest in cur:
            return cur[rest]
        if p not in cur:
            return default
        cur = cur[p]
    return cur


def _first(v):
    return v[0] if isinstance(v, list) and v else v


_FRACTION = re.compile(r"(\.\d{1,6})\d*")


def ecs_local_time(ts: str) -> str:
    """@timestamp в UTC (або з будь-яким зсувом) -> місцевий час комп'ютера аналітика.

    Ознаки моделі (година першої дії, нічна активність) рахуються в місцевому
    часі, як і для Wazuh, де менеджер пише час зі своїм зсувом.
    """
    s = _FRACTION.sub(lambda m: m.group(1).ljust(7, "0"), str(ts).strip()).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return str(ts)[:19]
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt.isoformat(timespec="seconds")


def from_ecs(doc: dict) -> dict | None:
    """Документ Elastic у схемі ECS -> подія модуля. None, якщо запис не описує дію працівника."""
    ts = doc.get("@timestamp", "")
    if not ts or doc.get("integration") == "insiderwatch" or "insiderwatch" in doc:
        return None                                   # власні алерти модуля не є вхідними подіями
    ts = ecs_local_time(ts)
    host = str(_get(doc, "host.hostname") or _get(doc, "host.name")).split(".")[0]
    ip = str(_first(_get(doc, "source.ip")) or "")
    outcome = str(_get(doc, "event.outcome")).lower()

    code = str(_get(doc, "event.code") or _get(doc, "winlog.event_id"))
    if code in WINDOWS_EVENTS:                        # журнал безпеки Windows (Winlogbeat / Elastic Agent)
        action = WINDOWS_EVENTS[code]
        ed_obj = _get(doc, "winlog.event_data", {})
        ed_obj = ed_obj if isinstance(ed_obj, dict) else {}

        class _ED:                                    # вкладений об'єкт або плоскі ключі winlog.event_data.X
            @staticmethod
            def get(k, default=""):
                return ed_obj.get(k) or _get(doc, "winlog.event_data." + k) or default
        ed = _ED
        host = ed.get("WorkstationName") or host
        ip = ed.get("IpAddress") or ip
        if action == "password_reset":
            user = ed.get("SubjectUserName") or _get(doc, "user.name")
            obj = ed.get("TargetUserName") or _get(doc, "user.target.name")
        else:
            user, obj = ed.get("TargetUserName") or _get(doc, "user.name"), ""
            if action in ("login", "login_failed") and str(ed.get("LogonType", "2")) not in HUMAN_LOGON_TYPES:
                return None
        user = str(user or "")
        if user.lower() in SYSTEM_ACCOUNTS or user.endswith("$"):
            return None
        return _event(ts, user, action, host, "" if ip in ("-", "::1", "127.0.0.1") else ip,
                      "fail" if action == "login_failed" else "ok", obj)

    action = str(_get(doc, "event.action"))
    user = str(_get(doc, "user.name") or "")
    if user and action in ACTIONS:                    # журнал банківського застосунку (поля bank.*)
        bank = _get(doc, "bank", {}) or {}
        b = (lambda k: bank.get(k, _get(doc, "bank." + k))) if isinstance(bank, dict) else (lambda k: _get(doc, "bank." + k))
        return _event(ts, user, action, host, ip, "fail" if outcome == "failure" else "ok",
                      b("object"), b("account"), b("amount") or 0, b("records") or 0,
                      b("role"), b("dept"))

    cats = _get(doc, "event.category") or []
    cats = set(cats if isinstance(cats, list) else [cats])
    if user and "authentication" in cats and outcome in ("success", "failure"):   # SSH/PAM з Linux
        ok = outcome == "success"
        return _event(ts, user, "login" if ok else "login_failed", host, ip, "ok" if ok else "fail")
    return None


def normalize(doc: dict) -> dict | None:
    """Будь-який підтримуваний запис -> подія модуля."""
    kind = detect_format(doc)
    if kind == "module":
        if doc.get("action") not in ACTIONS:
            return None
        return _event(doc["ts"], doc["user"], doc["action"], doc.get("host", ""), doc.get("src_ip", ""),
                      doc.get("status", "ok"), doc.get("object", ""), doc.get("account", ""),
                      doc.get("amount", 0), doc.get("records", 0), doc.get("role", ""), doc.get("dept", ""))
    if kind == "wazuh":
        return from_wazuh(doc)
    return from_ecs(doc) if kind == "ecs" else None


def read_json_lines(path: Path) -> Iterator[dict]:
    """Читає .json / .jsonl / .gz, один JSON-об'єкт на рядок. Биті рядки пропускає."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


# ------------------------------------------------- зворотний напрям: приклад
def to_wazuh(e: dict, seq: int, tz: str = "+0200") -> dict:
    """Подія модуля -> документ у форматі архіву Wazuh (для тестового набору)."""
    ts = f"{e['ts']}.000{tz}"
    host, ip, action = e.get("host", ""), e.get("src_ip", ""), e["action"]
    if action in ("login", "login_failed", "logout"):
        eid = {"login": "4624", "login_failed": "4625", "logout": "4634"}[action]
        rule = {"login": ("60106", 3, "Windows logon success.", "authentication_success"),
                "login_failed": ("60122", 5, "Logon failure - Unknown user or bad password.", "authentication_failed"),
                "logout": ("60137", 3, "Windows user logoff.", "windows_security")}[action]
        return {"timestamp": ts, "id": f"{1790000000 + seq}.{seq}",
                "agent": {"id": f"{abs(hash(host)) % 900 + 100}", "name": host, "ip": ip},
                "manager": {"name": "wazuh.manager"},
                "rule": {"id": rule[0], "level": rule[1], "description": rule[2],
                         "groups": ["windows", "windows_security", rule[3]]},
                "decoder": {"name": "windows_eventchannel"}, "location": "EventChannel",
                "data": {"win": {"system": {"providerName": "Microsoft-Windows-Security-Auditing",
                                            "eventID": eid, "channel": "Security",
                                            "computer": f"{host}.bank.local"},
                                 "eventdata": {"targetUserName": e["user"], "targetDomainName": "BANK",
                                               "logonType": "2", "ipAddress": ip, "workstationName": host}}}}
    app = "dbo" if action in ("payment_create", "payment_approve") else "abs"
    data = {"app": app, "user": e["user"], "action": action, "status": e.get("status", "ok"),
            "host": host, "src_ip": ip}
    for k in ("object", "account"):
        if e.get(k):
            data[k] = str(e[k])
    for k in ("amount", "records"):
        if e.get(k):
            data[k] = str(e[k])                       # JSON-декодер Wazuh віддає значення рядками
    return {"timestamp": ts, "id": f"{1790000000 + seq}.{seq}",
            "agent": {"id": "001" if app == "abs" else "002", "name": f"{app}-app01",
                      "ip": "10.0.10.5" if app == "abs" else "10.0.10.6"},
            "manager": {"name": "wazuh.manager"}, "decoder": {"name": "json"},
            "location": f"/var/log/{app}/audit.json",
            "full_log": json.dumps(data, ensure_ascii=False), "data": data}


def export_wazuh_sample(event_files: Iterable[Path], out_dir: Path) -> dict:
    """Пише події у вигляді щоденних архівів Wazuh і довідник працівників.

    Результат повторює ротацію справжнього сервера: один стиснений файл на добу
    (ossec-archive-РРРР-ММ-ДД.json.gz). Ролей у журналах немає, як і в реальному AD,
    тому вони виносяться в employees.csv.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    staff: dict[str, tuple[str, str]] = {}
    files: dict[str, gzip.GzipFile] = {}
    n = 0
    try:
        for path in event_files:
            for e in read_json_lines(Path(path)):
                staff.setdefault(e["user"], (e.get("role", ""), e.get("dept", "")))
                day = e["ts"][:10]
                if day not in files:
                    files[day] = gzip.open(out_dir / f"ossec-archive-{day}.json.gz", "wt", encoding="utf-8")
                n += 1
                files[day].write(json.dumps(to_wazuh(e, n), ensure_ascii=False) + "\n")
    finally:
        for f in files.values():
            f.close()
    with open(out_dir / "employees.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["user", "role", "dept"])
        w.writerows((u, r, d) for u, (r, d) in sorted(staff.items()))
    return {"events": n, "days": len(files), "users": len(staff)}



ECS_VERSION = "8.11.0"


def to_ecs(e: dict, seq: int) -> dict:
    """Подія модуля -> документ Elastic у схемі ECS (для тестового набору)."""
    from datetime import timezone
    ts = datetime.fromisoformat(e["ts"]).astimezone().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    host, ip, action = e.get("host", ""), e.get("src_ip", ""), e["action"]
    base = {"@timestamp": ts, "ecs": {"version": ECS_VERSION},
            "host": {"name": host, "hostname": host}, "user": {"name": e["user"], "domain": "BANK"}}
    if ip:
        base["source"] = {"ip": ip}
    if action in ("login", "login_failed", "logout"):
        eid = {"login": "4624", "login_failed": "4625", "logout": "4634"}[action]
        ok = action != "login_failed"
        base.update({
            "event": {"code": eid, "kind": "event", "module": "security", "dataset": "system.security",
                      "provider": "Microsoft-Windows-Security-Auditing",
                      "category": ["authentication"] if action != "logout" else ["authentication", "session"],
                      "type": ["start"] if action != "logout" else ["end"],
                      "action": {"login": "logged-in", "login_failed": "logon-failed", "logout": "logged-out"}[action],
                      "outcome": "success" if ok else "failure"},
            "winlog": {"channel": "Security", "computer_name": f"{host}.bank.local", "event_id": eid,
                       "provider_name": "Microsoft-Windows-Security-Auditing",
                       "event_data": {"TargetUserName": e["user"], "TargetDomainName": "BANK", "LogonType": "2",
                                      "IpAddress": ip or "-", "WorkstationName": host}},
            "agent": {"type": "winlogbeat", "name": host},
            "data_stream": {"type": "logs", "dataset": "system.security", "namespace": "default"},
        })
        return base
    app = "dbo" if action in ("payment_create", "payment_approve") else "abs"
    bank = {"app": app}
    for k in ("object", "account"):
        if e.get(k):
            bank[k] = str(e[k])
    for k in ("amount", "records"):
        if e.get(k):
            bank[k] = e[k]                             # в ECS числа лишаються числами
    base.update({
        "event": {"action": action, "kind": "event", "module": "bank", "dataset": f"bank.{app}",
                  "outcome": "failure" if e.get("status") == "fail" else "success"},
        "bank": bank,
        "agent": {"type": "filebeat", "name": f"{app}-app01"},
        "data_stream": {"type": "logs", "dataset": f"bank.{app}", "namespace": "default"},
    })
    return base


def export_ecs_sample(event_files: Iterable[Path], out_dir: Path) -> dict:
    """Пише події як вивантаження з Elastic: добові файли ecs-events-РРРР-ММ-ДД.ndjson.gz і employees.csv."""
    out_dir.mkdir(parents=True, exist_ok=True)
    staff: dict[str, tuple[str, str]] = {}
    files: dict[str, gzip.GzipFile] = {}
    n = 0
    try:
        for path in event_files:
            for e in read_json_lines(Path(path)):
                staff.setdefault(e["user"], (e.get("role", ""), e.get("dept", "")))
                day = e["ts"][:10]
                if day not in files:
                    files[day] = gzip.open(out_dir / f"ecs-events-{day}.ndjson.gz", "wt", encoding="utf-8")
                n += 1
                files[day].write(json.dumps(to_ecs(e, n), ensure_ascii=False) + "\n")
    finally:
        for f in files.values():
            f.close()
    with open(out_dir / "employees.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["user", "role", "dept"])
        w.writerows((u, r, d) for u, (r, d) in sorted(staff.items()))
    return {"events": n, "days": len(files), "users": len(staff)}


def export_sample(siem: str, event_files: Iterable[Path], out_dir: Path) -> dict:
    return (export_ecs_sample if siem == "elastic" else export_wazuh_sample)(event_files, out_dir)
