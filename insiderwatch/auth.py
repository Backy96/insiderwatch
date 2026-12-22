"""Облікові записи користувачів програми і журнал аудиту входів.

* паролі зберігаються лише як хеш scrypt із випадковою сіллю (RFC 7914);
* порівняння хешів у сталий час (hmac.compare_digest);
* однакове повідомлення про помилку для неіснуючого логіна і хибного пароля,
  а для неіснуючого логіна теж рахується хеш — не можна перебором дізнатися логіни;
* після 5 хибних спроб запис блокується на 5 хв, далі час подвоюється (до 1 год);
* ролі: admin (керує користувачами) та analyst;
* кожна подія (вхід, помилка, блокування, вихід, зміна пароля, керування
  користувачами) пишеться в security/audit.log у форматі ECS (JSON Lines):
  цей файл можна забирати в Wazuh чи Elastic так само, як алерти.

Файли лежать у теці security/ робочої теки програми.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROLES = ("admin", "analyst")
ROLE_UA = {"admin": "адміністратор", "analyst": "аналітик"}
MAX_FAILS = 5
LOCK_MIN, LOCK_MAX = 5, 60          # хвилини
IDLE_MINUTES = 15                   # автоблокування вікна після бездіяльності
_N, _R, _P = 2 ** 15, 8, 1          # параметри scrypt
_LOGIN = re.compile(r"^[A-Za-z0-9._\-]{3,32}$")


class AuthError(RuntimeError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, maxmem=64 * 1024 * 1024)


def check_password_policy(login: str, password: str) -> None:
    problems = []
    if len(password) < 10:
        problems.append("щонайменше 10 символів")
    if not re.search(r"[A-Za-zА-Яа-яІіЇїЄєҐґ]", password) or not re.search(r"\d", password):
        problems.append("літери й цифри")
    if login and login.lower() in password.lower():
        problems.append("не містити логін")
    if problems:
        raise AuthError("Пароль має містити: " + ", ".join(problems))


@dataclass
class User:
    login: str
    role: str
    salt: str
    hash: str
    created: str
    fails: int = 0
    locked_until: str = ""
    lock_level: int = 0
    must_change: bool = False
    last_login: str = ""
    extra: dict = field(default_factory=dict)


class UserStore:
    def __init__(self, base: str | Path):
        self.dir = Path(base) / "security"
        self.file = self.dir / "users.json"
        self.audit_file = self.dir / "audit.log"
        self._lock = threading.Lock()
        self._dummy_salt = secrets.token_bytes(16)

    # -------------------------------------------------------- сховище
    def _load(self) -> dict[str, User]:
        if not self.file.exists():
            return {}
        raw = json.loads(self.file.read_text(encoding="utf-8"))
        return {u["login"]: User(**u) for u in raw.get("users", [])}

    def _save(self, users: dict[str, User]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "users": [asdict(u) for u in users.values()]},
                                  ensure_ascii=False, indent=1), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.file)

    def is_initialized(self) -> bool:
        return bool(self._load())

    def users(self) -> list[User]:
        return sorted(self._load().values(), key=lambda u: u.login)

    # --------------------------------------------------------- аудит
    def audit(self, action: str, outcome: str, user: str = "", actor: str = "", reason: str = "") -> None:
        rec = {
            "@timestamp": _now().isoformat(timespec="milliseconds"),
            "integration": "insiderwatch-auth",
            "event": {"category": ["authentication" if action.startswith(("login", "logout", "session", "account-locked"))
                                   else "iam"], "action": action, "outcome": outcome},
            "user": {"name": user},
            "host": {"name": socket.gethostname()},
        }
        if actor and actor != user:
            rec["source_user"] = {"name": actor}
        if reason:
            rec["event"]["reason"] = reason
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # ----------------------------------------------------- керування
    def add_user(self, login: str, password: str, role: str = "analyst", actor: str = "",
                 must_change: bool = False) -> None:
        if not _LOGIN.match(login):
            raise AuthError("Логін: 3–32 символи, латинські літери, цифри, . _ -")
        if role not in ROLES:
            raise AuthError(f"Невідома роль {role}")
        check_password_policy(login, password)
        with self._lock:
            users = self._load()
            if login in users:
                raise AuthError(f"Користувач {login} уже існує")
            salt = secrets.token_bytes(16)
            users[login] = User(login, role, salt.hex(), _hash(password, salt).hex(),
                                _now().isoformat(timespec="seconds"), must_change=must_change)
            self._save(users)
        self.audit("user-created", "success", login, actor, reason=f"role={role}")

    def set_password(self, login: str, password: str, actor: str = "", must_change: bool = False) -> None:
        check_password_policy(login, password)
        with self._lock:
            users = self._load()
            u = users.get(login)
            if not u:
                raise AuthError(f"Немає користувача {login}")
            salt = secrets.token_bytes(16)
            u.salt, u.hash = salt.hex(), _hash(password, salt).hex()
            u.must_change, u.fails, u.locked_until, u.lock_level = must_change, 0, "", 0
            self._save(users)
        self.audit("password-changed", "success", login, actor)

    def change_own_password(self, login: str, old: str, new: str) -> None:
        self.authenticate(login, old)
        if old == new:
            raise AuthError("Новий пароль має відрізнятися від старого")
        self.set_password(login, new, login)

    def set_role(self, login: str, role: str, actor: str = "") -> None:
        if role not in ROLES:
            raise AuthError(f"Невідома роль {role}")
        with self._lock:
            users = self._load()
            if login not in users:
                raise AuthError(f"Немає користувача {login}")
            if users[login].role == "admin" and role != "admin" and self._admins(users) == 1:
                raise AuthError("Не можна забрати права в останнього адміністратора")
            users[login].role = role
            self._save(users)
        self.audit("role-changed", "success", login, actor, reason=f"role={role}")

    def delete_user(self, login: str, actor: str = "") -> None:
        with self._lock:
            users = self._load()
            if login not in users:
                raise AuthError(f"Немає користувача {login}")
            if users[login].role == "admin" and self._admins(users) == 1:
                raise AuthError("Не можна видалити останнього адміністратора")
            del users[login]
            self._save(users)
        self.audit("user-deleted", "success", login, actor)

    def unlock(self, login: str, actor: str = "") -> None:
        with self._lock:
            users = self._load()
            if login not in users:
                raise AuthError(f"Немає користувача {login}")
            u = users[login]
            u.fails, u.locked_until, u.lock_level = 0, "", 0
            self._save(users)
        self.audit("user-unlocked", "success", login, actor)

    @staticmethod
    def _admins(users: dict[str, User]) -> int:
        return sum(u.role == "admin" for u in users.values())

    # ----------------------------------------------------------- вхід
    def authenticate(self, login: str, password: str) -> User:
        """Повертає користувача або кидає AuthError з нейтральним повідомленням."""
        bad = AuthError("Невірний логін або пароль")
        with self._lock:
            users = self._load()
            u = users.get(login)
            if u is None:
                _hash(password, self._dummy_salt)          # той самий час відповіді
                self.audit("login", "failure", login, reason="unknown-user")
                raise bad
            if u.locked_until and datetime.fromisoformat(u.locked_until) > _now():
                left = datetime.fromisoformat(u.locked_until) - _now()
                self.audit("login", "failure", login, reason="locked")
                raise AuthError(f"Обліковий запис тимчасово заблоковано після {MAX_FAILS} хибних спроб. "
                                f"Спробуйте через {int(left.total_seconds() // 60) + 1} хв "
                                "або зверніться до адміністратора.")
            ok = hmac.compare_digest(_hash(password, bytes.fromhex(u.salt)), bytes.fromhex(u.hash))
            if not ok:
                u.fails += 1
                locked = u.fails >= MAX_FAILS
                if locked:
                    minutes = min(LOCK_MIN * 2 ** u.lock_level, LOCK_MAX)
                    u.locked_until = (_now() + timedelta(minutes=minutes)).isoformat(timespec="seconds")
                    u.lock_level, u.fails = u.lock_level + 1, 0
                self._save(users)
                self.audit("login", "failure", login, reason="bad-password")
                if locked:
                    self.audit("account-locked", "success", login, reason=f"{MAX_FAILS} failures")
                raise bad
            u.fails, u.locked_until, u.lock_level = 0, "", 0
            prev = u.last_login
            u.last_login = _now().isoformat(timespec="milliseconds")
            self._save(users)
            u.prev_login = prev                 # не зберігається: для зведення «що сталося, поки вас не було»
        self.audit("login", "success", login)
        return u

    # ------------------------------------------------- події безпеки
    def read_audit(self, offset: int = 0) -> tuple[list[dict], int]:
        """Записи журналу аудиту, починаючи з байта offset; повертає (записи, новий offset)."""
        if not self.audit_file.exists():
            return [], 0
        with open(self.audit_file, "rb") as f:
            f.seek(0, 2)
            end = f.tell()
            if offset > end:                    # журнал обрізали або замінили
                offset = 0
            f.seek(offset)
            data = f.read()
        recs = []
        for line in data.decode("utf-8", "replace").splitlines():
            try:
                recs.append(json.loads(line))
            except ValueError:
                continue
        return recs, end

    @staticmethod
    def notable(recs: list[dict], since: str = "") -> list[str]:
        """Події, про які варто сказати адміністратору, людською мовою."""
        out, fails = [], {}
        for r in recs:
            if since and r.get("@timestamp", "") < since:
                continue
            ev, user = r.get("event", {}), r.get("user", {}).get("name", "")
            actor = r.get("source_user", {}).get("name", "")
            t = r.get("@timestamp", "")[:16].replace("T", " ")
            a = ev.get("action")
            if a == "login" and ev.get("outcome") == "failure":
                fails[user or "(порожній логін)"] = fails.get(user or "(порожній логін)", 0) + 1
            elif a == "account-locked":
                out.append(f"{t} UTC: обліковий запис {user} заблоковано після {MAX_FAILS} хибних спроб")
            elif a in ("user-created", "user-deleted", "role-changed"):
                what = {"user-created": "створено", "user-deleted": "видалено",
                        "role-changed": "змінено роль"}[a]
                out.append(f"{t} UTC: {what} {user} ({ev.get('reason', '')}), виконав {actor or user}")
            elif a == "password-changed" and actor and actor != user:
                out.append(f"{t} UTC: пароль {user} скинув {actor}")
        many = {u: n for u, n in fails.items() if n >= 3}
        if many:
            out.append("Хибні спроби входу: " + ", ".join(f"{u} — {n}" for u, n in
                                                          sorted(many.items(), key=lambda x: -x[1])))
        return out
