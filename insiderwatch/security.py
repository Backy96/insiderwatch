"""Захисні функції, спільні для всього модуля.

* esc()            — екранування даних із SIEM перед вставкою в HTML інтерфейсу
                     (захист від HTML-ін'єкції, аналога XSS у настільній програмі);
* safe_csv()       — захист від CSV/формульної ін'єкції під час експорту в Excel;
* sign_file() /
  verify_file()    — HMAC-SHA256 підпис файлу моделі: joblib/pickle виконує код під
                     час завантаження, тож чужий або підмінений файл не відкривається;
* check_siem_url() /
  check_index()    — перевірка параметрів підключення до SIEM.

SQL-бази програма не використовує, тому SQL-ін'єкції тут неможливі за побудовою.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd


class SecurityError(RuntimeError):
    pass


# ------------------------------------------------------------------ HTML
def esc(value) -> str:
    """Текст для безпечної вставки в HTML (QTextBrowser, QLabel з rich text)."""
    return html.escape(str(value), quote=True)


# ------------------------------------------------------------------- CSV
_FORMULA = ("=", "+", "-", "@", "\t", "\r", "|", "%")


def safe_cell(v):
    """Комірка, яку Excel не виконає як формулу. Числа не змінюються."""
    if isinstance(v, str) and v and v[0] in _FORMULA:
        try:                                   # від'ємне число на кшталт "-1.5" лишаємо як є
            float(v)
            return v
        except ValueError:
            return "'" + v
    return v


def safe_csv(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for c in out.columns:
        if not pd.api.types.is_numeric_dtype(out[c]):
            out[c] = out[c].map(safe_cell)
    return out


# ------------------------------------------------ підпис файлів моделі
KEY_NAME = "integrity.key"


def key_dir_for(model_path: str | Path) -> Path:
    """models/insiderwatch_model.joblib -> security/ у тій самій робочій теці."""
    return Path(model_path).resolve().parent.parent / "security"


def _key(key_dir: Path, create: bool) -> bytes:
    p = Path(key_dir) / KEY_NAME
    if p.exists():
        return p.read_bytes()
    if not create:
        raise SecurityError(f"Немає ключа цілісності {p}. Навчіть модель заново на цьому комп'ютері.")
    p.parent.mkdir(parents=True, exist_ok=True)
    k = secrets.token_bytes(32)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def _mac(path: Path, key: bytes) -> str:
    h = hmac.new(key, digestmod=hashlib.sha256)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sig_path(path: str | Path) -> Path:
    return Path(str(path) + ".sig")


def sign_file(path: str | Path, key_dir: str | Path | None = None) -> None:
    path = Path(path)
    key = _key(Path(key_dir) if key_dir else key_dir_for(path), create=True)
    sig_path(path).write_text(_mac(path, key), encoding="ascii")


def verify_file(path: str | Path, key_dir: str | Path | None = None) -> None:
    path = Path(path)
    sp = sig_path(path)
    if not sp.exists():
        raise SecurityError(f"Файл моделі {path.name} не підписаний: його могли підкласти ззовні. "
                            "Навчіть модель заново в цій програмі.")
    key = _key(Path(key_dir) if key_dir else key_dir_for(path), create=False)
    if not hmac.compare_digest(sp.read_text(encoding="ascii").strip(), _mac(path, key)):
        raise SecurityError(f"Підпис файлу моделі {path.name} не збігається: файл змінено або підмінено. "
                            "Модель не завантажено.")


# ------------------------------------------------------------ SIEM
_INDEX = re.compile(r"^[a-z0-9*][a-z0-9*._\-]*(,[a-z0-9*][a-z0-9*._\-]*)*$")


def check_siem_url(url: str) -> str:
    u = urlparse(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise SecurityError("Адреса SIEM має починатися з https:// (або http:// для локального стенда)")
    if u.username or u.password:
        raise SecurityError("Не вписуйте логін і пароль в адресу: для них є окремі поля")
    if u.query or u.fragment or u.path not in ("", "/"):
        raise SecurityError("Вкажіть лише адресу сервера, наприклад https://siem.bank.local:9200")
    return url.strip().rstrip("/")


def plaintext_warning(url: str) -> str | None:
    u = urlparse(url)
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        return "З'єднання без шифрування (http): пароль і події передаються відкритим текстом."
    return None


def check_index(index: str) -> str:
    index = index.strip()
    if not _INDEX.match(index) or ".." in index:
        raise SecurityError("Назва індексу може містити лише малі латинські літери, цифри, * . _ - "
                            "і коми між кількома індексами")
    return index
