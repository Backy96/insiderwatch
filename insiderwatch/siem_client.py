"""Отримання подій із SIEM через REST API: Wazuh (індексатор OpenSearch) або Elasticsearch.

Обидва сховища мають однаковий пошуковий інтерфейс (_search + scroll), бо
OpenSearch є відгалуженням Elasticsearch. Відрізняються лише назви індексів,
поле часу і спосіб автентифікації. Використовується тільки стандартна
бібліотека; пароль і API-ключ передаються в заголовку й ніде не зберігаються.
"""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from typing import Iterator

from .security import check_index, check_siem_url

SIEMS = {
    # ключ: (назва для людини, індекс за замовчуванням, поле часу, користувач за замовчуванням)
    "wazuh": ("Wazuh", "wazuh-archives-*", "timestamp", "admin"),
    "elastic": ("Elastic", "logs-*,winlogbeat-*", "@timestamp", "elastic"),
}


class SiemError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Не йти за перенаправленнями: інакше urllib передасть заголовок Authorization
    (пароль або API-ключ) на інший сервер, який вкаже відповідь."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SiemError(f"SIEM перенаправляє запит на {newurl}: вкажіть цю адресу напряму, якщо їй довіряєте")


class SiemClient:
    kind = "wazuh"

    def __init__(self, url: str, user: str = "", password: str = "", index: str | None = None,
                 verify_tls: bool = True, ca_file: str | None = None, timeout: int = 60,
                 api_key: str = ""):
        title, default_index, self.ts_field, _ = SIEMS[self.kind]
        self.title = title
        self.url = check_siem_url(url)
        self.index = check_index(index) if index else default_index
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json"}
        if api_key:
            self.headers["Authorization"] = f"ApiKey {api_key.strip()}"
        elif user:
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            self.headers["Authorization"] = f"Basic {token}"
        if not self.url.startswith("https://"):
            self.ctx = None
        elif verify_tls:
            self.ctx = ssl.create_default_context(cafile=ca_file or None)
        else:                                   # лише для тестового стенда із самопідписаним сертифікатом
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        handlers = [_NoRedirect()]
        if self.ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self.ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def _hint(self, code: int) -> str:
        return {401: "неправильний логін, пароль або API-ключ", 403: "недостатньо прав на індекс",
                404: "індекс не знайдено"}.get(code, "")

    def _request(self, method: str, path: str, body: dict) -> dict:
        req = urllib.request.Request(f"{self.url}/{path}", data=json.dumps(body).encode(),
                                     headers=self.headers, method=method)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            hint = self._hint(e.code)
            raise SiemError(f"{self.title} відповів {e.code}{': ' + hint if hint else ''}") from e
        except ssl.SSLError as e:
            raise SiemError("Помилка сертифіката TLS. Для стенда із самопідписаним сертифікатом "
                            f"вимкніть перевірку або вкажіть файл кореневого сертифіката ({e.reason})") from e
        except (urllib.error.URLError, OSError) as e:
            raise SiemError(f"Немає з'єднання з {self.url}: {getattr(e, 'reason', e)}") from e

    def _post(self, path: str, body: dict) -> dict:
        return self._request("POST", path, body)

    def fetch(self, since: str | None = None, page: int = 5000) -> Iterator[dict]:
        """Усі документи індексу, новіші за since, у порядку часу (scroll API)."""
        f = self.ts_field
        query = {"range": {f: {"gt": since}}} if since else {"match_all": {}}
        res = self._post(f"{self.index}/_search?scroll=2m",
                         {"size": page, "sort": [{f: "asc"}], "query": query})
        scroll_id = res.get("_scroll_id")
        try:
            while True:
                hits = res.get("hits", {}).get("hits", [])
                if not hits:
                    break
                for h in hits:
                    yield h.get("_source", {})
                res = self._post("_search/scroll", {"scroll": "2m", "scroll_id": scroll_id})
                scroll_id = res.get("_scroll_id", scroll_id)
        finally:
            if scroll_id:                       # звільнити контекст прокрутки на сервері
                try:
                    self._request("DELETE", "_search/scroll", {"scroll_id": scroll_id})
                except SiemError:
                    pass

    @staticmethod
    def doc_time(doc: dict) -> str | None:
        return doc.get("timestamp")


class WazuhClient(SiemClient):
    kind = "wazuh"

    def _hint(self, code: int) -> str:
        if code == 404:
            return "індекс не знайдено — чи ввімкнено архів (logall_json)?"
        return super()._hint(code)


class ElasticClient(SiemClient):
    """Elasticsearch / Elastic Security. Автентифікація: API-ключ (рекомендовано) або логін і пароль."""
    kind = "elastic"

    @staticmethod
    def doc_time(doc: dict) -> str | None:
        return doc.get("@timestamp")


def make_client(siem: str, **kw) -> SiemClient:
    return {"wazuh": WazuhClient, "elastic": ElasticClient}[siem](**kw)


# Сумісність зі старою назвою винятку
WazuhError = SiemError
