"""Тести режиму «Реальні дані»: адаптер Wazuh, сховище, клієнт індексатора."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from insiderwatch.adapters import export_wazuh_sample, from_wazuh, normalize, read_json_lines, to_wazuh
from insiderwatch.config import Config
from insiderwatch.pipeline import Paths, step_detect, step_evaluate, step_generate, step_train
from insiderwatch.realdata import RealStore
from insiderwatch.wazuh_client import WazuhClient, WazuhError


def _win(event_id, user="ivanenko", logon_type="2", **eventdata):
    return {"timestamp": "2026-08-17T19:42:10.123+0200", "agent": {"name": "WS-01", "ip": "10.1.0.5"},
            "data": {"win": {"system": {"eventID": event_id, "computer": "WS-01.bank.local"},
                             "eventdata": {"targetUserName": user, "logonType": logon_type,
                                           "ipAddress": "10.1.0.5", "workstationName": "WS-01", **eventdata}}}}


def test_windows_logon_events():
    e = from_wazuh(_win("4624", user="Ivanenko"))
    assert e == {"ts": "2026-08-17T19:42:10", "user": "ivanenko", "role": "", "dept": "", "host": "WS-01",
                 "src_ip": "10.1.0.5", "action": "login", "status": "ok"}
    assert from_wazuh(_win("4625"))["action"] == "login_failed"
    assert from_wazuh(_win("4625"))["status"] == "fail"
    assert from_wazuh(_win("4634"))["action"] == "logout"


def test_noise_is_dropped():
    assert from_wazuh(_win("4624", logon_type="3")) is None          # мережевий вхід
    assert from_wazuh(_win("4624", user="WS-01$")) is None           # машинний обліковий запис
    assert from_wazuh(_win("4624", user="SYSTEM")) is None
    assert from_wazuh(_win("4688")) is None                          # подія, яка нас не цікавить
    assert from_wazuh({"timestamp": "2026-08-17T10:00:00", "integration": "insiderwatch", "data": {}}) is None
    assert normalize({"foo": "bar"}) is None


def test_password_reset_actor_and_target():
    e = from_wazuh(_win("4724", user="petrenko", subjectUserName="admin1"))
    assert e["action"] == "password_reset" and e["user"] == "admin1" and e["object"] == "petrenko"


def test_application_and_ssh_events():
    app = {"timestamp": "2026-08-17T11:00:00.000+0200", "agent": {"name": "abs-app01"},
           "data": {"user": "u036", "action": "payment_create", "object": "P1", "account": "UA1",
                    "amount": "274020.5", "host": "WS-04036", "src_ip": "10.4.0.36"}}
    e = from_wazuh(app)
    assert e["action"] == "payment_create" and e["amount"] == 274020.5 and e["host"] == "WS-04036"
    ssh = {"timestamp": "2026-08-17T11:00:00.000+0200", "agent": {"name": "db01"},
           "rule": {"groups": ["sshd", "authentication_failed"]}, "data": {"srcuser": "oracle", "srcip": "10.0.0.9"}}
    e = from_wazuh(ssh)
    assert e["action"] == "login_failed" and e["user"] == "oracle" and e["host"] == "db01"


def test_roundtrip_module_to_wazuh_and_back():
    src = {"ts": "2026-06-01T09:00:00", "user": "u001", "role": "teller", "dept": "b1", "host": "WS-1",
           "src_ip": "10.1.0.1", "action": "report_export", "status": "ok", "object": "report_01", "records": 1500}
    back = from_wazuh(to_wazuh(src, 1))
    assert {k: back[k] for k in ("ts", "user", "host", "action", "object", "records")} == \
           {k: src[k] for k in ("ts", "user", "host", "action", "object", "records")}
    assert back["role"] == ""                                        # ролей у журналах немає


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    root = tmp_path_factory.mktemp("real")
    demo = Paths(root / "demo")
    step_generate(Config(seed=7, n_days=42, train_days=28), demo, lambda m: None)
    info = export_wazuh_sample([demo.train_events, demo.test_events], root / "sample_wazuh")
    return root, demo, info


def test_store_import_split_and_detect(sample):
    root, demo, info = sample
    paths = Paths(root / "ws")
    store, log = RealStore(paths), []
    added = store.import_path(root / "sample_wazuh", log.append)
    assert 0.999 * info["events"] <= added <= info["events"]         # відсіюються лише точні дублікати
    assert store.import_path(root / "sample_wazuh", log.append) == 0  # повторний імпорт нічого не додає
    assert store.set_directory(root / "sample_wazuh" / "employees.csv", log.append) == 60
    part = store.split(28, log.append)
    assert part["unknown_users"] == 0 and part["train"] > 0 and part["test"] > 0
    cfg = Config(seed=7)
    step_train(cfg, paths, log.append)
    scores = step_detect(paths, log.append)
    assert len(scores) > 0 and (scores["risk"] > 80).any()           # закладені атаки видно й на цьому шляху
    assert step_evaluate(paths, log.append) is None                  # розмітки в реальному режимі немає


def test_split_without_directory_uses_unknown_group(sample):
    root, _demo, _info = sample
    store = RealStore(Paths(root / "ws2"))
    day = next(p for p in sorted((root / "sample_wazuh").glob("*.gz")))
    store.import_path(day, lambda m: None)
    with pytest.raises(ValueError):
        store.split(28, lambda m: None)                              # одна доба: аналізувати нічого


class _Indexer(BaseHTTPRequestHandler):
    docs = [{"timestamp": f"2026-08-17T10:00:0{i}.000+0200", "data": {"user": "u1", "action": "client_view",
                                                                    "object": f"C{i}"}} for i in range(5)]

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != "Basic YWRtaW46c2VjcmV0":      # admin:secret
            self.send_response(401)
            self.end_headers()
            return
        if self.path.startswith("/wazuh-archives-*/_search"):
            since = body["query"].get("range", {}).get("timestamp", {}).get("gt")
            hits = [d for d in self.docs if since is None or d["timestamp"] > since][:3]
            out = {"_scroll_id": "s1", "hits": {"hits": [{"_source": d} for d in hits]}}
            type(self).rest = [d for d in self.docs if since is None or d["timestamp"] > since][3:]
        else:
            out = {"_scroll_id": "s1", "hits": {"hits": [{"_source": d} for d in type(self).rest]}}
            type(self).rest = []
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def test_wazuh_client_pull_is_incremental(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _Indexer)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        store, log = RealStore(Paths(tmp_path)), []
        ok = WazuhClient(url, "admin", "secret")
        assert store.pull_wazuh(ok.fetch, log.append) == 5           # дві сторінки scroll
        assert store.pull_wazuh(ok.fetch, log.append) == 0           # нових подій немає
        assert len(list(read_json_lines(store.events))) == 5
        with pytest.raises(WazuhError, match="401"):
            list(WazuhClient(url, "admin", "wrong").fetch())
    finally:
        srv.shutdown()
    with pytest.raises(WazuhError, match="Немає з'єднання"):
        list(WazuhClient("http://127.0.0.1:9", "a", "b", timeout=3).fetch())


# ------------------------------------------------------------------ Elastic
from insiderwatch.adapters import export_ecs_sample, from_ecs, to_ecs  # noqa: E402
from insiderwatch.siem_client import ElasticClient, SiemError  # noqa: E402


def test_ecs_windows_app_and_ssh_events():
    win = {"@timestamp": "2026-06-01T06:00:00.000Z", "event": {"code": "4624", "outcome": "success"},
           "host": {"name": "ws-7.bank.local"},
           "winlog": {"event_data": {"TargetUserName": "Petrenko", "LogonType": "2", "IpAddress": "10.1.0.7",
                                     "WorkstationName": "WS-7"}}}
    e = normalize(win)
    assert (e["user"], e["action"], e["host"], e["src_ip"]) == ("petrenko", "login", "WS-7", "10.1.0.7")
    win["winlog"]["event_data"]["LogonType"] = "3"
    assert normalize(win) is None                                    # мережевий вхід — шум
    flat = {"@timestamp": "2026-06-01T06:00:00Z", "event.code": "4724",
            "winlog.event_data.SubjectUserName": "admin2", "winlog.event_data.TargetUserName": "u017"}
    e = normalize(flat)                                              # ключі з крапками теж підтримуються
    assert (e["user"], e["action"], e["object"]) == ("admin2", "password_reset", "u017")
    app = {"@timestamp": "2026-06-01T07:00:00Z", "event": {"action": "payment_create", "outcome": "success"},
           "user": {"name": "u003"}, "host": {"name": "ws-3"}, "bank": {"account": "UA77", "amount": 399000}}
    e = normalize(app)
    assert (e["action"], e["account"], e["amount"]) == ("payment_create", "UA77", 399000)
    ssh = {"@timestamp": "2026-06-01T07:00:00Z", "event": {"category": ["authentication"], "outcome": "failure"},
           "user": {"name": "dba1"}, "source": {"ip": "10.0.0.9"}}
    assert normalize(ssh)["action"] == "login_failed"
    assert normalize({"@timestamp": "2026-06-01T07:00:00Z", "event": {"kind": "alert"},
                      "insiderwatch": {"user": "u1"}}) is None               # власні алерти модуля не імпортуються


def test_roundtrip_module_to_ecs_and_back():
    for action, extra in [("login", {}), ("login_failed", {}), ("report_export", {"object": "r1", "records": 900}),
                          ("payment_create", {"account": "UA1", "amount": 1500.5})]:
        src = {"ts": "2026-06-01T23:40:00", "user": "u001", "host": "WS-1", "src_ip": "10.1.0.1",
               "action": action, "status": "fail" if action == "login_failed" else "ok", **extra}
        back = from_ecs(to_ecs(src, 1))
        keys = ("ts", "user", "host", "action", "status", *extra)
        assert {k: back[k] for k in keys} == {k: src[k] for k in keys}


def test_elastic_sample_gives_same_events_as_wazuh(sample, tmp_path):
    root, demo, info = sample
    c = export_ecs_sample([demo.train_events, demo.test_events], tmp_path / "sample_elastic")
    assert c["events"] == info["events"] and c["users"] == 60
    a, b = RealStore(Paths(tmp_path / "w")), RealStore(Paths(tmp_path / "e"))
    a.import_path(root / "sample_wazuh", lambda m: None)
    b.import_path(tmp_path / "sample_elastic", lambda m: None)
    key = lambda e: (e["ts"], e["user"], e["action"], e.get("object", ""), e.get("amount", 0))
    assert sorted(map(key, read_json_lines(a.events))) == sorted(map(key, read_json_lines(b.events)))


class _Elastic(BaseHTTPRequestHandler):
    docs = [{"@timestamp": f"2026-08-17T08:00:0{i}.000Z", "event": {"action": "client_view"},
             "user": {"name": "u1"}, "bank": {"object": f"C{i}"}} for i in range(5)]
    deleted = 0

    def _reply(self, out, code=200):
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        type(self).deleted += 1
        self._reply({"succeeded": True})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != "ApiKey a2V5OnNlY3JldA==":
            return self._reply({"error": "unauthorized"}, 401)
        if self.path.startswith("/logs-*,winlogbeat-*/_search"):
            assert body["sort"] == [{"@timestamp": "asc"}]
            since = body["query"].get("range", {}).get("@timestamp", {}).get("gt")
            fresh = [d for d in self.docs if since is None or d["@timestamp"] > since]
            type(self).rest = fresh[3:]
            return self._reply({"_scroll_id": "s1", "hits": {"hits": [{"_source": d} for d in fresh[:3]]}})
        out, type(self).rest = type(self).rest, []
        self._reply({"_scroll_id": "s1", "hits": {"hits": [{"_source": d} for d in out]}})

    def log_message(self, *a):
        pass


def test_elastic_client_pull_is_incremental(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _Elastic)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        store, log = RealStore(Paths(tmp_path)), []
        es = ElasticClient(url, api_key="a2V5OnNlY3JldA==")
        assert store.pull("elastic", es.fetch, es.doc_time, log.append, "Elastic") == 5
        assert store.pull("elastic", es.fetch, es.doc_time, log.append, "Elastic") == 0
        assert _Elastic.deleted >= 1                                 # контекст scroll звільняється
        state = json.loads(store.state.read_text())
        assert state["elastic_since"] == "2026-08-17T08:00:04.000Z"
        with pytest.raises(SiemError, match="401"):
            list(ElasticClient(url, "elastic", "wrong").fetch())
    finally:
        srv.shutdown()
