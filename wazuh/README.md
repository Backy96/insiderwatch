# Підключення модуля до Wazuh у Docker

Статус: файли підготовлено за офіційною структурою репозиторію `wazuh-docker`
(гілка 4.14), але на живому сервері ще не перевірено. Нижче — порядок перевірки.

Потрібно: Docker Desktop (WSL 2) і Git. Офіційні вимоги до single-node:
4 ядра, 8 ГБ оперативної пам'яті для Docker, 50 ГБ диска.

## 1. Розгорнути Wazuh single-node

```powershell
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.10
cd wazuh-docker/single-node
wsl -d docker-desktop sysctl -w vm.max_map_count=262144
docker compose -f generate-indexer-certs.yml run --rm generator
```

Актуальний тег версії — у документації:
https://documentation.wazuh.com/current/docker/wazuh-container.html

## 2. Підключити модуль

1. Скопіювати `docker-compose.override.yml` з цієї теки в `wazuh-docker/single-node/`.
2. Вставити блок із `ossec_localfile.xml` у
   `wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf`
   перед останнім `</ossec_config>`.
3. Задати шлях до теки з алертами й запустити:

```powershell
$env:INSIDERWATCH_OUTPUT = "S:/diploma/program/output"
docker compose up -d
```

4. Завантажити правила і перезапустити manager:

```powershell
docker cp S:\diploma\program\wazuh\local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
docker compose restart wazuh.manager
```

## 3. Перевірити правила без очікування

```powershell
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

Вставити один рядок з `output/alerts.jsonl`. Очікуваний результат: декодер `json`,
поля `insiderwatch.user`, `insiderwatch.risk_score`, спрацювало правило з діапазону 100501–100516.

## 4. Перевірити наскрізно

```powershell
cd S:\diploma\program
python -m insiderwatch detect
```

Команда перезаписує `output/alerts.jsonl`; Wazuh читає нові рядки. У панелі
(https://localhost, типовий логін `admin`, пароль `SecretPassword`) відкрити
Threat Hunting і відфільтрувати `rule.groups: insiderwatch`.

## Що може піти не так

| Симптом | Ймовірна причина |
|---|---|
| manager не стартує після override | Docker не прийняв шлях у `INSIDERWATCH_OUTPUT` — взяти шлях латиницею |
| `wazuh-logtest` не знаходить правило | помилка в `local_rules.xml` — дивитися `/var/ossec/logs/ossec.log` |
| у панелі порожньо | алерти нижчі за рівень 3 не індексуються; наші правила мають рівні 7–13, тож перевірити, чи читається файл: `grep insiderwatch /var/ossec/logs/ossec.log` |

## Журнал входу в програму

Крім `output/alerts.jsonl` Wazuh може читати `security/audit.log`: змонтуйте теку `security` (змінна `INSIDERWATCH_SECURITY` у `docker-compose.override.yml`) і додайте другий блок `<localfile>` з `ossec_localfile.xml`. Правила 100520–100525 у `local_rules.xml` дають алерт на блокування облікового запису InsiderWatch (рівень 12), підбір паролів до кількох логінів з одного ПК (рівень 12) і надання прав адміністратора (рівень 10).
