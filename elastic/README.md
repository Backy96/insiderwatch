# Інтеграція з Elastic (Elastic Security / ELK)

Модуль працює з Elastic у два боки:

1. **Події → модуль.** Програма читає події з Elasticsearch через REST API (`_search` + `scroll`)
   або з файлів вивантаження. Очікується схема ECS, яку пишуть Elastic Agent і Winlogbeat:
   - вхід/вихід Windows і AD: `event.code` 4624, 4625, 4634, 4647, 4724 і поля `winlog.event_data.*`;
   - SSH/PAM з Linux: `event.category: authentication`, `event.outcome`, `user.name`, `source.ip`;
   - банківські застосунки: `user.name`, `event.action` (`payment_create`, `client_view`, …),
     `event.outcome` і поля `bank.account`, `bank.amount`, `bank.records`, `bank.object`.
2. **Модуль → алерти Elastic Security.** Модуль пише `output/alerts.jsonl`. Filebeat доставляє
   його в індекс `insiderwatch-alerts`, а правила виявлення створюють із записів алерти.

## Підготовка кластера (Kibana → Dev Tools)

```
PUT _index_template/insiderwatch-alerts
<вміст insiderwatch-alerts-template.json>
```

API-ключ для модуля (лише читання подій):

```
POST _security/api_key
{ "name": "insiderwatch-read",
  "role_descriptors": { "insiderwatch_read": { "indices": [
    { "names": ["logs-*", "winlogbeat-*"], "privileges": ["read", "view_index_metadata"] } ] } } }
```

У програмі вставте значення `encoded` з відповіді в поле «API-ключ». Для Filebeat потрібен окремий
ключ із правами `create_doc` і `create_index` на `insiderwatch-alerts*`.

## Доставка алертів

1. Відредагуйте `filebeat-insiderwatch.yml`: шлях до `alerts.jsonl`, адресу кластера, змінну `INSIDERWATCH_API_KEY`.
2. Запустіть Filebeat з цією конфігурацією (або створіть в Elastic Agent інтеграцію
   «Custom Logs (Filestream)» з тими самими налаштуваннями парсера `ndjson`).

## Правила виявлення

Kibana → Security → Rules → **Import rules** → `insiderwatch_detection_rules.ndjson`.

| Правило | Умова (KQL) | Рівень |
|---|---|---|
| insiderwatch-medium / high / critical | `insiderwatch.severity : "…"` | medium / high / critical |
| insiderwatch-r1 | `insiderwatch.rules : *R1*` — створення і підтвердження платежу однією особою | critical |
| insiderwatch-r2 | `*R2*` — платіж із щойно розблокованого неактивного рахунку | critical |
| insiderwatch-r3 | `*R3*` — платежі трохи нижче порога фінмоніторингу | high |
| insiderwatch-r4 | `*R4*` — невдалі входи, потім вхід із нової станції | critical |
| insiderwatch-r5 | `*R5*` — платежі вночі | high |
| insiderwatch-r6r8 | `*R6*` або `*R8*` — масове вивантаження даних | high |
| insiderwatch-r7 | `*R7*` — масове скидання паролів | medium |

Правила мають прив'язку до технік MITRE ATT&CK (T1657, T1565, T1110, T1078, T1213, T1098).
Ці правила відповідають правилам Wazuh 100501–100516 з `wazuh/local_rules.xml`.

## Обмеження

Файли перевірено на синтаксис і на імітації сервера в тестах; на живому кластері Elastic — ще ні.
Справжні журнали банку не можна передавати за межі банку без письмового дозволу служби безпеки.

## Журнал входу в програму

Другий вхід у `filebeat-insiderwatch.yml` читає `security/audit.log` і пише в індекс `insiderwatch-audit`. Правила `insiderwatch-account-locked`, `insiderwatch-password-spraying` (threshold: ≥8 хибних входів і ≥3 різні логіни з одного ПК за 5 хв) та `insiderwatch-admin-granted` імпортуються разом з іншими з `insiderwatch_detection_rules.ndjson`.
