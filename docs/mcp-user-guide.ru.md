# 🤖 Руководство по использованию MCP-интеграции

> Подключите AI-ассистентов напрямую к панели C³ CELERITY для автоматизированного управления.

---

## 📖 Что такое MCP?

**Model Context Protocol (MCP)** — это протокол, который позволяет AI-ассистентам (Claude, Cursor и др.) напрямую взаимодействовать с панелью C³ CELERITY.

### ✨ Возможности

Через MCP AI может:

| Возможность | Описание |
|-------------|----------|
| 👥 **Управление пользователями** | Создание, редактирование, блокировка VPN-пользователей |
| 🖥 **Настройка серверов** | Конфигурация серверов и нод |
| 💻 **SSH-команды** | Выполнение команд на серверах удалённо |
| 📊 **Мониторинг** | Получение статистики и логов |
| 🔎 **Access Logs** | Read-only SQL-запросы к ClickHouse `access_events` |
| 🔧 **Диагностика** | Диагностика и устранение проблем |

---

## 📋 Требования

| Требование | Описание |
|------------|----------|
| 🔑 **API-ключ** | С правом `mcp:enabled` |
| 🖥 **AI-клиент** | Claude Desktop, Cursor IDE или другой HTTP-клиент с SSE |

---

## 🔐 Создание API-ключа

### Пошаговая инструкция

1. 🖱 Откройте панель → **Settings** → **API Keys**
2. ➕ Нажмите **Создать MCP API-ключ**
3. ✏️ Укажите название ключа (например, `"Claude Assistant"`)
4. 🎛 Выберите права:
   
   | Тип | Scopes | Применение |
   |-----|--------|------------|
   | 🟢 **Базовые** | `mcp:enabled` + права на чтение | Только чтение (по умолчанию) |
   | 🟡 **Расширенные** | `users:write`, `nodes:write`, `sync:write` | Операции записи |
   
5. 📋 Скопируйте ключ — **показывается только один раз!**

> ⚠️ **Важно**: Храните API-ключ в безопасном месте. Вы не сможете увидеть его снова.

---

## 🔌 Подключение AI-клиентов

### 🖥 Claude Desktop

Добавьте в файл конфигурации Claude Desktop:

| Платформа | Путь к конфигу |
|-----------|----------------|
| 🍎 **macOS** | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| 🪟 **Windows** | `%APPDATA%\Claude\claude_desktop_config.json` |

```json
{
  "mcpServers": {
    "celerity": {
      "url": "https://your-panel.com/api/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_API_KEY"
      }
    }
  }
}
```

### 📝 Cursor IDE

Создайте файл `.cursor/mcp.json` в корне проекта:

```json
{
  "mcpServers": {
    "celerity": {
      "url": "https://your-panel.com/api/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_API_KEY"
      }
    }
  }
}
```

### 🔧 Кастомный клиент

Любой HTTP-клиент с поддержкой SSE может подключиться:

| Параметр | Значение |
|----------|----------|
| 📍 **Endpoint** | `https://your-panel.com/api/mcp` |
| 🔐 **Auth** | `Authorization: Bearer YOUR_API_KEY` |
| 📦 **Content-Type** | `application/json` |
| 📡 **Accept** | `text/event-stream` (для стриминга) |

<details>
<summary>📖 Пример запроса</summary>

```bash
curl -X POST https://your-panel.com/api/mcp \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Accept: text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}'
```

</details>

---

## 🛠 Доступные инструменты

### 🔍 query — Чтение данных

> Универсальный инструмент для получения данных из панели.

| Ресурс | Описание | Требуемый scope |
|--------|----------|-----------------|
| `users` | 👥 Список пользователей | `users:read` |
| `nodes` | 🖥 Список серверов | `nodes:read` |
| `groups` | 📁 Группы серверов | `stats:read` |
| `stats` | 📊 Статистика трафика | `stats:read` |
| `logs` | 📜 Системные логи (winston-буфер панели, не ClickHouse) | `stats:read` |

**Параметры:**

| Параметр | Обязательно | Описание |
|----------|-------------|----------|
| `resource` | ✅ Да | Тип ресурса |
| `id` | ❌ Нет | Конкретный ID элемента |
| `filter` | ❌ Нет | Фильтры (зависят от ресурса) |
| `limit`, `page` | ❌ Нет | Пагинация |
| `sortBy`, `sortOrder` | ❌ Нет | Сортировка |

<details>
<summary>📖 Пример: Получить всех активных пользователей</summary>

```json
{
  "name": "query",
  "arguments": {
    "resource": "users",
    "filter": { "enabled": true },
    "limit": 50
  }
}
```

</details>

---

### 🔎 query_access_logs — Access-логи ClickHouse

> Требуется scope: `stats:read`. Нужны включённые Access Logs и настроенный ClickHouse в настройках панели.

Выполняет **read-only** SQL-запрос к таблице ClickHouse `access_events` (события подключений Xray). Это **не** то же самое, что `query` / `resource=logs` (системные логи панели).

Разрешены: `SELECT`, `WITH`, `EXPLAIN`, `DESCRIBE`, `SHOW`. Мутации отклоняются; результат ограничен (по умолчанию 1000 строк, таймаут 30с).

**Параметры:**

| Параметр | Обязательно | Описание |
|----------|-------------|----------|
| `sql` | ✅ Да | Один read-only SQL-запрос ClickHouse |

<details>
<summary>📖 Пример: Недавние accepted-подключения пользователя</summary>

```json
{
  "name": "query_access_logs",
  "arguments": {
    "sql": "SELECT event_time, node_id, source_ip, dest_host, dest_ip, dest_port, action FROM access_events WHERE email = 'user123' AND event_time >= now() - INTERVAL 1 DAY ORDER BY event_time DESC LIMIT 100"
  }
}
```

</details>

---

### 📡 query_probes — Результаты внешних проберов

> Требуется scope: `probes:read`. Проберы должны быть включены в настройках панели.

Возвращает то, что внешние проберы увидели, подключаясь к вашим нодам через настоящее ядро sing-box: как выглядит подключение для клиента за конкретным провайдером. Подробности — в [гайде по проберам](probes.ru.md).

**Параметры:**

| Параметр | Обязательный | Описание |
|----------|--------------|----------|
| `view` | ❌ Нет | `probes` (точки наблюдения, по умолчанию), `nodes` (последний вердикт по инбаундам), `targets` (ресурсы чек-листа) |
| `nodeId` | ❌ Нет | Ограничить виды `nodes` / `targets` одной нодой |
| `probeId` | ❌ Нет | Ограничить результаты одним пробером |
| `hours` | ❌ Нет | Окно назад, 1–720 (по умолчанию 1). Больше 24 ч читается из часовых роллапов |
| `limit` | ❌ Нет | 1–500 (по умолчанию 100) |

Вердикты: `net_unreachable`, `handshake_failed`, `auth_rejected`, `tunnel_no_data`, `degraded`, `core_down` (отказало собственное ядро пробера, проблема на его хосте).

<details>
<summary>📖 Пример: почему жалуются на конкретную ноду</summary>

```json
{
  "name": "query_probes",
  "arguments": {
    "view": "nodes",
    "nodeId": "sample-node",
    "hours": 6
  }
}
```

</details>

---

### 👤 manage_user — Управление пользователями

> Требуется scope: `users:write`

**Доступные действия:** `create` | `update` | `delete` | `enable` | `disable` | `reset_traffic`

<details>
<summary>📖 Пример: Создать пользователя</summary>

```json
{
  "name": "manage_user",
  "arguments": {
    "action": "create",
    "userId": "user123",
    "data": {
      "username": "Иван Иванов",
      "trafficLimit": 107374182400,
      "maxDevices": 3,
      "groups": ["groupId1"]
    }
  }
}
```

</details>

---

### 🖥 manage_node — Управление серверами

> Требуется scope: `nodes:write`

**Доступные действия:** `create` | `update` | `delete` | `sync` | `setup` | `reset_status` | `update_config`

<details>
<summary>📖 Пример: Настроить ноду через SSH</summary>

```json
{
  "name": "manage_node",
  "arguments": {
    "action": "setup",
    "id": "nodeId123",
    "setupOptions": {
      "installHysteria": true,
      "setupPortHopping": true,
      "restartService": true
    }
  }
}
```

</details>

---

### 📁 manage_group — Управление группами

> Требуется scope: `nodes:write`

**Доступные действия:** `create` | `update` | `delete`

---

### 🔗 manage_cascade — Каскадные туннели

> Требуется scope: `nodes:write`

**Доступные действия:** `create` | `update` | `delete` | `deploy` | `undeploy` | `reconnect`

`data.ipVersion` (`4` или `6`, по умолчанию `4`) задаёт, как соединяются две ноды связи. При `6` подключающаяся нода идёт на IPv6 слушающей: портала для `reverse`, bridge для `forward`. Сначала укажите этот адрес через `manage_node` → `update` → `data.ipv6`. Для `mKCP` IPv6 недоступен. Клиенты по-прежнему используют IPv4.

`data.manualBridge: true` нужен для bridge, до которого панель не достаёт по SSH: панель настраивает только портал. Скрипт установки содержит ключи туннеля, поэтому он доступен в панели и REST, но не через MCP.

После проверенного деплоя `reverse` старый Xray на ноде, которая работает только как bridge, останавливается. Чтобы он продолжил работать, передайте `keepOldXray: true`.

<details>
<summary>📖 Пример: Reverse-связь по IPv6</summary>

```json
{
  "name": "manage_cascade",
  "arguments": {
    "action": "create",
    "data": {
      "name": "DE → NL по IPv6",
      "portalNodeId": "portalNodeId123",
      "bridgeNodeId": "bridgeNodeId456",
      "mode": "reverse",
      "ipVersion": 6
    }
  }
}
```

</details>

---

### 💻 execute_ssh — Выполнение команд

> Требуется scope: `nodes:write`

Выполняет shell-команду на сервере и возвращает вывод.

<details>
<summary>📖 Пример: Проверить статус сервиса</summary>

```json
{
  "name": "execute_ssh",
  "arguments": {
    "nodeId": "nodeId123",
    "command": "systemctl status hysteria-server"
  }
}
```

</details>

---

### 📦 bulk_action — Массовые действия над нодами

> Требуется scope: `nodes:write`

Меняет версию ядра Xray, синхронизирует (отправляет конфиг и перезапускает) или меняет одно поле конфига сразу на многих нодах. Тот же механизм работает во вкладке **Broadcast → Массовые действия** в панели.

**Операции (`op`):** `releases` | `fields` | `preview` | `start` | `status` | `cancel`

**Действия (`action`):** `xray_version` | `sync` | `config_patch`

**`config_patch`** меняет одно поле из фиксированного списка (его показывает `op: "fields"`):
- inbound'ы Xray: `xray.alpn` (`h3`, `h2`, `http/1.1`, `http/1.0`; только TLS-inbound'ы), `xray.fingerprint`, `xray.fingerprintPool`, `xray.flow`, dest/SNI/short ID/spiderX для Reality, пути и хосты WebSocket/gRPC/XHTTP, тонкая настройка XHTTP, `xray.fallbackDest`; `xray.connIdle` у основного inbound'а;
- ACL-правила (`aclRules`) на нодах Xray и Hysteria;
- Hysteria: `bandwidth.up`, `bandwidth.down`, `ignoreClientBandwidth`, `hopInterval`, `udpIdleTimeout`, `disableUDP`, `masquerade.proxy.url`;
- порты, адреса прослушивания, security и источник TLS, домен, Front и секреты в список не входят: для них нужен Auto Setup на ноде.

Параметры: `path`, `patchOp` (`set`, для списков также `add`/`remove`), `value`, для полей inbound'ов — `scope` (`main`, `main_extras`, `extras`) и `inboundFilter` (`transport`, `security`), для добавляемых ACL-правил — `position` (`start`/`end`). По умолчанию новые ACL-правила ставятся в начало, чтобы сработать раньше общего правила вроде `direct(all)`. Если правило ведёт в outbound, которого на ноде нет, нода пропускается.

`preview` показывает значение «было → станет» по каждой ноде и причину пропуска: поле не применимо (например, ALPN у Reality-inbound'а), inbound обслуживает Front, итог не проходит проверки формы ноды или сломается CDN-нода, для которой эта нода — origin. Если отправка конфига не удалась, старое значение возвращается (если поле за это время не меняли) и старый конфиг отправляется заново.

- Одновременно идёт только один запуск. Первая готовая нода идёт одна как пробная, остальные следуют небольшими волнами.
- После 2 ошибок новые ноды не запускаются; уже начатые доработают.
- `preview` показывает каждую ноду и причину, по которой она будет пропущена (офлайн, занята, выключена, уже на этой версии, Xray слишком старый для VLESS Encryption или mKCP-связей). `start` проверяет это заново и запускает только готовые ноды.
- `start` требует `confirm: true`. Ноды берутся из `nodeIds` (до 200) или `all: true`.
- Состояние запуска хранится в памяти и теряется при перезапуске панели.

<details>
<summary>📖 Пример: Обновить Xray на всех Xray-нодах</summary>

```json
{ "name": "bulk_action", "arguments": { "op": "preview", "action": "xray_version", "all": true, "version": "26.3.27" } }
```

```json
{ "name": "bulk_action", "arguments": { "op": "start", "action": "xray_version", "all": true, "version": "26.3.27", "confirm": true } }
```

```json
{ "name": "bulk_action", "arguments": { "op": "status" } }
```

</details>

<details>
<summary>📖 Пример: Задать ALPN на всех TLS-inbound'ах и заблокировать Китай на всех нодах</summary>

```json
{ "name": "bulk_action", "arguments": { "op": "preview", "action": "config_patch", "all": true, "path": "xray.alpn", "value": "h2,http/1.1" } }
```

```json
{ "name": "bulk_action", "arguments": { "op": "start", "action": "config_patch", "all": true, "path": "aclRules", "patchOp": "add", "value": ["reject(geoip:cn)"], "confirm": true } }
```

</details>

---

### 🖥 ssh_session — Интерактивная SSH-сессия

> Требуется scope: `nodes:write`

**Доступные действия:** `start` | `input` | `close`

---

### ⚙️ system_action — Системные операции

> Требуется scope: `sync:write`

**Доступные действия:** `sync_all` | `clear_cache` | `backup` | `kick_user`

---

### 🗺 get_topology — Топология сети

> Требуется scope: `nodes:read`

Возвращает все активные ноды и связи между ними.

---

### ❤️ health_check — Проверка состояния

> ✅ Scope не требуется

Возвращает uptime, статус синхронизации, статистику кэша, использование памяти.

---

## 📝 Готовые промпты

> Промпты — это предустановленные сценарии, которые появляются как slash-команды в Claude Desktop (например, `/panel_overview`).

| Промпт | Описание |
|--------|----------|
| 📊 `panel_overview` | Обзор системы: ноды, пользователи, здоровье |
| 🔍 `audit_nodes` | Найти проблемные ноды и предложить исправления |
| 👤 `user_report` | Детальный отчёт по конкретному пользователю |
| 🖥 `setup_new_node` | Пошаговое добавление новой ноды |
| 🔧 `troubleshoot_node` | Диагностика ноды через SSH |
| ⏰ `manage_expired_users` | Поиск и обработка истёкших пользователей |

---

## 💡 Примеры использования

### 📊 "Покажи состояние всех серверов"

AI выполнит:

| Шаг | Инструмент | Цель |
|-----|------------|------|
| 1 | `health_check` | Общее состояние |
| 2 | `query` с `resource=nodes` | Список нод |
| 3 | — | Сформирует отчёт с проблемными нодами |

---

### 👤 "Создай пользователя testuser с лимитом 50 ГБ"

AI выполнит:

```
manage_user → action=create, userId=testuser, trafficLimit=53687091200
```

---

### 🔧 "Почему нода DE-01 не работает?"

AI выполнит:

| Шаг | Инструмент | Цель |
|-----|------------|------|
| 1 | `query` с `resource=nodes`, `id=<DE-01-id>` | Получить lastError |
| 2 | `execute_ssh` с `systemctl status hysteria-server` | Проверить сервис |
| 3 | — | Проанализирует и предложит решение |

---

### 🖥 "Настрой новый сервер 192.168.1.100"

AI использует промпт `setup_new_node`:

| Шаг | Действие |
|-----|----------|
| 1 | 📋 Сбор данных (IP, домен, SSH-реквизиты) |
| 2 | 🆕 Создание ноды через `manage_node` |
| 3 | ⚙️ Автонастройка через `manage_node action=setup` |
| 4 | ✅ Проверка статуса |

---

## 🔑 Права доступа (Scopes)

| Scope | Описание | Уровень |
|-------|----------|---------|
| `mcp:enabled` | 🟢 Базовое право для MCP-доступа | Обязательно |
| `users:read` | 👁 Чтение пользователей | Чтение |
| `users:write` | ✏️ Создание, изменение, удаление | Запись |
| `nodes:read` | 👁 Чтение серверов и статистики | Чтение |
| `nodes:write` | ✏️ Управление серверами, SSH-команды | Запись |
| `stats:read` | 👁 Чтение статистики, системных логов и access-логов ClickHouse | Чтение |
| `probes:read` | 👁 Чтение результатов внешних проберов | Чтение |
| `sync:write` | ✏️ Синхронизация, бэкапы, системные операции | Запись |

---

## 🛡 Безопасность

| Рекомендация | Описание |
|--------------|----------|
| 🔒 **Безопасное хранение** | Храните API-ключи в безопасном месте |
| 🎯 **Минимум прав** | Используйте минимально необходимые права |
| 🔄 **Ротация ключей** | Периодически меняйте ключи |
| 📝 **Аудит** | Все MCP-операции логируются в системных логах панели |

---

## 📚 Источники

| Файл | Описание |
|------|----------|
| `src/services/mcpService.js` | Реестр инструментов |
| `src/routes/mcp.js` | MCP-эндпоинты |
| `src/mcp/prompts.js` | Предустановленные промпты |
| `src/locales/ru.json` | Локализация интерфейса MCP |
