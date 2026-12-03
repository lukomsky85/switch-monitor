# Switch Monitor

### Мониторинг коммутаторов, портов и сетевых устройств с уведомлениями в Telegram

**Switch Monitor** — самостоятельно размещаемая веб-панель на Python, Flask и SQLite для наблюдения за коммутаторами, серверами и другими сетевыми устройствами. Приложение объединяет ICMP/TCP/SNMP-мониторинг, контроль портов, историю MAC-адресов, интеграцию с MikroTik, журнал событий, резервное копирование и отказоустойчивую схему active-passive.

Подходит для небольшой офисной сети, провайдера, системного администратора и домашней лаборатории: не требует внешней СУБД, устанавливается как systemd-служба и работает через обычный браузер.

[Возможности](#возможности) · [Быстрый старт](#быстрый-старт) · [HA-кластер](#отказоустойчивый-ha-кластер) · [Настройка](#основные-параметры) · [English](#english-overview)

[![Tests](https://github.com/lukomsky85/switch-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/lukomsky85/switch-monitor/actions/workflows/tests.yml)
![Python 3](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite)
![Gunicorn](https://img.shields.io/badge/Gunicorn-production-499848?logo=gunicorn&logoColor=white)
![SNMP](https://img.shields.io/badge/SNMP-v1%20%2F%20v2c-2563EB)
![Telegram](https://img.shields.io/badge/Telegram-alerts%20%2F%20bot-26A5E4?logo=telegram&logoColor=white)

![Актуальная главная панель Switch Monitor: состояние устройств, фильтры, разделы «Инциденты» и «Аналитика» и меню учётной записи](docs/images/dashboard.png)

*Снимок актуальной версии интерфейса; все устройства и адреса демонстрационные.*

## Почему Switch Monitor

- **Всё необходимое в одной панели.** Доступность устройств, состояние портов, ошибки интерфейсов, клиенты, события, петли и история доступности.
- **Быстрые уведомления.** Telegram-оповещения о падении и восстановлении, перезагрузках, изменениях портов, новых и перемещённых MAC-адресах, высокой загрузке и ошибках.
- **Понятная диагностика.** SNMP-диагностика, задержка, время последней проверки, последнее изменение состояния и полный текст ошибки доступны прямо в интерфейсе.
- **Без тяжёлой инфраструктуры.** Flask, SQLite и системные утилиты; отдельные PostgreSQL, Redis или Elasticsearch не нужны.
- **Готово к production.** Gunicorn, systemd, проверки готовности, ограничение записи на standby и автоматическое обслуживание SQLite.
- **Резервное копирование из коробки.** Автоматические и ручные gzip-копии, проверка выбранного архива без восстановления, скачивание, восстановление и защитный снимок перед восстановлением.
- **Два узла без общей сетевой БД.** Локальная SQLite на каждом сервере, HTTP(S)-репликация снимков и VIP через keepalived/VRRP. Одиночный узел можно перевести в primary через веб-интерфейс после одноразовой регистрации системного помощника.

## Возможности

### Мониторинг устройств

- ICMP ping, проверка TCP-порта или SNMP-мониторинг.
- SNMP v1 и v2c: доступность, модель, uptime и перезагрузки устройства.
- Настраиваемые интервал опроса и число неудачных проверок до статуса «недоступен».
- Приоритет SNMP-диагностики: можно считать устройство недоступным, если ping проходит, но SNMP не отвечает.
- Пауза и временное обслуживание отдельных устройств.
- Родительские зависимости: при падении вышестоящего свича дочерние тревоги подавляются.
- Сводка по состояниям, поиск, фильтры, сортировка, автоматическое обновление и ручной запуск опроса.
- Фильтр «Недоступны за сутки» показывает текущие и восстановившиеся устройства со сбоями за последние 24 часа; в сведениях устройства доступно время последнего сбоя.
- Адаптивный интерфейс для компьютера и смартфона, тёмная тема и управление с клавиатуры.

### Порты, клиенты и диагностика сети

- Выбор контролируемых интерфейсов по ifIndex.
- Ручные подписи портов сохраняются в SQLite независимо от FDB/MAC-таблицы, используются в интерфейсе, сводках и Telegram-уведомлениях; исходное SNMP-описание сохраняется, а пустое поле удаляет подпись.
- Состояние портов, скорость, входящий и исходящий трафик.
- Счётчики ошибок и отброшенных пакетов с отдельными настраиваемыми порогами errors и discards. На странице портов эти метрики отображаются раздельно.
- Telegram-уведомления различают физические ошибки приёма/передачи и отброшенные кадры. При errors рекомендуется проверить кабель, разъёмы, скорость/duplex и порт; при росте только discards сообщение указывает на возможные перегрузку, заполнение буферов, Storm Control, QoS/rate limit или фильтрацию трафика и не выдаёт такое событие за повреждение кабеля. Для смешанного случая выводятся обе рекомендации.
- Настраиваемое подтверждение от 1 до 20 проблемных циклов подряд подавляет одиночные всплески; уведомление отправляется один раз на серию, а нормальный цикл сбрасывает её. При доступных IF-MIB packet counters сообщение содержит pps и процент отброшенных кадров по направлению. Значение порога discards `0` включает совместимый прежний режим с общим порогом errors + discards.
- Раздел **«Инциденты»** ведёт отдельный жизненный цикл подтверждённых проблем errors и discards: запись создаётся только после заданного числа проблемных циклов, а последующие превышения обновляют её без повторной Telegram-тревоги. В legacy-режиме ведётся один совмещённый инцидент errors + discards.
- Статусы **«Активен» → «В работе» → «Завершён»** позволяют принять проблему в работу с сохранением имени администратора и времени. Нормальный цикл автоматически завершает только соответствующий инцидент и отправляет уведомление о восстановлении, если включён параметр `notify_up`.
- Повторная серия после восстановления создаёт новую запись с номером повтора; журнал хранит длительность, последние дельты, загрузку, число циклов и первое уведомление. Фильтры по статусу, категории, свичу и порту доступны в адаптивном интерфейсе. При удалении свича открытые записи закрываются без recovery-spam, а история сохраняется.
- История MAC-адресов на портах и поиск клиента по MAC, IP, имени или комментарию.
- Адресная книга «Устройства» с фильтрами по IP и заполненности имени, поиском по MAC без разделителей, производителю, комментарию и данным MikroTik.
- Сортировка устройств по имени, MAC, производителю, числовому IPv4 и дате обновления с сохранением выбранного порядка.
- Копирование MAC, переход к поиску на свичах, безопасное редактирование специальных символов, ручное добавление, удаление и CSV-импорт.
- На смартфоне список устройств превращается в карточки с кнопками 44×44 px; на широкой таблице используется локальная прокрутка без переполнения страницы.
- Уведомления о новых устройствах и перемещении MAC между портами.
- Обнаружение возможных петель по частым перемещениям MAC-адресов.
- Интеграция с MikroTik API/API-SSL: сопоставление MAC с IP, DHCP-клиентами, именами и комментариями.
- Поддержка кодировок комментариев MikroTik: UTF-8, Windows-1251, CP866 и KOI8-R.
- Дополнительные беспроводные метрики для поддерживаемых устройств Ubiquiti airMAX.
- Приём SNMP traps для более быстрой реакции на события.

### Графики портов и рейтинг проблемных мест

- Раздел **«Аналитика»** показывает историю контролируемого порта за **24 часа, 7 и 30 дней**: среднюю и пиковую загрузку inbound/outbound, errors и discards раздельно, скорость интерфейса и подтверждённые изменения link/speed.
- За 24 часа используются детальные SNMP-замеры, а для 7/30 дней — компактные часовые агрегаты. При группировке сохраняются суммарные errors/discards и пиковая нагрузка, поэтому разовый всплеск не маскируется под постоянную перегрузку, а пики не теряются при уменьшении числа точек.
- Графики не требуют внешних JavaScript-библиотек, поддерживают подсказки, навигацию стрелками клавиатуры, табличное представление точек и адаптивную разметку для смартфона. Сводка, графики и рейтинги автоматически обновляются каждые 5 секунд без перезагрузки страницы; повторный запрос не запускается, пока предыдущий ещё выполняется, а в скрытой вкладке обновление приостанавливается.
- **Топ портов по потерям** сортирует интерфейсы по сумме errors + discards, сохраняет обе метрики раздельно и показывает среднюю/пиковую загрузку и число link-изменений. Нажатие на строку открывает график соответствующего порта.
- **Топ устройств по времени недоступности** рассчитывает длительность состояния down по `uptime_log`, включая сбой, начавшийся до выбранного периода. Длинные пропуски наблюдения ограничены двумя интервалами записи uptime: остановка самого Switch Monitor не засчитывается как многочасовой простой всей сети.
- Отрицательные дельты после сброса или переполнения SNMP-счётчиков трактуются как нулевые и не создают ложных всплесков. При удалении свича его сырые замеры, часовые агрегаты и история link/speed также удаляются; закрытая история инцидентов сохраняется.
- Детальные `port_counters` хранятся двое суток, `port_hourly` и `port_link_history` — 30 дней, `uptime_log` — 35 дней. При первом запуске после обновления существующие сырые счётчики автоматически переводятся в часовые агрегаты; повторная миграция не дублирует данные. Все новые таблицы входят в обычные резервные копии и HA-снимки SQLite.

Для интеграции графиков и рейтингов доступны аутентифицированные read-only endpoints:

```text
GET /api/analytics/port?switch_id=<id>&if_index=<ifIndex>&period=24h|7d|30d
GET /api/analytics/rankings?period=24h|7d|30d
```

### Пользователи, роли, сессии и аудит

- Веб-интерфейс использует форму входа `/login` и серверные cookie-сессии вместо обязательного постоянного Basic Auth. Для существующих API-скриптов Basic Auth сохранён, но логин и пароль проверяются уже по таблице пользователей.
- При первой миграции, если таблица пользователей пуста, `WEB_USER` и `WEB_PASS` создают начального администратора. Пароль сразу преобразуется в **PBKDF2-HMAC-SHA256 с 600 000 итераций и случайной солью**. Повторный запуск не заменяет пользователей и их пароли значениями окружения.
- Роль **администратор** открывает устройства, порты, настройки, пользователей, резервные копии, обновления и кластер. **Оператор** просматривает данные, принимает инциденты в работу, запускает ручной опрос и сохраняет подписи/выбор портов. **Наблюдатель** имеет только read-only доступ. Права проверяются сервером на каждом маршруте, а не только скрытием кнопок.
- Session cookie `sm_session` имеет `HttpOnly` и `SameSite=Lax`; при HTTPS добавляется `Secure`. В SQLite хранится только SHA-256 токена. Сессия истекает после 12 часов бездействия и имеет абсолютный предел 7 дней. В разделе **«Учётная запись»** можно сменить пароль и завершить остальные сессии.
- Не более 5 неудачных входов для пары логин/IP за 15 минут; ограничение можно изменить через `LOGIN_MAX_ATTEMPTS` и `LOGIN_WINDOW_MINUTES`.
- Раздел **«Пользователи и аудит»** позволяет создавать и отключать учётные записи, назначать роли и завершать сессии. Нельзя отключить последнего администратора или снять права со своей текущей учётной записи. Отключение вместо удаления сохраняет историю действий.
- В аудит попадают входы и неудачные попытки, выход, CRUD устройств и клиентов, порты, настройки, ACK, backup/restore, update/rollback, пользователи, сессии и кластер. Данные форм и query string не журналируются; поля паролей, community, токенов и ключей рекурсивно маскируются. Записи хранятся до 180 дней.
- Таблицы `users`, `sessions`, `login_attempts` и `audit_log` входят в обычные резервные копии и HA-снимки SQLite. Внутренние `/api/cluster/*` продолжают использовать отдельную Bearer-авторизацию и не принимают веб-сессии.

### Telegram и журнал событий

- Уведомления о падении и восстановлении устройств и портов.
- Сводные сообщения при массовых событиях, чтобы не перегружать чат.
- Тестовое сообщение и получение списка доступных чатов из интерфейса настроек.
- Команды Telegram-бота `/status`, `/down` и `/find` с ограничением списка разрешённых чатов.
- Ежедневный отчёт о состоянии сети.
- Журнал событий, поиск клиентов и графики истории доступности.

Для интеграции журнала инцидентов доступны аутентифицированные endpoints:

```text
GET  /api/incidents?status=open|active|acknowledged|resolved|all&kind=port_errors|port_discards|port_combined&q=...&limit=200
POST /api/incidents/<id>/ack
```

`limit` принимает значения от 1 до 500. Принятие в работу идемпотентно; завершённый инцидент повторно открыть через ACK нельзя. Как и остальные изменения, POST на standby отклоняется штатной read-only защитой, а снимок SQLite переносит журнал на второй узел.

### Надёжность и обслуживание

- SQLite WAL, проверка целостности и согласованные резервные копии через SQLite Online Backup API.
- Автоматические ежедневные копии, отдельное недельное и ручное хранение с retention-политикой.
- Защитные копии `pre-restore`, `pre-update`, `pre-rollback` и `pre-vacuum`.
- Экспорт и импорт конфигурации, импорт клиентов из CSV.
- Обновление из Git и откат на предыдущий коммит через веб-интерфейс.
- Последовательное обновление standby и primary с проверкой фактического коммита и перезапуска.
- Автоматические `PRAGMA optimize` и WAL checkpoint; ручной `VACUUM` по запросу.
- Production-конфигурация Gunicorn с одним worker и несколькими потоками.

### Эксплуатационная готовность

Административная страница **«Эксплуатация»** (`/operations`) собирает состояние SQLite, опроса, расписания резервных копий, фоновых задач, HA и Git в одном представлении. Сводка обновляется без перезагрузки страницы каждые 10 секунд; в скрытой вкладке запросы приостанавливаются.

- **Быстрый локальный статус.** `GET /api/operations/status` не выполняет Git fetch, Telegram- и SNMP-запросы и не обращается по HTTP к соседним HA-узлам. Сведения о соседях берутся из кэша последних heartbeat, а Git-состояние — из локального репозитория. Путь к файлу БД в API не возвращается.
- **Контроль фоновых задач.** Каждый рабочий цикл оставляет heartbeat; интерфейс показывает запуск, последнюю итерацию, завершение и последнюю ошибку. Необработанный выход потока фиксируется как остановка и не маскируется автоматическим перезапуском. Токены Telegram и логины/пароли в URL ошибок маскируются.
- **Полная проверка БД только по запросу.** Кнопка «Проверить БД» выполняет `PRAGMA integrity_check` и `PRAGMA foreign_key_check` через отдельное SQLite-подключение с `PRAGMA query_only=ON`. Содержимое базы не изменяется, повторный параллельный запуск отклоняется с HTTP 409. Результат последней проверки хранится в памяти текущего процесса; на standby разрешено такое же read-only чтение локальной реплики.
- **Проверка резервной копии без restore.** Для конкретного `.db.gz` вычисляются SHA-256 и распакованный размер, архив распаковывается во временный файл, затем выполняются `integrity_check`, проверка обязательных таблиц `switches`/`settings` и подсчёт основных записей. Рабочая БД не заменяется. Последний результат сохраняется в таблице `backup_checks` и отображается рядом с файлом; запись истории доступна только на primary.
- **Понятные статусы.** Карточки различают «Норма», «Внимание» и «Критично». На standby пауза опроса и отключённое локальное расписание копий не считаются ошибкой, а устаревшая реплика и несколько активных primary отмечаются как критические состояния.

Для автоматизации доступны endpoints:

```text
GET  /operations
GET  /api/operations/status
POST /api/operations/database-check
POST /backups/<category>/<name>/verify
POST /api/backups/<category>/<name>/verify
```

Все они требуют роль администратора. Успешная ручная проверка БД и попытка проверки существующего архива попадают в аудит как `database.check` и `backup.verify`. Ответы эксплуатационного API и health-check имеют `Cache-Control: no-store`.

Health-check разделены по назначению, при этом прежние URL сохранены:

| URL | Назначение |
|---|---|
| `/healthz/live` | Liveness процесса без проверки БД, опроса и HA; всегда не требует авторизации |
| `/healthz` | Прежняя проверка watchdog опроса; возвращает 503 при зависании |
| `/healthz/ready` | Readiness для keepalived: читаемая БД на любом узле и свежий опрос на primary |

### Если коммутатор не отдаёт MAC-таблицу

На странице **«Порты»** можно вручную подписать любой полученный интерфейс: например, `Аплинк на ядро` или `Кабинет 12`. Для этого не нужны FDB и MAC-адреса. Подписи не перезаписываются при SNMP-опросе, входят в обычные резервные копии БД и реплицируются на standby вместе со снимком SQLite.

Кнопка **«Диагностика»** отдельно проверяет `sysDescr`, `GETBULK`, Q-BRIDGE (`dot1qTpFdbPort`), BRIDGE (`dot1dTpFdbPort`) и соответствие `dot1dBasePortIfIndex → ifIndex`. Если стандартные таблицы пусты, причина может быть не в доступности SNMP, а в ограничениях прошивки, представлении SNMP (view/ACL), отсутствии поддерживаемой MIB или необходимости читать FDB в контексте отдельных VLAN. Для точного вывода нужны модель, версия прошивки и результат этой диагностики.

**SSH в текущей версии не используется и SSH-пароли не сохраняются.** Для ручной диагностики можно подключиться к коммутатору по SSH и выполнить команду просмотра FDB из документации производителя (синтаксис зависит от модели и прошивки). Автоматический SSH-опрос целесообразно добавлять только под конкретное устройство: нужен отдельный read-only аккаунт или ключ, строгая проверка host key и разбор вывода с учётом пагинации и вариантов CLI. SSH может помочь получить фирменную FDB, но не исправляет ошибки SNMP сам по себе.

## Быстрый старт

### Автоматическая установка на Linux

Поддерживаются системы с `apt`, `dnf` или `yum`. Установщик создаёт виртуальное окружение, пользователя службы, конфигурацию и systemd-unit.

```bash
git clone https://github.com/lukomsky85/switch-monitor.git
cd switch-monitor
sudo bash install.sh
```

Можно запустить установку одиночного узла без интерактивного меню:

```bash
sudo bash install.sh single 8080
```

После установки:

- программа находится в `/opt/switch-monitor`;
- база данных и резервные копии — в `/var/lib/switch-monitor`;
- параметры и сгенерированный пароль — в `/etc/switch-monitor.env`;
- веб-интерфейс доступен на `http://IP_СЕРВЕРА:8080`.

```bash
systemctl status switch-monitor
journalctl -u switch-monitor -f
curl http://127.0.0.1:8080/healthz/live
curl http://127.0.0.1:8080/healthz/ready
```

### Запуск вручную

```bash
git clone https://github.com/lukomsky85/switch-monitor.git
cd switch-monitor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

export WEB_USER=admin
export WEB_PASS='ЗАДАЙТЕ_СИЛЬНЫЙ_ПАРОЛЬ'
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

gunicorn --config gunicorn.conf.py app:app
```

Откройте `http://127.0.0.1:8080`. Для локального теста также возможен запуск `python app.py`, но для постоянной работы рекомендуется Gunicorn.

> **Важно:** не используйте пароль по умолчанию `admin/admin` в рабочей сети. Задайте `WEB_PASS` и `SECRET_KEY` до первого запуска. После миграции пароль начального администратора меняется в разделе **«Учётная запись»**, а не повторной записью `WEB_PASS`: переменные окружения применяются только при пустой таблице пользователей.

## Автоматические тесты и CI

Тестовый набор использует временную SQLite-базу и отдельный каталог резервных копий для каждой проверки и не изменяет рабочий `monitor.db`. Внешние SNMP- и Telegram-запросы не выполняются. Покрыты миграции и идемпотентный backfill, SNMP-дельты и сбросы счётчиков, подтверждение errors/discards, жизненный цикл инцидентов, API, CSRF, standby read-only, межузловая авторизация и SHA-256/целостность HA-снимков. Отдельная security-группа проверяет матрицу ролей, Basic Auth по БД, cookie-флаги, idle/absolute expiry, завершение сессий, rate limit, защиту последнего администратора и маскирование секретов. Эксплуатационные тесты проверяют liveness/readiness, RBAC, `no-store`, отсутствие пути к БД и внешних запросов в быстрой сводке, блокировку параллельного `integrity_check`, heartbeat и маскирование URL-секретов, коды ошибок API, аудит, сохранение результата проверки архива и неизменность рабочей БД. Chromium-проверки открывают настоящие страницы входа, аналитики и эксплуатации на мобильной и desktop-ширине, проверяют вход/выход, права наблюдателя, оси, отсутствие переполнения, tooltip, автообновление и ручной запуск полной проверки SQLite.

```bash
pip install -r requirements.txt -r requirements-dev.txt

# Unit и integration, без браузера
python -m pytest -m 'not browser' -q

# Браузерные проверки интерфейса
python -m playwright install --with-deps chromium
python -m pytest -m browser -q

# Весь набор
python -m pytest -q
```

Workflow **Tests** в `.github/workflows/tests.yml` запускает обе группы при каждом `push` и Pull Request. Для повторяющихся запусков одной ветки предыдущий незавершённый workflow отменяется, а зависимости Python кэшируются.

## Структура проекта

`app.py` остаётся совместимой точкой запуска, а реализация разделена на доменные модули пакета `switch_monitor`:

```text
switch-monitor/
├── app.py                      # python app.py; экспортирует app для Gunicorn
├── gunicorn.conf.py            # production worker и запуск фоновых задач
├── install.sh                  # установка программы, пакета и шаблонов
├── cluster_enable.py           # root-owned помощник включения HA
├── requirements.txt
├── requirements-dev.txt       # pytest и Playwright для разработки
├── pytest.ini
├── tests/                     # временная SQLite, API/HA и Chromium-проверки
├── .github/workflows/tests.yml # CI при каждом push и Pull Request
└── switch_monitor/
    ├── config.py               # переменные окружения, пути, лимиты, DEFAULTS
    ├── extensions.py           # единый Flask-объект
    ├── bootstrap.py            # подключение guards, Jinja и маршрутов
    ├── state.py                # разделяемые примитивы состояния
    ├── db.py                   # SQLite, миграции схемы и настройки
    ├── security.py             # сессии, RBAC, Basic Auth и CSRF
    ├── users.py                # PBKDF2, пользователи и серверные сессии
    ├── audit.py                # аудит действий и маскирование секретов
    ├── cluster.py              # HA, репликация и standby read-only
    ├── backups.py              # копии, проверка архивов и восстановление
    ├── operations.py           # локальная эксплуатационная сводка и read-only проверка БД
    ├── updates.py              # Git-предпросмотр, обновление и откат
    ├── snmp.py                 # BER, SNMP GET/GETNEXT/GETBULK и walk
    ├── network.py              # FDB, клиенты, traps, MikroTik и Ubiquiti
    ├── monitoring.py           # опрос устройств, порты и обслуживание БД
    ├── incidents.py            # жизненный цикл и история портовых инцидентов
    ├── analytics.py            # графики портов, часовые агрегаты и рейтинги
    ├── topology.py             # зависимости, maintenance и uptime
    ├── notifications.py        # очередь и доставка Telegram-уведомлений
    ├── reports.py              # Telegram-бот, отчёты и обнаружение петель
    ├── oui.py                  # определение производителя по OUI
    ├── presentation.py         # иконки, события и Jinja-функции
    ├── runtime.py              # однократный запуск фоновых потоков
    ├── routes/                 # веб-маршруты по предметным областям
    └── templates/              # файловые Jinja-шаблоны
```

Маршруты регистрируются на общем Flask-объекте без Blueprint-префиксов: существующие URL и имена endpoint'ов сохраняются. При ручном копировании или повторном запуске установщика нужно передавать репозиторий целиком, включая каталог `switch_monitor` с подкаталогами `routes` и `templates`; одного `app.py` недостаточно.

## Отказоустойчивый HA-кластер

Switch Monitor использует схему **active-passive**:

1. keepalived назначает виртуальный IP текущему primary-узлу;
2. только primary выполняет опрос и принимает изменения;
3. standby работает в режиме read-only;
4. standby периодически получает согласованный SQLite-снимок по HTTP(S);
5. SHA-256 подтверждает целостность реплики;
6. health-check `/healthz/ready` помогает увести неисправный primary в FAULT;
7. контролируемый switchover перед переключением принудительно синхронизирует standby.

NFS и sshfs для общей SQLite-базы не используются: у каждого узла собственное локальное хранилище.

### Переход одиночного узла в кластер через кнопку

В разделе **«Настройки → Кластер»** доступна кнопка **«Перейти в режим кластера»**. Она открывает форму с параметрами:

- свободный VIP в локальной сети;
- маска VIP в битах, по умолчанию `24`;
- сетевой интерфейс или автоматическое определение;
- IP будущего standby-узла, который можно указать позже.

После подтверждения приложение показывает состояние операции, а системная служба устанавливает или настраивает `keepalived`, создаёт VRRP-конфигурацию, включает primary-режим и перезапускает Switch Monitor. Секреты не возвращаются в браузер: `CLUSTER_SECRET` и `VRRP_PASS` создаются или повторно используются из `/etc/switch-monitor.env`.

> **Для существующей установки требуется одноразовая регистрация помощника.** Обычное Git-обновление меняет приложение, но не создаёт root-службы. Скачайте актуальный репозиторий целиком, включая `app.py`, `install.sh`, `cluster_enable.py` и каталог `switch_monitor/`, затем запустите установщик в одиночном режиме с текущим портом:
>
> ```bash
> sudo bash install.sh single 8080
> ```
>
> Если используется другой порт, укажите его вместо `8080`. Этот запуск обновляет файлы и регистрирует помощник, но сам не включает кластер. После перезапуска кнопка станет доступна.

Безопасность включения обеспечивается отдельной схемой:

- `cluster_enable.py` устанавливается как root-owned `/usr/local/sbin/switch-monitor-cluster-enable`;
- веб-пользователь не может изменить код помощника или передать ему произвольную командную строку;
- приложение создаёт только ограниченный JSON-запрос без секретов;
- `switch-monitor-cluster.path` запускает одноразовую root-службу `switch-monitor-cluster-enable.service`;
- VIP, маска, VRID, интерфейс и IP standby проверяются и приложением, и самим помощником;
- кластерный режим приложения включается только после успешного запуска `keepalived`.

### Установка двух узлов

На первом сервере:

```bash
sudo bash install.sh master 8080
```

На втором сервере:

```bash
sudo bash install.sh slave IP_PRIMARY 8080
```

Установщик запросит VIP и параметры кластера. Между узлами необходимы:

- TCP-порт приложения, по умолчанию `8080`;
- VRRP — **IP protocol 112**, а не UDP/112;
- пользователи, роли и серверные сессии переносятся SQLite-репликацией; при самой первой настройке пустого standby начальные `WEB_USER`/`WEB_PASS` должны совпадать с primary до получения первого снимка.

При подключении standby к primary, настроенному кнопкой, параметры `CLUSTER_SECRET` и `VRRP_PASS` доступны администратору в `/etc/switch-monitor.env` на primary. Передавайте их только по защищённому каналу и не публикуйте в issues, скриншотах или журнале.

Для мгновенных SNMP traps настраивайте отправку на VIP кластера. Изменения конфигурации выполняйте через VIP текущего primary.

## Обновление и откат

При установке укажите URL Git-репозитория и ветку `main`; по умолчанию предлагается публичный HTTPS-адрес `https://github.com/lukomsky85/switch-monitor.git`. **Для публичного репозитория токен не нужен.** Git-запросы выполняются неинтерактивно: приложение не запрашивает и не сохраняет учётные данные, а при ошибке доступа показывает сообщение вместо зависания. Для приватного репозитория заранее настройте неинтерактивный SSH-доступ.

Перед применением в разделе **Настройки → Система** отображаются текущий и целевой коммиты, список новых коммитов, изменённые и переименованные файлы, сводка `git diff`, а также предупреждения об обновлении зависимостей и повторном запуске установщика. Повторная проверка не перезагружает страницу. Применяется именно показанный коммит: если remote успел измениться, приложение потребует обновить предпросмотр.

Перед изменением кода приложение создаёт резервную копию и проверяет отсутствие незакоммиченных локальных изменений. Разрешён только fast-forward; расхождение локальной и удалённой веток блокирует операцию. В HA-режиме сначала обновляется и перезапускается standby, затем primary; недоступный или неподтвердивший обновление standby останавливает операцию.

Перед рабочим обновлением рекомендуется дополнительно скачать свежую резервную копию через страницу «Резервные копии».

## Основные параметры

| Переменная | По умолчанию | Назначение |
|---|---:|---|
| `PORT` | `8080` | TCP-порт веб-интерфейса |
| `WEB_USER` | `admin` | Логин начального администратора при пустой таблице пользователей |
| `WEB_PASS` | `admin` | Его начальный пароль; обязательно заменить, в БД хранится только PBKDF2-хэш |
| `SECRET_KEY` | случайный при каждом запуске | Ключ Flask для flash-cookie; для production задать постоянный |
| `SESSION_IDLE_HOURS` | `12` | Бездействие до истечения серверной сессии |
| `SESSION_DAYS` | `7` | Абсолютный срок серверной сессии |
| `LOGIN_MAX_ATTEMPTS` | `5` | Неудачных входов до временной блокировки |
| `LOGIN_WINDOW_MINUTES` | `15` | Окно подсчёта неудачных входов |
| `DB_PATH` | `monitor.db` рядом с приложением | Путь к локальной SQLite-базе |
| `BACKUP_DIR` | `backups` рядом с БД | Каталог резервных копий |
| `BACKUP_INTERVAL_HOURS` | `24` | Интервал автоматического копирования |
| `BACKUP_KEEP_DAILY` | `7` | Количество ежедневных копий |
| `BACKUP_KEEP_WEEKLY` | `4` | Количество недельных копий |
| `BACKUP_KEEP_MANUAL` | `20` | Количество ручных копий |
| `TRUSTED_HOSTS` | пусто | Доверенные Host для reverse-proxy, через запятую |
| `MONITOR_STALE_AFTER` | `0` | Watchdog активного опроса; `0` выбирает автоматический предел `3 × interval + 60 с` |
| `DB_MAINTENANCE_INTERVAL` | `86400` | Интервал обслуживания SQLite в секундах |
| `GUNICORN_THREADS` | `8` | Число потоков единственного worker |
| `SNMP_TRAP_PORT` | `162` | UDP-порт приёма SNMP traps |
| `CLUSTER_ENABLED` | `0` | Включение HA-режима |
| `CLUSTER_PEERS` | пусто | URL соседних узлов через запятую |
| `CLUSTER_SECRET` | генерируется при настройке | Общий Bearer-секрет внутренних запросов кластера |
| `VRRP_PASS` | генерируется при настройке кнопкой | Пароль VRRP; сохраняется только в root-only env-файле |
| `CLUSTER_REPLICATION_INTERVAL` | `30` | Интервал репликации в секундах |

Не публикуйте значения `WEB_PASS`, `SECRET_KEY`, `CLUSTER_SECRET`, SNMP community или токены Telegram в репозитории и скриншотах.

## Типовые сценарии

- контроль доступности офисных коммутаторов и точек доступа;
- наблюдение за аплинками и важными портами;
- быстрый поиск порта, к которому подключён клиент;
- уведомления администратору в Telegram;
- обнаружение нестабильных устройств и возможных петель;
- мониторинг небольшой сети без развёртывания тяжёлой observability-платформы;
- резервный узел с VIP для повышения доступности панели мониторинга.

## Безопасная эксплуатация

- До первого запуска задайте сильный `WEB_PASS` и постоянный случайный `SECRET_KEY`; затем выдайте каждому сотруднику отдельную учётную запись с минимально необходимой ролью.
- Не выставляйте панель напрямую в интернет без HTTPS и дополнительной сетевой защиты. HTTPS включает флаг `Secure` у session cookie.
- При reverse-proxy настройте HTTPS и корректно укажите `TRUSTED_HOSTS`.
- Ограничьте доступ к SNMP и MikroTik API по сети и используйте отдельные учётные записи с минимально необходимыми правами.
- Храните резервные копии вне сервера с ограниченным доступом: они содержат конфигурацию мониторинга, PBKDF2-хэши пользователей и историю аудита.
- Не перемещайте `cluster_enable.py` в каталог, доступный веб-пользователю на запись, и не запускайте его через общие права `sudo`; штатный установщик использует root-owned helper и отдельный systemd path.
- Текущая версия поддерживает SNMP v1/v2c; SNMPv3 пока не реализован.

## English overview

**Switch Monitor** is a lightweight, self-hosted network switch and device monitoring dashboard built with Python, Flask and SQLite. It provides ICMP, TCP and SNMP v1/v2c checks, watched switch ports, traffic and error counters, MAC-address history, MikroTik integration, Telegram alerts and bot commands, uptime history, configuration export, compressed backups and safe restore.

The dashboard includes a 24-hour outage filter that keeps recovered devices in the results and shows the latest outage timestamp in the device details.

Authentication supports individual administrator, operator and viewer accounts, server-side expiring sessions, PBKDF2-HMAC-SHA256 password hashes, login rate limiting and role checks on every protected mutation. The first `WEB_USER`/`WEB_PASS` pair bootstraps an administrator only when no users exist. Administrators can disable accounts, revoke sessions and inspect a secret-redacted audit trail. Existing API clients may still use Basic Auth against the user database, while cluster endpoints retain separate Bearer authentication. Users, sessions and audit records are included in SQLite backups and HA replicas.

The responsive device directory includes filters, separator-insensitive MAC search, numeric IPv4 sorting, vendor and MikroTik metadata, safe editing, CSV import and compact mobile cards. Search results keep their padding aligned on desktop while wide tables scroll locally on smaller screens.

Administrators can assign persistent per-ifIndex port labels even when the switch exposes no FDB/MAC table. Labels override SNMP descriptions in the UI, port summaries and Telegram alerts without destroying the original descriptions; clearing a field restores automatic naming. Built-in diagnostics distinguish general SNMP availability from Q-BRIDGE/BRIDGE FDB support and bridge-port mapping. SSH is not currently used for polling or credential storage: a vendor-specific SSH fallback would require a read-only account or key, strict host-key verification and firmware-aware CLI parsing.

Port-counter alerts distinguish physical receive/transmit errors from discarded frames, and the ports page displays errors and discards separately. Errors point administrators to cabling, connectors, speed/duplex negotiation and the physical port. Discards-only alerts instead suggest checking congestion, buffer exhaustion, Storm Control, QoS/rate limiting or traffic filtering rather than incorrectly treating the event as cable damage. Mixed events include both recommendations. Separate thresholds and configurable confirmation over 1–20 consecutive bad cycles suppress isolated bursts; one alert is sent per series and a normal cycle resets it. When IF-MIB packet counters are available, alerts include packets per second and per-direction discard percentages. Setting the discard threshold to `0` restores the legacy combined errors + discards threshold.

The responsive **Incidents** journal adds a persistent lifecycle on top of those confirmed series. An incident is opened only after the configured confirmation cycles; later bad cycles update the same record without another Telegram alert. Errors and discards have independent incidents, while legacy mode uses one combined record. Administrators can move an active incident to **acknowledged / in progress**, storing the authenticated username and timestamp. A normal cycle resolves only the matching incident and emits a recovery notification when `notify_up` is enabled. A later recurrence creates a separate history row with a recurrence number, preserving its duration, latest counter deltas, load, cycle count and initial alert. Deleting a switch closes its open records without recovery spam but retains the history. Authenticated `GET /api/incidents` supports status, kind, text and limit filters, and `POST /api/incidents/<id>/ack` acknowledges an incident; standby write protection applies to the API as well.

The **Analytics** page provides 24-hour, 7-day and 30-day port history with inbound/outbound averages and peaks, separate errors and discards, link speed and confirmed link/speed changes. Detailed samples cover the last 24 hours, while compact hourly aggregates retain totals and peaks for longer periods. Interactive SVG charts include tooltips, keyboard navigation, a tabular data view and mobile layouts without external chart libraries. The summary, charts and rankings refresh in place every five seconds, with overlapping-request protection and paused updates in hidden tabs. Port rankings identify recurring errors/discards and link instability; device rankings calculate actual downtime within observed intervals and cap observation gaps so a stopped monitor is not reported as a network-wide outage. Counter resets cannot create negative deltas. Raw counters are retained for two days, hourly and link history for 30 days, and uptime samples for 35 days; existing counters are backfilled once during the automatic migration. Authenticated read-only APIs are available at `GET /api/analytics/port?switch_id=<id>&if_index=<ifIndex>&period=24h|7d|30d` and `GET /api/analytics/rankings?period=24h|7d|30d`.

For production deployments, Switch Monitor includes a Gunicorn configuration and a systemd installer. Its optional active-passive HA mode uses keepalived/VRRP, a local SQLite database on each node and authenticated HTTP(S) snapshot replication — no shared NFS or sshfs database is required. Cluster-aware Git updates and rollback, readiness checks, standby read-only mode and controlled switchover help keep the monitoring service manageable and resilient.

The administrator-only **Operations** page provides a fast local summary of SQLite, polling, backup scheduling, background-thread heartbeats, cached HA peer state and the local Git checkout without Git fetch, Telegram, SNMP or peer HTTP requests. A manual query-only database check runs full `integrity_check` and `foreign_key_check` with concurrent-run protection. Individual `.db.gz` archives can be verified in a temporary file — including SHA-256, SQLite integrity and required tables — without restoring or replacing the live database; the latest result is stored in `backup_checks`. `/healthz/live` is a separate process liveness endpoint, while the existing `/healthz` and `/healthz/ready` retain their previous behavior.

Public HTTPS updates require no token and run without interactive Git prompts. Before applying an update, the dashboard previews the exact target commit, commit messages, changed files and diff summary, with dependency and installer warnings. Diverged branches are blocked instead of being merged automatically.

A single node can become the cluster primary from **Settings → Cluster**. The setup form accepts a free VIP, prefix length, network interface and optional standby IP. A root-owned helper registered by the installer performs the system changes; the web application only submits a validated JSON request and never receives the generated cluster secrets. Existing installations must rerun the updated installer once in `single` mode with their current port to register this helper before the button becomes available.

**Project structure:** `app.py` remains the compatible entry point, while the `switch_monitor` package separates configuration, SQLite, authentication, HA, backups, Git updates, SNMP, network integrations, monitoring, notifications, reports and runtime startup. Web handlers live in `switch_monitor/routes/`, and Jinja templates live in `switch_monitor/templates/`. Routes share one Flask object without Blueprint prefixes, preserving existing URLs and endpoint names. Copy or install the whole repository, including the package and both subdirectories; `app.py` alone is no longer sufficient.

**Tests and CI:** install `requirements-dev.txt` and run `python -m pytest -q`, or select `-m 'not browser'` / `-m browser`. Each test uses a temporary SQLite database and backup directory. The suite covers migrations, SNMP deltas, incidents, authenticated APIs, HA snapshot integrity, RBAC, session expiry, login throttling, secret redaction, operational diagnostics, backup verification without restore and real Chromium login/logout, responsive layouts and manual database checks. GitHub Actions runs both groups on every push and pull request.

**Quick start:**

```bash
git clone https://github.com/lukomsky85/switch-monitor.git
cd switch-monitor
sudo bash install.sh
```

The installer supports Debian/Ubuntu and RHEL-compatible distributions with `apt`, `dnf` or `yum`. See the Russian sections above for HA setup, environment variables, security recommendations and operational commands.

## Участие в разработке

Сообщения об ошибках и предложения по функциям можно отправлять через [Issues](https://github.com/lukomsky85/switch-monitor/issues). Для изменений создайте отдельную ветку и Pull Request. В описании укажите сценарий использования, шаги проверки и влияние на существующую конфигурацию или HA-кластер.

Если проект оказался полезен, поставьте звезду репозиторию — так его проще найти другим администраторам.
