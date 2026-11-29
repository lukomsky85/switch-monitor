# Switch Monitor

### Мониторинг коммутаторов, портов и сетевых устройств с уведомлениями в Telegram

**Switch Monitor** — самостоятельно размещаемая веб-панель на Python, Flask и SQLite для наблюдения за коммутаторами, серверами и другими сетевыми устройствами. Приложение объединяет ICMP/TCP/SNMP-мониторинг, контроль портов, историю MAC-адресов, интеграцию с MikroTik, журнал событий, резервное копирование и отказоустойчивую схему active-passive.

Подходит для небольшой офисной сети, провайдера, системного администратора и домашней лаборатории: не требует внешней СУБД, устанавливается как systemd-служба и работает через обычный браузер.

[Возможности](#возможности) · [Быстрый старт](#быстрый-старт) · [HA-кластер](#отказоустойчивый-ha-кластер) · [Настройка](#основные-параметры) · [English](#english-overview)

![Python 3](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite)
![Gunicorn](https://img.shields.io/badge/Gunicorn-production-499848?logo=gunicorn&logoColor=white)
![SNMP](https://img.shields.io/badge/SNMP-v1%20%2F%20v2c-2563EB)
![Telegram](https://img.shields.io/badge/Telegram-alerts%20%2F%20bot-26A5E4?logo=telegram&logoColor=white)

## Почему Switch Monitor

- **Всё необходимое в одной панели.** Доступность устройств, состояние портов, ошибки интерфейсов, клиенты, события, петли и история доступности.
- **Быстрые уведомления.** Telegram-оповещения о падении и восстановлении, перезагрузках, изменениях портов, новых и перемещённых MAC-адресах, высокой загрузке и ошибках.
- **Понятная диагностика.** SNMP-диагностика, задержка, время последней проверки, последнее изменение состояния и полный текст ошибки доступны прямо в интерфейсе.
- **Без тяжёлой инфраструктуры.** Flask, SQLite и системные утилиты; отдельные PostgreSQL, Redis или Elasticsearch не нужны.
- **Готово к production.** Gunicorn, systemd, проверки готовности, ограничение записи на standby и автоматическое обслуживание SQLite.
- **Резервное копирование из коробки.** Автоматические и ручные gzip-копии, скачивание, восстановление и защитный снимок перед восстановлением.
- **Два узла без общей сетевой БД.** Локальная SQLite на каждом сервере, HTTP(S)-репликация снимков и VIP через keepalived/VRRP.

## Возможности

### Мониторинг устройств

- ICMP ping, проверка TCP-порта или SNMP-мониторинг.
- SNMP v1 и v2c: доступность, модель, uptime и перезагрузки устройства.
- Настраиваемые интервал опроса и число неудачных проверок до статуса «недоступен».
- Приоритет SNMP-диагностики: можно считать устройство недоступным, если ping проходит, но SNMP не отвечает.
- Пауза и временное обслуживание отдельных устройств.
- Родительские зависимости: при падении вышестоящего свича дочерние тревоги подавляются.
- Сводка по состояниям, поиск, фильтры, сортировка, автоматическое обновление и ручной запуск опроса.
- Адаптивный интерфейс для компьютера и смартфона, тёмная тема и управление с клавиатуры.

### Порты, клиенты и диагностика сети

- Выбор контролируемых интерфейсов по ifIndex.
- Состояние портов, скорость, входящий и исходящий трафик.
- Счётчики ошибок и отброшенных пакетов, предупреждения о превышении порогов.
- История MAC-адресов на портах и поиск клиента по MAC, IP, имени или комментарию.
- Уведомления о новых устройствах и перемещении MAC между портами.
- Обнаружение возможных петель по частым перемещениям MAC-адресов.
- Интеграция с MikroTik API/API-SSL: сопоставление MAC с IP, DHCP-клиентами, именами и комментариями.
- Поддержка кодировок комментариев MikroTik: UTF-8, Windows-1251, CP866 и KOI8-R.
- Дополнительные беспроводные метрики для поддерживаемых устройств Ubiquiti airMAX.
- Приём SNMP traps для более быстрой реакции на события.

### Telegram и журнал событий

- Уведомления о падении и восстановлении устройств и портов.
- Сводные сообщения при массовых событиях, чтобы не перегружать чат.
- Тестовое сообщение и получение списка доступных чатов из интерфейса настроек.
- Команды Telegram-бота `/status`, `/down` и `/find` с ограничением списка разрешённых чатов.
- Ежедневный отчёт о состоянии сети.
- Журнал событий, поиск клиентов и графики истории доступности.

### Надёжность и обслуживание

- SQLite WAL, проверка целостности и согласованные резервные копии через SQLite Online Backup API.
- Автоматические ежедневные копии, отдельное недельное и ручное хранение с retention-политикой.
- Защитные копии `pre-restore`, `pre-update`, `pre-rollback` и `pre-vacuum`.
- Экспорт и импорт конфигурации, импорт клиентов из CSV.
- Обновление из Git и откат на предыдущий коммит через веб-интерфейс.
- Последовательное обновление standby и primary с проверкой фактического коммита и перезапуска.
- Автоматические `PRAGMA optimize` и WAL checkpoint; ручной `VACUUM` по запросу.
- Production-конфигурация Gunicorn с одним worker и несколькими потоками.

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

> **Важно:** не используйте пароль по умолчанию `admin/admin` в рабочей сети. Задайте `WEB_PASS` и `SECRET_KEY` до запуска.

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
- одинаковые учётные данные веб-интерфейса на обоих узлах, чтобы вход через VIP не менялся после failover.

Для мгновенных SNMP traps настраивайте отправку на VIP кластера. Изменения конфигурации выполняйте через VIP текущего primary.

## Обновление и откат

При установке укажите URL Git-репозитория и ветку `main`. После этого в разделе настроек доступны проверка обновлений, применение конкретного коммита и откат.

Перед изменением кода приложение создаёт резервную копию и проверяет отсутствие незакоммиченных локальных изменений. В HA-режиме сначала обновляется и перезапускается standby, затем primary; недоступный или неподтвердивший обновление standby останавливает операцию.

Перед рабочим обновлением рекомендуется дополнительно скачать свежую резервную копию через страницу «Резервные копии».

## Основные параметры

| Переменная | По умолчанию | Назначение |
|---|---:|---|
| `PORT` | `8080` | TCP-порт веб-интерфейса |
| `WEB_USER` | `admin` | Пользователь Basic Auth |
| `WEB_PASS` | `admin` | Пароль; обязательно заменить |
| `SECRET_KEY` | случайный при каждом запуске | Ключ Flask; для production задать постоянный |
| `DB_PATH` | `monitor.db` рядом с приложением | Путь к локальной SQLite-базе |
| `BACKUP_DIR` | `backups` рядом с БД | Каталог резервных копий |
| `BACKUP_INTERVAL_HOURS` | `24` | Интервал автоматического копирования |
| `BACKUP_KEEP_DAILY` | `7` | Количество ежедневных копий |
| `BACKUP_KEEP_WEEKLY` | `4` | Количество недельных копий |
| `BACKUP_KEEP_MANUAL` | `20` | Количество ручных копий |
| `TRUSTED_HOSTS` | пусто | Доверенные Host для reverse-proxy, через запятую |
| `MONITOR_STALE_AFTER` | `0` | Watchdog активного опроса; `0` отключает проверку зависания |
| `DB_MAINTENANCE_INTERVAL` | `86400` | Интервал обслуживания SQLite в секундах |
| `GUNICORN_THREADS` | `8` | Число потоков единственного worker |
| `SNMP_TRAP_PORT` | `162` | UDP-порт приёма SNMP traps |
| `CLUSTER_ENABLED` | `0` | Включение HA-режима |
| `CLUSTER_PEERS` | пусто | URL соседних узлов через запятую |
| `CLUSTER_SECRET` | пусто | Общий Bearer-секрет внутренних запросов кластера |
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

- Задайте сильный `WEB_PASS` и постоянный случайный `SECRET_KEY`.
- Не выставляйте панель напрямую в интернет без HTTPS и дополнительной сетевой защиты.
- При reverse-proxy настройте HTTPS и корректно укажите `TRUSTED_HOSTS`.
- Ограничьте доступ к SNMP и MikroTik API по сети и используйте отдельные учётные записи с минимально необходимыми правами.
- Храните резервные копии вне сервера: они содержат конфигурацию мониторинга.
- Текущая версия поддерживает SNMP v1/v2c; SNMPv3 пока не реализован.

## English overview

**Switch Monitor** is a lightweight, self-hosted network switch and device monitoring dashboard built with Python, Flask and SQLite. It provides ICMP, TCP and SNMP v1/v2c checks, watched switch ports, traffic and error counters, MAC-address history, MikroTik integration, Telegram alerts and bot commands, uptime history, configuration export, compressed backups and safe restore.

For production deployments, Switch Monitor includes a Gunicorn configuration and a systemd installer. Its optional active-passive HA mode uses keepalived/VRRP, a local SQLite database on each node and authenticated HTTP(S) snapshot replication — no shared NFS or sshfs database is required. Cluster-aware Git updates and rollback, readiness checks, standby read-only mode and controlled switchover help keep the monitoring service manageable and resilient.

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
