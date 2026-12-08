"""Конфигурация окружения, ограничения и неизменяемые параметры приложения."""
import os
import platform
import re
import socket

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = PROJECT_ROOT
OUI_FILE = os.path.join(PROJECT_ROOT, "oui.csv")

DB_PATH = os.environ.get("DB_PATH", os.path.join(PROJECT_ROOT, "monitor.db"))


WEB_USER = os.environ.get("WEB_USER", "admin")


WEB_PASS = os.environ.get("WEB_PASS", "admin")


PORT = int(os.environ.get("PORT", "8080"))


STORM_N = int(os.environ.get("STORM_THRESHOLD", "5"))      # больше стольких событий за цикл — одно сводное сообщение


FLAP_N = 3                                                 # столько падений за час = «нестабильная связь»


EVENTS_KEEP_DAYS = int(os.environ.get("EVENTS_KEEP_DAYS", "90"))


TRUSTED_HOSTS = {h.strip().lower() for h in os.environ.get("TRUSTED_HOSTS", "").split(",") if h.strip()}
# Сколько reverse-proxy стоит перед приложением (0 — прямой доступ). При значении > 0 реальный IP клиента,
# схема https и Host берутся из X-Forwarded-* (werkzeug ProxyFix). Не включайте без прокси: заголовки подделываются.
try:
    TRUST_PROXY_HOPS = max(0, min(5, int(os.environ.get("TRUST_PROXY_HOPS", "0") or 0)))
except ValueError:
    TRUST_PROXY_HOPS = 0
# Принудительный флаг Secure у cookie сессии (если TLS завершается на прокси без TRUST_PROXY_HOPS).
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0").strip() == "1"


TS_FMT = "%Y-%m-%d %H:%M:%S"


MT_ENC_LABELS = (("auto", "Авто (UTF-8, иначе Windows-1251)"), ("cp1251", "Windows-1251"),
                 ("cp866", "DOS (CP866)"), ("koi8-r", "KOI8-R"), ("utf-8", "UTF-8"))


MT_ENCODINGS = tuple(k for k, _ in MT_ENC_LABELS)


HIST_MAX_PER_PORT = int(os.environ.get("HISTORY_MAX_PER_PORT", "30"))   # порты с большим числом MAC (аплинки) не запоминаем


HIST_KEEP_DAYS = int(os.environ.get("MAC_HISTORY_DAYS", "90"))


TOPOLOGY_REFRESH = max(60, int(os.environ.get("TOPOLOGY_REFRESH_SEC", "300")))


BACKUP_DIR = os.environ.get("BACKUP_DIR", os.path.join(os.path.dirname(DB_PATH), "backups"))


BACKUP_INTERVAL_HOURS = max(1, int(os.environ.get("BACKUP_INTERVAL_HOURS", "24")))


BACKUP_KEEP_DAILY = max(1, int(os.environ.get("BACKUP_KEEP_DAILY", "7")))


BACKUP_KEEP_WEEKLY = max(0, int(os.environ.get("BACKUP_KEEP_WEEKLY", "4")))


BACKUP_KEEP_MANUAL = max(1, int(os.environ.get("BACKUP_KEEP_MANUAL", "20")))


BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.db\.gz$")


BACKUP_CATEGORIES = {"daily": BACKUP_KEEP_DAILY, "weekly": BACKUP_KEEP_WEEKLY, "manual": BACKUP_KEEP_MANUAL}


DEFAULTS = {
    "tg_token": "",
    "tg_chat": "",
    "tg_proxy": "",      # http://host:port | https://... | socks5://user:pass@host:port
    "interval": "30",    # секунд между проверками
    "threshold": "3",    # сколько неудачных проверок подряд = «упал»
    "notify_up": "1",    # сообщать о восстановлении
    "snmp_strict": "1",  # 1 = если SNMP молчит, свич считается недоступным, даже когда пингуется
    "mt_enabled": "0",   # интеграция с MikroTik: IP и имена клиентов по MAC
    "mt_host": "",
    "mt_port": "8728",   # API (8728) или API-SSL (8729)
    "mt_tls": "0",
    "mt_user": "",
    "mt_pass": "",
    "mt_refresh": "60",  # секунд между обновлениями ARP/DHCP
    "mt_encoding": "auto",  # кодировка комментариев/имён на MikroTik
    "mac_history": "1",  # запоминать, какие клиенты (MAC) были на каких портах
    "mac_refresh": "60", # как часто читать таблицу MAC со свичей, сек
    # ── Новые возможности (v2) ──
    "notify_new_device": "0",    # уведомлять о новых MAC на портах свичей
    "notify_moved_device": "1",  # уведомлять, когда MAC переехал между портами
    "new_device_quiet_h": "24", # часов: MAC «новый», если не появлялся в истории за это окно
    "moved_device_quiet_m": "30", # минут: не чаще раза в N минут на свич, чтобы не спамить
    "loop_detect": "1",          # детектор петель по «прыгающим» MAC
    "loop_window_min": "60",     # минут: окно для детекции
    "loop_jumps": "4",            # переключений между портами за окно = подозрение на петлю
    "loop_quiet_h": "6",         # часов: не чаще раза в N часов на свич (иначе спам)
    "port_counters": "1",        # собирать счётчики трафика и ошибок по SNMP
    "port_err_threshold": "10",  # новых физических ошибок за цикл = тревога
    "port_discard_threshold": "10",  # discards за цикл; 0 = прежний общий порог errors+discards
    "port_deep_diag": "1",            # при проблеме порта точечно читать доп. счётчики (broadcast/multicast, unknown protos)
    "port_discard_quiet_background": "0",  # не уведомлять о фоновых discards (доля < 0,05%, < 5 кадров/с, загрузка < 20%)
    "port_alert_cycles": "2",    # подтверждать рост несколькими циклами, сообщать один раз на серию
    "port_speed_alert": "90",    # % от ifSpeed: загрузка выше этого порога = предупреждение
    # ── Новые возможности (v3) ──
    "parent_suppress": "1",       # если родитель упал — не спамить тревогами о дочерних
    "tg_bot_enabled": "0",       # принимать команды бота (/status /down /find)
    "tg_bot_poll": "5",           # секунд между getUpdates
    "tg_bot_allowed": "",        # chat_id через запятую, кому разрешены команды (пусто = tg_chat)
    "daily_report": "1",         # ежедневный отчёт в Telegram
    "daily_report_hour": "9",    # час отправки (0-23)
    "uptime_track": "1",         # писать историю доступности для графиков
    "uptime_resolution": "5",    # минут: как часто писать точку в uptime_log (не чаще)
    # ── Syslog: приёмник выключен, пока администратор явно его не включит ──
    "syslog_enabled": "0",
    "syslog_bind": "0.0.0.0",
    "syslog_port": "1514",       # непривилегированный порт по умолчанию
    "syslog_protocol": "udp",   # udp | tcp | both
    "syslog_keep_days": "30",
    "syslog_max_rows": "100000",
    "syslog_notify": "0",
    "syslog_notify_level": "4", # warning и важнее (severity <= 4)
    "syslog_notify_unknown": "0",
    "syslog_notify_per_min": "5",
    # ── Обновление через Git ──
    "auto_update": "0",          # автоматически проверять и применять обновления
    "update_check_interval_h": "6",  # часов между проверками (при auto_update=1)
}


CLUSTER_ENABLED = os.environ.get("CLUSTER_ENABLED", "0").strip() == "1"


CLUSTER_NODE_ID = os.environ.get("CLUSTER_NODE_ID", "").strip() or socket.gethostname()


CLUSTER_PEERS = tuple(p.strip().rstrip("/") for p in os.environ.get("CLUSTER_PEERS", "").split(",") if p.strip())


CLUSTER_SECRET = os.environ.get("CLUSTER_SECRET", "").strip()


CLUSTER_ROLE_FILE = os.environ.get(
    "CLUSTER_ROLE_FILE", os.path.join(os.path.dirname(DB_PATH), "cluster-role"))


CLUSTER_SWITCHOVER_FILE = os.environ.get(
    "CLUSTER_SWITCHOVER_FILE", os.path.join(os.path.dirname(DB_PATH), "cluster-switchover"))


CLUSTER_ENABLE_REQUEST = os.environ.get(
    "CLUSTER_ENABLE_REQUEST", os.path.join(os.path.dirname(DB_PATH), "cluster-enable.request"))


CLUSTER_ENABLE_STATUS = os.environ.get(
    "CLUSTER_ENABLE_STATUS", os.path.join(os.path.dirname(DB_PATH), "cluster-enable-status.json"))


CLUSTER_ENABLE_HELPER = os.environ.get(
    "CLUSTER_ENABLE_HELPER", "/usr/local/sbin/switch-monitor-cluster-enable")


CLUSTER_ENABLE_PATH_UNIT = os.environ.get(
    "CLUSTER_ENABLE_PATH_UNIT", "/etc/systemd/system/switch-monitor-cluster.path")


CLUSTER_REPLICATION_INTERVAL = max(5, int(os.environ.get("CLUSTER_REPLICATION_INTERVAL", "30")))


CLUSTER_REPLICATION_TIMEOUT = max(5, int(os.environ.get("CLUSTER_REPLICATION_TIMEOUT", "60")))


CLUSTER_REPLICATION_STALE_AFTER = max(30, int(os.environ.get(
    "CLUSTER_REPLICATION_STALE_AFTER", str(max(90, CLUSTER_REPLICATION_INTERVAL * 3)))))


CLUSTER_MAX_SNAPSHOT_BYTES = int(os.environ.get("CLUSTER_MAX_SNAPSHOT_BYTES", str(2 * 1024 ** 3)))


CLUSTER_TLS_VERIFY = os.environ.get("CLUSTER_TLS_VERIFY", "1").strip() != "0"


MONITOR_STALE_AFTER = max(0, int(os.environ.get("MONITOR_STALE_AFTER", "0")))


DB_MAINTENANCE_INTERVAL = max(3600, int(os.environ.get("DB_MAINTENANCE_INTERVAL", "86400")))


HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?$")


IS_WIN = platform.system().lower() == "windows"


MAX_WATCH_PORTS = 64


PORT_LABEL_MAX = 80


MAX_IF_INDEX = 2147483647


CONFIG_FIELDS = ("name", "ip", "check_type", "port", "enabled",
                 "snmp_community", "snmp_version", "watch_ports", "mt_uplink", "uplink_ports",
                 "snmp_v3_user", "snmp_v3_level", "snmp_v3_auth_protocol",
                 "snmp_v3_priv_protocol", "snmp_v3_context")
