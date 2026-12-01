#!/usr/bin/env python3
"""
Switch Monitor — простой мониторинг свичей с веб-интерфейсом и уведомлениями в Telegram.

Запуск:  python app.py     (по умолчанию http://0.0.0.0:8080, логин/пароль admin/admin — смените!)
Переменные окружения: PORT, WEB_USER, WEB_PASS, SECRET_KEY, DB_PATH,
STORM_THRESHOLD (по умолч. 5), EVENTS_KEEP_DAYS (90), TRUSTED_HOSTS (host1,host2 — для reverse-proxy)
"""
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import random
import secrets
import platform
import re
import shutil
import signal
import socket
import ssl
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import quote, urlparse

import requests
from flask import (Flask, Response, flash, jsonify, redirect, render_template,
                   request, send_file, url_for)
from jinja2 import DictLoader
from markupsafe import Markup

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitor.db"))
WEB_USER = os.environ.get("WEB_USER", "admin")
WEB_PASS = os.environ.get("WEB_PASS", "admin")
PORT = int(os.environ.get("PORT", "8080"))
STORM_N = int(os.environ.get("STORM_THRESHOLD", "5"))      # больше стольких событий за цикл — одно сводное сообщение
FLAP_N = 3                                                 # столько падений за час = «нестабильная связь»
EVENTS_KEEP_DAYS = int(os.environ.get("EVENTS_KEEP_DAYS", "90"))
TRUSTED_HOSTS = {h.strip().lower() for h in os.environ.get("TRUSTED_HOSTS", "").split(",") if h.strip()}
TS_FMT = "%Y-%m-%d %H:%M:%S"
MT_ENC_LABELS = (("auto", "Авто (UTF-8, иначе Windows-1251)"), ("cp1251", "Windows-1251"),
                 ("cp866", "DOS (CP866)"), ("koi8-r", "KOI8-R"), ("utf-8", "UTF-8"))
MT_ENCODINGS = tuple(k for k, _ in MT_ENC_LABELS)


def decode_text(b, enc="auto"):
    """Текст от устройств приходит байтами: WinBox пишет русские комментарии в Windows-1251, а не в UTF-8.
    «auto»: корректный UTF-8 берём как есть, иначе считаем Windows-1251."""
    if enc in ("", "auto", None):
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return b.decode("cp1251", "replace")
    return b.decode(enc, "replace")
HIST_MAX_PER_PORT = int(os.environ.get("HISTORY_MAX_PER_PORT", "30"))   # порты с большим числом MAC (аплинки) не запоминаем
HIST_KEEP_DAYS = int(os.environ.get("MAC_HISTORY_DAYS", "90"))

# Резервные копии хранятся отдельно от БД и не попадают внутрь самого снимка.
BACKUP_DIR = os.environ.get("BACKUP_DIR", os.path.join(os.path.dirname(DB_PATH), "backups"))
BACKUP_INTERVAL_HOURS = max(1, int(os.environ.get("BACKUP_INTERVAL_HOURS", "24")))
BACKUP_KEEP_DAILY = max(1, int(os.environ.get("BACKUP_KEEP_DAILY", "7")))
BACKUP_KEEP_WEEKLY = max(0, int(os.environ.get("BACKUP_KEEP_WEEKLY", "4")))
BACKUP_KEEP_MANUAL = max(1, int(os.environ.get("BACKUP_KEEP_MANUAL", "20")))
BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.db\.gz$")
BACKUP_CATEGORIES = {"daily": BACKUP_KEEP_DAILY, "weekly": BACKUP_KEEP_WEEKLY, "manual": BACKUP_KEEP_MANUAL}
_backup_lock = threading.RLock()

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
    "port_err_threshold": "10",  # новых ошибок за цикл = тревога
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
    # ── Обновление через Git ──
    "auto_update": "0",          # автоматически проверять и применять обновления
    "update_check_interval_h": "6",  # часов между проверками (при auto_update=1)
}

# ───────────────────────── Кластер (active-passive HA) ─────────────────────────
# У каждого узла своя ЛОКАЛЬНАЯ SQLite-БД. keepalived/VRRP единолично назначает
# роль MASTER, а standby забирает согласованные снимки БД у primary по HTTP(S).
# Общая БД на NFS/sshfs не используется: она исчезала вместе с мастером и не
# обеспечивала надёжные блокировки SQLite/WAL на сетевой файловой системе.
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
_db_maintenance_lock = threading.Lock()
_db_maintenance_state = {
    "last_attempt": "", "last_success": "", "last_vacuum": "",
    "last_error": "", "last_duration_sec": 0.0,
}
_cluster_role_cache = {"role": "UNKNOWN", "ts": 0.0}
_cluster_primary_since = time.monotonic()
_cluster_peer_cache = {}
_cluster_replication_lock = threading.Lock()
_cluster_replication_mono = {"last_attempt": 0.0, "last_success": 0.0}
_cluster_replication = {
    "last_attempt": "", "last_success": "", "last_error": "",
    "source": "", "bytes": 0, "snapshots": 0, "last_snapshot_sha256": "",
}
_cluster_switchover_lock = threading.Lock()
_cluster_switchover_in_progress = False
_cluster_enable_lock = threading.Lock()
MONITOR_WAKE = threading.Event()

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?$")
IS_WIN = platform.system().lower() == "windows"

app = Flask(__name__)
_sk = os.environ.get("SECRET_KEY", "")
# secret_key нужен только для flash-сообщений; без заданного ключа берём случайный (не «change-me-please»)
app.secret_key = _sk if _sk and _sk != "change-me-please" else secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # лимит файла импорта


# ───────────────────────── Защита от CSRF ─────────────────────────
@app.before_request
def csrf_guard():
    """Авторизация Basic браузер подставляет сам, поэтому чужая страница могла бы слать POST от вашего имени.
    Браузеры всегда добавляют Origin/Referer к таким запросам — сверяем их с адресом, по которому открыта программа."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    src = request.headers.get("Origin") or request.headers.get("Referer")
    if not src:
        return None                           # curl / скрипты — не браузер
    host = (urlparse(src).netloc or "").lower()
    ok = {request.host.lower()} | TRUSTED_HOSTS
    fwd = request.headers.get("X-Forwarded-Host")
    if fwd:
        ok.add(fwd.split(",")[0].strip().lower())
    if host not in ok:
        return Response("Запрос отклонён (CSRF): чужой источник. Для reverse-proxy задайте TRUSTED_HOSTS.", 403)
    return None


@app.before_request
def standby_write_guard():
    """Изменения принимает только primary, иначе локальные БД узлов разойдутся."""
    if request.path in ("/api/cluster/replicate", "/api/cluster/update/apply") and request.method == "POST":
        return None                          # внутренние Bearer endpoints; изменения кода/реплики контролирует primary
    if request.method not in ("GET", "HEAD", "OPTIONS") and _cluster_switchover_in_progress:
        msg = "Выполняется контролируемый switchover; изменения временно приостановлены."
        if request.path.startswith("/api/"):
            return jsonify(ok=False, err=msg), 409
        return Response(msg, 409)
    if (request.method in ("GET", "HEAD", "OPTIONS") or not CLUSTER_ENABLED
            or cluster_am_i_primary()):
        return None
    msg = "Этот узел — standby (read-only). Изменения выполняйте через VIP текущего primary."
    if request.path.startswith("/api/"):
        return jsonify(ok=False, err=msg), 409
    return Response(msg, 409)


# ───────────────────────── БД ─────────────────────────
def q(sql, args=(), one=False):
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, args)
        rows = cur.fetchall()
        c.commit()
        if one:
            return rows[0] if rows else None
        return rows
    finally:
        c.close()


def init_db():
    c = sqlite3.connect(DB_PATH)
    c.execute("PRAGMA journal_mode=WAL")      # читатели не блокируют писателей — меньше «database is locked»
    c.executescript("""
    CREATE TABLE IF NOT EXISTS switches(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        ip TEXT NOT NULL,
        check_type TEXT NOT NULL DEFAULT 'ping',
        port INTEGER,
        enabled INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'unknown',
        fail_count INTEGER NOT NULL DEFAULT 0,
        last_check TEXT,
        last_change TEXT
    );
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, text TEXT
    );
    CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
    CREATE TABLE IF NOT EXISTS outbox(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, text TEXT
    );
    CREATE TABLE IF NOT EXISTS port_clients(
        switch_id INTEGER, if_index INTEGER, mac TEXT, vlan INTEGER, first_seen TEXT, last_seen TEXT,
        PRIMARY KEY(switch_id, if_index, mac)
    );
    CREATE INDEX IF NOT EXISTS port_clients_mac ON port_clients(mac);
    CREATE TABLE IF NOT EXISTS port_labels(
        switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
        label TEXT NOT NULL, updated TEXT NOT NULL,
        PRIMARY KEY(switch_id, if_index)
    );
    CREATE TABLE IF NOT EXISTS clients(
        mac TEXT PRIMARY KEY, ip TEXT, name TEXT, comment TEXT, iface TEXT, updated TEXT
    );
    CREATE TABLE IF NOT EXISTS port_counters(
        switch_id INTEGER, if_index INTEGER, ts TEXT,
        in_octets INTEGER, out_octets INTEGER,
        in_errors INTEGER, out_errors INTEGER,
        in_discards INTEGER, out_discards INTEGER,
        speed_bps INTEGER,
        PRIMARY KEY(switch_id, if_index, ts)
    );
    CREATE INDEX IF NOT EXISTS port_counters_sw ON port_counters(switch_id, if_index, ts);
    CREATE TABLE IF NOT EXISTS mac_moves(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, switch_id INTEGER, mac TEXT, if_index INTEGER, vlan INTEGER
    );
    CREATE INDEX IF NOT EXISTS mac_moves_sm ON mac_moves(switch_id, mac, ts);
    CREATE TABLE IF NOT EXISTS uptime_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER, ts TEXT, ok INTEGER, latency_ms INTEGER
    );
    CREATE INDEX IF NOT EXISTS uptime_log_sw ON uptime_log(switch_id, ts);
    """)
    cols = {r[1] for r in c.execute("PRAGMA table_info(switches)")}
    for col, ddl in (("snmp_community", "TEXT"), ("snmp_version", "INTEGER DEFAULT 1"),
                     ("watch_ports", "TEXT"), ("port_state", "TEXT"), ("last_uptime", "INTEGER"),
                     ("last_error", "TEXT"), ("snmp_warn", "INTEGER DEFAULT 0"),
                     ("snmp_fail", "INTEGER DEFAULT 0"), ("mt_uplink", "TEXT"),
                     # v3: зависимости и обслуживание
                     ("parent_id", "INTEGER"), ("maintenance_until", "TEXT"),
                     ("last_latency_ms", "INTEGER"),
                     # v6: Ubiquiti wireless stats (JSON)
                     ("ubnt_state", "TEXT")):
        if col not in cols:
            c.execute(f"ALTER TABLE switches ADD COLUMN {col} {ddl}")
    c.execute("UPDATE clients SET name='' WHERE name LIKE '%' || char(65533) || '%'")
    c.execute("UPDATE clients SET comment='' WHERE comment LIKE '%' || char(65533) || '%'")
    ccols = {r[1] for r in c.execute("PRAGMA table_info(clients)")}
    for col in ("mt_port", "host_ts"):
        if col not in ccols:
            c.execute(f"ALTER TABLE clients ADD COLUMN {col} TEXT")
    # Чистим mac_moves старше 7 дней — для детекции петель хватит недели
    c.execute("DELETE FROM mac_moves WHERE ts < ?",
              ((datetime.now() - timedelta(days=7)).strftime(TS_FMT),))
    # Чистим счётчики старше 30 дней — для графиков достаточно
    c.execute("DELETE FROM port_counters WHERE ts < ?",
              ((datetime.now() - timedelta(days=30)).strftime(TS_FMT),))
    # Чистим uptime_log старше 35 дней (за пределами 30-дневного графика)
    c.execute("DELETE FROM uptime_log WHERE ts < ?",
              ((datetime.now() - timedelta(days=35)).strftime(TS_FMT),))
    c.commit()
    c.close()


def get_settings():
    s = dict(DEFAULTS)
    for r in q("SELECT key, value FROM settings"):
        s[r["key"]] = r["value"]
    return s


def set_setting(key, value):
    q("INSERT INTO settings(key, value) VALUES(?, ?) "
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ───────────────────────── Кластер: VRRP-роль и HTTP-репликация ─────────────────────────
_CLUSTER_VERSION = "v5-ha-watchdog"
_CLUSTER_STARTED = now()


def _my_ip():
    """Локальный IP-адрес — для отображения в списке узлов."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:  # noqa: BLE001
        return "127.0.0.1"


def _cluster_role():
    """Текущее состояние VRRP. Только файл notify-скрипта keepalived задаёт роль."""
    global _cluster_primary_since
    if not CLUSTER_ENABLED:
        return "MASTER"
    if time.monotonic() - _cluster_role_cache["ts"] < 1:
        return _cluster_role_cache["role"]
    try:
        with open(CLUSTER_ROLE_FILE, encoding="ascii") as f:
            role = f.read(32).strip().upper()
        if role not in ("MASTER", "BACKUP", "FAULT", "STOP", "DELETED"):
            role = "UNKNOWN"
    except (OSError, ValueError):
        role = "UNKNOWN"                 # fail closed: до notify от keepalived не опрашиваем сеть
    previous = _cluster_role_cache["role"]
    _cluster_role_cache.update(role=role, ts=time.monotonic())
    if role != previous and role == "MASTER":
        _cluster_primary_since = time.monotonic()
        MONITOR_WAKE.set()             # не ждём старый интервал сна после повышения standby
    return role


def cluster_am_i_primary():
    """True только на VRRP MASTER. Одиночный узел всегда primary."""
    return not CLUSTER_ENABLED or _cluster_role() == "MASTER"


def cluster_replication_status():
    """Свежесть последнего успешного снимка; на primary входящая реплика не требуется."""
    out = dict(_cluster_replication)
    required = CLUSTER_ENABLED and not cluster_am_i_primary()
    success_ts = _cluster_replication_mono["last_success"]
    attempt_ts = _cluster_replication_mono["last_attempt"]
    age = max(0, int(time.monotonic() - success_ts)) if success_ts else None
    attempt_age = max(0, int(time.monotonic() - attempt_ts)) if attempt_ts else None
    stale = required and (age is None or age > CLUSTER_REPLICATION_STALE_AFTER)
    out.update(
        required=required, age_sec=age, last_attempt_age_sec=attempt_age,
        max_age_sec=CLUSTER_REPLICATION_STALE_AFTER, stale=stale,
        healthy=not stale, in_progress=_cluster_replication_lock.locked(),
    )
    return out


def cluster_auth(f):
    """Отдельная авторизация межузловых запросов, не зависящая от пароля веб-UI."""
    @wraps(f)
    def wrapper(*a, **kw):
        if not CLUSTER_ENABLED or not CLUSTER_SECRET:
            return jsonify(ok=False, err="кластер или CLUSTER_SECRET не настроены"), 503
        supplied = request.headers.get("Authorization", "")
        expected = "Bearer " + CLUSTER_SECRET
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            return jsonify(ok=False, err="недействительный cluster token"), 401
        return f(*a, **kw)
    return wrapper


def _cluster_local_info():
    db_ready = True
    db_error = ""
    try:
        q("SELECT count(*) FROM sqlite_master", one=True)
    except Exception as e:  # noqa: BLE001
        db_ready = False
        db_error = str(e)
    return {
        "node_id": CLUSTER_NODE_ID,
        "hostname": socket.gethostname(),
        "ip": _my_ip(),
        "is_primary": cluster_am_i_primary(),
        "vrrp_role": _cluster_role(),
        "version": _CLUSTER_VERSION,
        "started_at": _CLUSTER_STARTED,
        "git_commit": git_current_commit(),
        "db_ready": db_ready,
        "db_error": db_error,
        "replication": cluster_replication_status(),
    }


def _cluster_get(peer, path, stream=False, timeout=None):
    if not CLUSTER_SECRET:
        raise RuntimeError("CLUSTER_SECRET не задан")
    return requests.get(
        peer.rstrip("/") + path,
        headers={"Authorization": "Bearer " + CLUSTER_SECRET},
        stream=stream,
        timeout=timeout or (3, CLUSTER_REPLICATION_TIMEOUT),
        verify=CLUSTER_TLS_VERIFY,
    )


def _cluster_post(peer, path, timeout=None, payload=None):
    if not CLUSTER_SECRET:
        raise RuntimeError("CLUSTER_SECRET не задан")
    return requests.post(
        peer.rstrip("/") + path,
        headers={"Authorization": "Bearer " + CLUSTER_SECRET},
        json=payload,
        timeout=timeout or (3, CLUSTER_REPLICATION_TIMEOUT * 2 + 15),
        verify=CLUSTER_TLS_VERIFY,
    )


def _cluster_poll_peers(force=False):
    """Обновляет heartbeat; на standby забирает снимок у единственного primary."""
    primary_peers = []
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            r.raise_for_status()
            info = r.json()
            if not info.get("node_id") or info["node_id"] == CLUSTER_NODE_ID:
                raise ValueError("сосед вернул пустой или совпадающий node_id")
            if info.get("db_ready") is False:
                raise ValueError("локальная БД соседа недоступна: " + info.get("db_error", ""))
            info.update(_seen=time.time(), _received=now(), _error="")
            _cluster_peer_cache[peer] = info
            if info.get("is_primary"):
                primary_peers.append(peer)
        except Exception as e:  # noqa: BLE001 — сосед недоступен, локальная БД остаётся рабочей
            old = dict(_cluster_peer_cache.get(peer, {}))
            old["_error"] = str(e)
            _cluster_peer_cache[peer] = old
    if cluster_am_i_primary():
        return False
    if not primary_peers:
        if force:
            _cluster_replication["last_error"] = f"{now()} — доступный primary не найден"
        return False
    if len(primary_peers) > 1:
        _cluster_replication["last_error"] = f"{now()} — несколько primary; репликация приостановлена"
        return False
    return _cluster_replicate(primary_peers[0], force=force)


def _cluster_apply_snapshot(path):
    """Применяет снимок транзакционно, не подменяя файлы работающей WAL-БД."""
    src = sqlite3.connect(path, timeout=30)
    dst = None
    try:
        errors = [r[0] for r in src.execute("PRAGMA integrity_check")]
        if errors != ["ok"]:
            raise ValueError("повреждённый снимок SQLite: " + "; ".join(errors[:3]))
        tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"switches", "settings"}.issubset(tables):
            raise ValueError("снимок не является БД Switch Monitor")
        dst = sqlite3.connect(DB_PATH, timeout=30)
        dst.execute("PRAGMA busy_timeout=30000")
        src.backup(dst)               # Online Backup API: читатели видят старое или новое состояние целиком
        dst.commit()
        local_errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
        if local_errors != ["ok"]:
            raise ValueError("локальная БД после репликации повреждена")
    finally:
        src.close()
        if dst is not None:
            dst.close()


def _cluster_replicate(peer, force=False):
    """Скачивает и применяет снимок; force ждёт текущую репликацию и делает новую."""
    if force:
        acquired = _cluster_replication_lock.acquire(timeout=CLUSTER_REPLICATION_TIMEOUT)
    else:
        acquired = _cluster_replication_lock.acquire(blocking=False)
    if not acquired:
        return False
    tmp = ""
    try:
        if cluster_am_i_primary():
            return False
        _cluster_replication["last_attempt"] = now()
        _cluster_replication_mono["last_attempt"] = time.monotonic()
        fd, tmp = tempfile.mkstemp(prefix=".replica-", dir=os.path.dirname(DB_PATH))
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "wb") as out:
            with _cluster_get(peer, "/api/cluster/snapshot", stream=True) as r:
                r.raise_for_status()
                expected_sha = r.headers.get("X-SHA256", "").lower()
                if len(expected_sha) != 64:
                    raise ValueError("primary не вернул SHA-256 снимка")
                length = int(r.headers.get("Content-Length", "0") or 0)
                if length > CLUSTER_MAX_SNAPSHOT_BYTES:
                    raise ValueError("снимок превышает CLUSTER_MAX_SNAPSHOT_BYTES")
                for chunk in r.iter_content(1024 * 1024):
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > CLUSTER_MAX_SNAPSHOT_BYTES:
                        raise ValueError("поток снимка превышает установленный лимит")
                    out.write(chunk)
                    digest.update(chunk)
        if not size or not hmac.compare_digest(digest.hexdigest(), expected_sha):
            raise ValueError("SHA-256 снимка не совпал")
        _cluster_replication.update(source=peer, bytes=size, last_error="")
        if digest.hexdigest() == _cluster_replication["last_snapshot_sha256"]:
            _cluster_replication["last_success"] = now()
            _cluster_replication_mono["last_success"] = time.monotonic()
            return True
        if not cluster_am_i_primary():
            _cluster_apply_snapshot(tmp)
            _cluster_replication.update(
                last_success=now(), last_error="", last_snapshot_sha256=digest.hexdigest(),
                snapshots=_cluster_replication["snapshots"] + 1)
            _cluster_replication_mono["last_success"] = time.monotonic()
            print(f"cluster: реплика от {peer} применена ({size} байт)")
            return True
        return False
    except Exception as e:  # noqa: BLE001 — ошибка репликации не должна остановить standby
        _cluster_replication["last_error"] = f"{now()} — {e}"
        print("cluster replication error:", e)
        return False
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        _cluster_replication_lock.release()


def cluster_status():
    """Локальный узел + последнее состояние HTTP-соседей, без записей в БД."""
    me = _cluster_local_info()
    me.update(last_heartbeat=now(), age_sec=0, alive=True, is_me=True,
              error=me.get("db_error", ""))
    out = [me]
    alive_ttl = max(15, CLUSTER_REPLICATION_INTERVAL * 3)
    for peer in CLUSTER_PEERS:
        cached = dict(_cluster_peer_cache.get(peer, {}))
        seen = cached.get("_seen", 0)
        age = max(0, int(time.time() - seen)) if seen else -1
        out.append({
            "node_id": cached.get("node_id") or urlparse(peer).netloc,
            "hostname": cached.get("hostname") or urlparse(peer).hostname or peer,
            "ip": cached.get("ip") or urlparse(peer).hostname or "",
            "last_heartbeat": cached.get("_received", ""),
            "age_sec": age,
            "is_primary": bool(cached.get("is_primary")),
            "vrrp_role": cached.get("vrrp_role", "UNKNOWN"),
            "alive": age >= 0 and age < alive_ttl,
            "is_me": False,
            "version": cached.get("version", ""),
            "started_at": cached.get("started_at", ""),
            "git_commit": cached.get("git_commit", ""),
            "db_ready": cached.get("db_ready", False),
            "db_error": cached.get("db_error", ""),
            "replication": cached.get("replication", {}),
            "error": cached.get("_error", ""),
        })
    return out


def cluster_switchover_target():
    """Живой VRRP BACKUP с читаемой БД и свежей репликой; heartbeat запрашивается заново."""
    if not CLUSTER_PEERS:
        raise RuntimeError("не настроен ни один соседний узел")
    candidates = []
    errors = []
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            r.raise_for_status()
            info = r.json()
            node = info.get("node_id") or urlparse(peer).netloc
            if info.get("is_primary"):
                raise RuntimeError(f"{node} тоже сообщает PRIMARY — обнаружен split-brain")
            if info.get("vrrp_role") != "BACKUP":
                raise RuntimeError(f"{node} имеет состояние {info.get('vrrp_role', 'UNKNOWN')}, нужно BACKUP")
            if not info.get("db_ready"):
                raise RuntimeError(f"{node}: локальная БД не готова")
            replication = info.get("replication") or {}
            if replication.get("stale") or not replication.get("healthy"):
                age = replication.get("age_sec")
                age_text = "копии ещё не было" if age is None else f"возраст {age} с"
                raise RuntimeError(f"{node}: реплика устарела ({age_text})")
            candidates.append((peer, info))
        except Exception as e:  # noqa: BLE001
            if "split-brain" in str(e):
                raise
            errors.append(str(e))
    if not candidates:
        raise RuntimeError("нет готового standby: " + "; ".join(errors))
    candidates.sort(key=lambda item: item[1]["replication"].get("age_sec")
                    if item[1]["replication"].get("age_sec") is not None else 10 ** 9)
    return candidates[0]


def cluster_force_peer_sync(peer):
    """Standby обязан получить новый снимок непосредственно перед освобождением primary."""
    r = _cluster_post(peer, "/api/cluster/replicate")
    try:
        info = r.json()
    except ValueError:
        info = {}
    if r.status_code != 200 or not info.get("ok"):
        raise RuntimeError("принудительная репликация не удалась: " +
                           (info.get("err") or f"HTTP {r.status_code}"))
    replication = info.get("replication") or {}
    if replication.get("stale") or not replication.get("healthy"):
        raise RuntimeError("standby после синхронизации всё ещё имеет устаревшую реплику")
    return info


def cluster_release_primary():
    """Плановый switchover: track-script keepalived временно уводит узел в FAULT."""
    if not CLUSTER_ENABLED or not cluster_am_i_primary():
        return False
    fd, tmp = tempfile.mkstemp(prefix=".switchover-", dir=os.path.dirname(DB_PATH))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(now() + "\n")
        os.replace(tmp, CLUSTER_SWITCHOVER_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return True


def cluster_loop():
    while True:
        try:
            _cluster_poll_peers()
        except Exception as e:  # noqa: BLE001
            print("cluster peer error:", e)
        time.sleep(CLUSTER_REPLICATION_INTERVAL)


# ───────────────────────── Резервные копии ─────────────────────────
def _backup_file(category, name):
    """Безопасный путь к существующей копии без возможности path traversal."""
    if category not in BACKUP_CATEGORIES or not BACKUP_NAME_RE.fullmatch(name):
        raise ValueError("некорректное имя резервной копии")
    root = os.path.realpath(os.path.join(BACKUP_DIR, category))
    path = os.path.realpath(os.path.join(root, name))
    if os.path.dirname(path) != root:
        raise ValueError("некорректное имя резервной копии")
    if not os.path.isfile(path):
        raise FileNotFoundError("резервная копия не найдена")
    return path


def _prune_backups_locked(category):
    keep = BACKUP_CATEGORIES[category]
    directory = os.path.join(BACKUP_DIR, category)
    files = [os.path.join(directory, n) for n in os.listdir(directory)
             if BACKUP_NAME_RE.fullmatch(n)]
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    for path in files[keep:]:
        try:
            os.unlink(path)
        except OSError:
            pass


def _newest_backup(category):
    directory = os.path.join(BACKUP_DIR, category)
    try:
        files = [os.path.join(directory, n) for n in os.listdir(directory)
                 if BACKUP_NAME_RE.fullmatch(n)]
    except OSError:
        return None
    return max(files, key=os.path.getmtime) if files else None


def _format_bytes(size):
    value = float(size)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if value < 1024 or unit == "ГБ":
            return f"{value:.0f} {unit}" if unit == "Б" else f"{value:.1f} {unit}"
        value /= 1024


def list_backups():
    out = []
    for category in BACKUP_CATEGORIES:
        directory = os.path.join(BACKUP_DIR, category)
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if not BACKUP_NAME_RE.fullmatch(name):
                continue
            path = os.path.join(directory, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            out.append({
                "id": f"{category}/{name}", "category": category, "name": name,
                "size": st.st_size, "size_human": _format_bytes(st.st_size),
                "created": datetime.fromtimestamp(st.st_mtime).strftime(TS_FMT),
                "age_sec": max(0, int(time.time() - st.st_mtime)),
            })
    out.sort(key=lambda b: b["created"], reverse=True)
    return out


def create_backup(category="manual", reason="manual"):
    """Согласованный SQLite online-backup, gzip и атомарная публикация файла."""
    if category not in ("daily", "manual"):
        raise ValueError("некорректная категория резервной копии")
    reason = re.sub(r"[^a-z0-9-]", "", reason.lower())[:24] or "manual"
    with _backup_lock:
        directory = os.path.join(BACKUP_DIR, category)
        os.makedirs(directory, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        name = f"switch-monitor-{stamp}-{reason}.db.gz"
        final = os.path.join(directory, name)
        fd_db, tmp_db = tempfile.mkstemp(prefix=".backup-db-", dir=BACKUP_DIR)
        os.close(fd_db)
        fd_gz, tmp_gz = tempfile.mkstemp(prefix=".backup-gz-", dir=BACKUP_DIR)
        os.close(fd_gz)
        try:
            src = sqlite3.connect(DB_PATH, timeout=30)
            dst = sqlite3.connect(tmp_db)
            try:
                src.backup(dst)
                dst.commit()
                errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
                if errors != ["ok"]:
                    raise ValueError("integrity_check: " + "; ".join(errors[:3]))
            finally:
                dst.close()
                src.close()
            with open(tmp_db, "rb") as raw, gzip.open(tmp_gz, "wb", compresslevel=6) as packed:
                shutil.copyfileobj(raw, packed, 1024 * 1024)
            os.replace(tmp_gz, final)
            _prune_backups_locked(category)
            if category == "daily" and BACKUP_KEEP_WEEKLY:
                weekly = _newest_backup("weekly")
                if not weekly or time.time() - os.path.getmtime(weekly) >= 7 * 86400:
                    weekly_dir = os.path.join(BACKUP_DIR, "weekly")
                    os.makedirs(weekly_dir, exist_ok=True)
                    shutil.copy2(final, os.path.join(weekly_dir, name))
                    _prune_backups_locked("weekly")
            print(f"backup: создана копия {category}/{name}")
            return next(b for b in list_backups() if b["id"] == f"{category}/{name}")
        finally:
            for path in (tmp_db, tmp_gz):
                try:
                    os.unlink(path)
                except OSError:
                    pass


def restore_backup(category, name):
    """Перед восстановлением создаёт спасательную копию текущего состояния."""
    with _backup_lock:
        path = _backup_file(category, name)
        os.makedirs(BACKUP_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".restore-", dir=BACKUP_DIR)
        try:
            # Сначала распаковываем выбранную копию: retention спасательной копии
            # может удалить исходный файл, но не повлияет на уже подготовленный снимок.
            with gzip.open(path, "rb") as packed, os.fdopen(fd, "wb") as raw:
                shutil.copyfileobj(packed, raw, 1024 * 1024)
            safety = create_backup("manual", "pre-restore")
            _cluster_apply_snapshot(tmp)       # включает integrity_check и проверку таблиц
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print(f"backup: восстановлена копия {category}/{name}")
    return safety


def backup_loop():
    """Первый запуск через 20 секунд, далее проверка расписания раз в минуту."""
    time.sleep(20)
    while True:
        try:
            if cluster_am_i_primary():
                latest = _newest_backup("daily")
                if not latest or time.time() - os.path.getmtime(latest) >= BACKUP_INTERVAL_HOURS * 3600:
                    create_backup("daily", "auto")
        except Exception as e:  # noqa: BLE001
            print("backup error:", e)
        time.sleep(60)


# ───────────────────────── Обновление через Git ─────────────────────────
APP_DIR = os.path.dirname(os.path.abspath(__file__))
UPDATE_STATE_FILE = os.environ.get(
    "UPDATE_STATE_FILE", os.path.join(os.path.dirname(DB_PATH), "update-state.json"))


_GIT_URL_CREDENTIALS = re.compile(r"\b((?:https?|ssh)://)[^\s/@]+@")


def _git_redact(text):
    """Не отдаёт в UI логины, пароли или токены, встроенные в URL remote."""
    return _GIT_URL_CREDENTIALS.sub(r"\1", text or "")


def _git_run(args, timeout=30):
    """Неинтерактивный git: публичный HTTPS работает без токена и без диалогов."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["SSH_ASKPASS_REQUIRE"] = "never"
    try:
        cp = subprocess.run(["git"] + args, cwd=APP_DIR, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=timeout)
        return cp.returncode, _git_redact(cp.stdout.strip()), _git_redact(cp.stderr.strip())
    except Exception as e:  # noqa: BLE001
        return -1, "", _git_redact(str(e))


def git_is_repo():
    """True, если APP_DIR — git-репозиторий."""
    rc, _, _ = _git_run(["rev-parse", "--is-inside-work-tree"])
    return rc == 0


def git_current_commit():
    rc, commit, _ = _git_run(["rev-parse", "HEAD"], timeout=5)
    return commit if rc == 0 and re.fullmatch(r"[0-9a-f]{40}", commit) else ""


def git_rollback_info():
    """Локальная точка отката хранится вне Git и вне БД снимков."""
    try:
        with open(UPDATE_STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
        previous = state.get("previous", "")
        if not re.fullmatch(r"[0-9a-f]{40}", previous):
            raise ValueError
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"available": False}
    current = git_current_commit()
    rc, _, _ = _git_run(["cat-file", "-e", previous + "^{commit}"], timeout=5)
    return {
        "available": rc == 0 and bool(current) and current != previous,
        "previous": previous, "previous_short": previous[:8],
        "applied": state.get("applied", ""), "kind": state.get("kind", "update"),
    }


def _git_save_rollback(previous, current, kind):
    state = {"previous": previous, "current": current, "kind": kind, "applied": now()}
    fd, tmp = tempfile.mkstemp(prefix=".update-state-", dir=os.path.dirname(UPDATE_STATE_FILE))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, UPDATE_STATE_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def git_status_info():
    """Информация о репозитории для отображения в UI."""
    if not git_is_repo():
        return {"is_repo": False}
    info = {"is_repo": True}
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    info["branch"] = branch if rc == 0 else "?"
    rc, commit, _ = _git_run(["rev-parse", "--short", "HEAD"])
    info["commit"] = commit if rc == 0 else "?"
    rc, url, _ = _git_run(["remote", "get-url", "origin"])
    info["remote"] = url if rc == 0 else "(нет remote)"
    rc, dirty, _ = _git_run(["status", "--porcelain"])
    info["dirty"] = bool(dirty)
    info["dirty_files"] = dirty.split("\n")[:10] if dirty else []
    info["rollback"] = git_rollback_info()
    return info


def git_check_update():
    """Fetch без записи рабочего дерева + предпросмотр коммитов и diff."""
    if not git_is_repo():
        return {"available": False, "err": "не git-репозиторий"}
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    if rc != 0 or branch in ("HEAD", "?"):
        return {"available": False, "err": "detached HEAD — обновление невозможно"}
    rc, _, err = _git_run(["fetch", "origin", branch, "--quiet"], timeout=60)
    if rc != 0:
        return {"available": False, "err": f"fetch не удался: {err[:200]}"}
    rc, local, _ = _git_run(["rev-parse", "HEAD"])
    rc2, remote, _ = _git_run(["rev-parse", f"origin/{branch}"])
    if (rc != 0 or rc2 != 0 or not re.fullmatch(r"[0-9a-f]{40}", local or "")
            or not re.fullmatch(r"[0-9a-f]{40}", remote or "")):
        return {"available": False, "err": "не удалось получить HEAD"}
    if local == remote:
        return {"available": False, "up_to_date": True, "commit": local[:8], "branch": branch}

    # Автоматически обновляем только fast-forward; расхождение требует ручного разбора.
    rc, counts, err = _git_run(["rev-list", "--left-right", "--count", f"{local}...{remote}"])
    try:
        ahead, behind = (int(x) for x in counts.split())
    except (ValueError, TypeError):
        return {"available": False, "err": f"не удалось сравнить ветки: {err[:160]}"}
    if ahead:
        return {"available": False, "err": "локальная и удалённая ветки разошлись; "
                "автоматическое обновление заблокировано", "local": local[:8],
                "remote": remote[:8], "branch": branch, "commits_ahead": ahead,
                "commits_behind": behind}

    # Старый строковый список сохраняем для совместимости API, UI использует commit_details.
    rc, log, err = _git_run([
        "log", "--format=%H%x1f%h%x1f%aI%x1f%s", f"{local}..{remote}"])
    if rc != 0:
        return {"available": False, "err": f"не удалось прочитать коммиты: {err[:160]}"}
    commit_details = []
    for line in log.splitlines():
        parts = line.split("\x1f", 3)
        if len(parts) == 4:
            commit_details.append({"full": parts[0], "short": parts[1],
                                   "date": parts[2], "subject": parts[3]})
    if len(commit_details) != behind:
        return {"available": False, "err": "не удалось корректно построить список коммитов"}

    rc, raw_files, err = _git_run(["diff", "--name-status", "-z", local, remote])
    if rc != 0:
        return {"available": False, "err": f"не удалось построить список файлов: {err[:160]}"}
    changed_files = []
    parts = raw_files.split("\0")
    pos = 0
    while pos < len(parts) and parts[pos]:
        status = parts[pos]
        pos += 1
        try:
            if status[:1] in ("R", "C"):
                old_path, path = parts[pos], parts[pos + 1]
                pos += 2
                changed_files.append({"status": status, "path": path, "old_path": old_path})
            else:
                path = parts[pos]
                pos += 1
                changed_files.append({"status": status, "path": path})
        except IndexError:
            return {"available": False, "err": "не удалось разобрать список изменённых файлов"}
    rc, diffstat, err = _git_run(["diff", "--shortstat", local, remote])
    if rc != 0:
        return {"available": False, "err": f"не удалось получить diff: {err[:160]}"}
    paths = [f["path"] for f in changed_files]
    installer_files = [p for p in paths if p in ("install.sh", "cluster_enable.py")]
    return {
        "available": True,
        "local": local[:8], "remote": remote[:8], "remote_full": remote,
        "branch": branch,
        "commits_behind": behind,
        "commits": [f"{c['short']} {c['subject']}" for c in commit_details[:50]],
        "commit_details": commit_details[:50],
        "commits_truncated": max(0, behind - 50),
        "files": changed_files[:100],
        "files_count": len(changed_files),
        "files_truncated": max(0, len(changed_files) - 100),
        "diffstat": diffstat,
        "requirements_changed": "requirements.txt" in paths,
        "installer_files": installer_files,
    }


def git_apply_update(target_commit=None, rollback=False):
    """Атомарно переходит на указанный коммит; перед этим обязательно копирует БД."""
    if not git_is_repo():
        return False, "не git-репозиторий"
    rc, status, _ = _git_run(["status", "--porcelain"])
    if status:
        return False, f"локальные изменения — закоммитьте или сбросьте:\n{status[:200]}"
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    if rc != 0 or branch in ("HEAD", "?"):
        return False, "detached HEAD — обновление невозможно"
    current = git_current_commit()
    if not current:
        return False, "не удалось определить текущий коммит"
    if not rollback:
        rc, _, err = _git_run(["fetch", "origin", branch, "--quiet"], timeout=60)
        if rc != 0:
            return False, f"git fetch не удался: {err[:200]}"
    if target_commit is None:
        rc, target_commit, _ = _git_run(["rev-parse", f"origin/{branch}"])
        if rc != 0:
            return False, "не удалось определить remote-коммит"
    if not re.fullmatch(r"[0-9a-f]{40}", target_commit or ""):
        return False, "некорректный целевой коммит"
    rc, _, err = _git_run(["cat-file", "-e", target_commit + "^{commit}"])
    if rc != 0:
        return False, f"целевой коммит недоступен: {err[:120]}"
    if current == target_commit:
        return True, f"узел уже на коммите {current[:8]}"
    try:
        backup = create_backup("manual", "pre-rollback" if rollback else "pre-update")
    except Exception as e:  # noqa: BLE001
        return False, f"резервная копия перед изменением кода не создана: {e}"
    command = ["reset", "--hard", target_commit] if rollback else ["merge", "--ff-only", target_commit]
    rc, out, err = _git_run(command, timeout=120)
    if rc != 0:
        return False, f"изменение кода не удалось: {err[:200]}"
    rc, diff, _ = _git_run(["diff", current, target_commit, "--name-only"])
    deps_msg = ""
    if "requirements.txt" in (diff or "").split("\n"):
        try:
            cp = subprocess.run([f"{APP_DIR}/venv/bin/pip", "install", "-r",
                                 f"{APP_DIR}/requirements.txt"],
                                capture_output=True, text=True, timeout=300)
            if cp.returncode != 0:
                _git_run(["reset", "--hard", current], timeout=30)
                return False, "pip install не удался; код возвращён к прежнему коммиту: " + cp.stderr[-300:]
            deps_msg = " (зависимости обновлены)"
        except Exception as e:  # noqa: BLE001
            _git_run(["reset", "--hard", current], timeout=30)
            return False, f"pip install ошибка: {e}; код возвращён к прежнему коммиту"
    _git_save_rollback(current, target_commit, "rollback" if rollback else "update")
    action = "откат" if rollback else "обновление"
    try:
        notify(f"🔄 Git-{action} применён{deps_msg}: {current[:8]} → {target_commit[:8]}")
    except Exception:  # noqa: BLE001
        pass
    return True, (f"{action} применён: {current[:8]} → {target_commit[:8]}{deps_msg}. "
                  f"Перезапуск через 2 сек. Копия БД: {backup['id']}")


def _cluster_wait_commit(peer, target, timeout=120, previous_started=""):
    """Ждёт новый worker: commit виден и до перезапуска, поэтому проверяем также started_at."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            info = r.json()
            restarted = bool(info.get("started_at")) and info.get("started_at") != previous_started
            if (r.status_code == 200 and info.get("db_ready") and restarted
                    and info.get("git_commit") == target):
                return True
        except Exception:  # noqa: BLE001 — во время перезапуска сосед временно недоступен
            pass
        time.sleep(2)
    return False


def git_apply_update_cluster(target_commit, rollback=False):
    """Сначала все standby, затем primary; везде фиксируется один и тот же коммит."""
    if not CLUSTER_ENABLED:
        return git_apply_update(target_commit, rollback=rollback)
    if not cluster_am_i_primary():
        return False, "общее обновление запускается только на primary"
    if not CLUSTER_PEERS:
        return False, "кластер включён, но не настроены соседние узлы"
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            info = r.json()
            node = info.get("node_id") or peer
            if r.status_code != 200 or not info.get("db_ready"):
                return False, f"{node} не готов; primary не изменён"
            if info.get("is_primary"):
                return False, f"{node} тоже PRIMARY (split-brain); обновление отменено"
            r = _cluster_post(peer, "/api/cluster/update/apply",
                              payload={"commit": target_commit, "rollback": rollback})
            result = r.json()
            if r.status_code != 200 or not result.get("ok"):
                return False, f"{node}: {result.get('err', 'ошибка обновления')}; primary не изменён"
            if not _cluster_wait_commit(peer, target_commit, previous_started=info.get("started_at", "")):
                return False, f"{node} не перезапустился на коммит {target_commit[:8]}; primary не изменён"
        except Exception as e:  # noqa: BLE001
            return False, f"обновление соседа {peer} не удалось: {e}; primary не изменён"
    ok, msg = git_apply_update(target_commit, rollback=rollback)
    return ok, "Все standby обновлены и проверены. Primary: " + msg


def _trigger_restart(delay=2):
    """SIGTERM текущему процессу: Gunicorn заменит worker, а systemd перезапустит python app.py."""
    def _kill():
        time.sleep(delay)
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            os._exit(0)
    threading.Thread(target=_kill, daemon=True).start()


def update_loop():
    """Периодическая проверка обновлений (если auto_update=1)."""
    time.sleep(120)   # стартуем через 2 минуты после запуска
    while True:
        try:
            s = get_settings()
            if s.get("auto_update") == "1" and cluster_am_i_primary() and git_is_repo():
                info = git_check_update()
                if info.get("available"):
                    print(f"update: найдено {info['commits_behind']} новых коммитов, применяю...")
                    ok, msg = git_apply_update_cluster(info["remote_full"])
                    if ok:
                        _trigger_restart(2)
                        return   # поток завершается — процесс скоро перезапустится
                    else:
                        print(f"update: не удалось применить: {msg}")
        except Exception as e:  # noqa: BLE001
            print("update check error:", e)
        try:
            interval = max(1, int(get_settings().get("update_check_interval_h", "6")))
        except (ValueError, TypeError):
            interval = 6
        time.sleep(interval * 3600)


# ───────────────────────── OUI: производитель по MAC ─────────────────────────
# Встроенный компактный справочник (~120 частых вендоров).
# Для полного охвата положите рядом с app.py файл oui.txt в формате «AABBCC<TAB>Vendor».
OUI_DB = {
    "000000": "Материнка/локально", "001E0B": "Hewlett-Packard", "001F29": "Hewlett-Packard",
    "0024A8": "Hewlett-Packard", "D481D7": "Hewlett-Packard", "00237D": "Hewlett-Packard",
    "000C29": "VMware", "005056": "VMware", "000569": "VMware",
    "001B21": "D-Link", "000CD5": "D-Link", "00195B": "D-Link", "14D64F": "D-Link",
    "000F38": "Hikvision", "1830DC": "Hikvision", "284827": "Hikvision", "C04985": "Hikvision",
    "001C7E": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti", "68D793": "Ubiquiti",
    "D4CA6D": "MikroTik", "E48D8C": "MikroTik", "2C6C84": "MikroTik", "648A6A": "MikroTik",
    "488F5A": "MikroTik", "B86BE6": "MikroTik",
    "001B54": "Cisco", "002545": "Cisco", "001CF0": "Cisco", "001E13": "Cisco",
    "F8C2xx": "Cisco",  # шаблон не работает, оставляем как marker
    "00146C": "Netgear", "000FB5": "Netgear", "C03F0E": "Netgear", "9C3DCF": "Netgear",
    "002618": "ASUS", "001A92": "ASUS", "00112F": "ASUS", "AC220F": "ASUS",
    "0017F2": "Apple", "001CB3": "Apple", "F8FFC2": "Apple", "ACDE48": "Apple",
    "000B82": "Apple-TV", "002500": "Apple", "78E7D1": "Apple", "C468B6": "Apple",
    "D8D385": "Apple-iOS",
    "001A11": "Google", "F8F07D": "Google", "6470A1": "Google", "48A601": "Google-Nest",
    "00058B": "Dell", "001C23": "Dell", "00179A": "Dell", "F8DB7F": "Dell",
    "000F1F": "Intel", "0013CE": "Intel-IGB", "001500": "Intel", "E4115B": "Intel",
    "001517": "Samsung", "0017C2": "Samsung", "002553": "Samsung", "8C7712": "Samsung",
    "781125": "Samsung-Android", "044665": "Samsung-Android", "8C04BA": "Samsung",
    "001D09": "Lexmark", "002A19": "Lexmark", "000EB0": "Lexmark",
    "0040C5": "Xerox", "000C34": "Xerox", "0025xx": "Xerox",
    "000D28": "Canon", "00182B": "Canon", "0018C5": "Canon", "308199": "Canon",
    "000CA0": "Ricoh", "001CD0": "Ricoh",
    "002608": "Brother", "0080F0": "Brother", "B803xx": "Brother",
    "0021CC": "TP-Link", "50C7BF": "TP-Link", "C0C5xx": "TP-Link", "6032B1": "TP-Link",
    "EC086B": "TP-Link", "F88A5E": "TP-Link", "A8F8E5": "TP-Link",
    "000FB6": "ZyXEL", "0013xx": "ZyXEL", "C04A00": "ZyXEL",
    "002687": "Juniper", "0005DC": "Juniper", "2C6B2D": "Juniper",
    "00900F": "AlliedTelesis", "0000F4": "AlliedTelesis",
    "00C0BB": "Aruba", "0024AC": "Aruba", "001A1E": "Aruba", "D8C7E8": "Aruba",
    "00189B": "Aruba-HPE",
    "00B0FC": "Fujitsu", "0005CE": "Fujitsu-Siemens",
    "0012F0": "Electronics",  # generic
    "001B63": "Intel-Corp",
    "7085C2": "Xiaomi", "F81F4F": "Xiaomi", "8CBE1F": "Xiaomi", "64A0F8": "Xiaomi",
    "8C53C3": "Xiaomi-Redmi", "4CFBxx": "Xiaomi",
    "0C96E6": "Xiaomi-MIUI",
    "C05Fxx": "Espressif (ESP8266/ESP32)",
    "24B1xx": "Espressif", "6001xx": "Espressif", "84F3EB": "Espressif",
    "5CCF7F": "Espressif", "A4CF12": "Espressif", "BCDDC2": "Espressif",
    "246F28": "Espressif-ESP32", "EC94CB": "Espressif", "40F520": "Espressif",
    "A806xx": "Tuya-IoT", "D8F1xx": "Tuya-IoT", "1020xx": "Tuya-IoT", "7C87xx": "Tuya-IoT",
    "001F33": "Microsoft", "00125F": "Microsoft", "00065F": "Microsoft",
    "0090F5": "Realtek", "001346": "Realtek", "EC086Bxx": "Realtek-Semiconductor",
    "00095B": "Avocent", "00091D": "Avocent",
    "00A0F8": "Symbol/Motorola", "00239D": "Symbol/Motorola", "00907F": "Symbol",
    "0007E1": "Acer", "00D059": "Acer", "002511": "Acer",
    "000325": "Tyan", "003018": "Tyan",
    "000BCD": "Supermicro", "001500xx": "Supermicro",
    "00120F": "Nvidia", "004033": "Nvidia", "9C6E1D": "Nvidia",
    "B8599F": "Raspberry-Pi", "DCA632": "Raspberry-Pi", "E45F01": "Raspberry-Pi",
    "002497xx": "D-Link-Dir",
    "AC84C6": "Huawei", "4C1FCC": "Huawei", "00E0FC": "Huawei", "487xxxx": "Huawei",
    "0090FB": "ZTE", "C863AE": "ZTE", "C864xx": "ZTE",
    "00C0CA": "ZyXEL-Communications",
    "0050BA": "D-Link-Systems", "002191": "D-Link-Systems",
    "0CAAAA": "Sino-Taiwan",  # generic for unknown sino-tw
    "0024xx": "D-Link-Corp",
    "0015F2": "QNAP", "000D87": "QNAP", "24F40B": "QNAP",
    "B8AC6F": "Synology", "001132": "Synology",
    "004005": "ZyXEL-Comm",
    "B827EB": "Raspberry-Pi-2",
    "DCA632xx": "Raspberry-Pi-3",
    "E45F01xx": "Raspberry-Pi-4",
    "000BF0": "Sapphire-Tech",
    "B85Axx": "Smart-TV-Samsung",
    "001BEB": "Slingbox",
    "002401": "Atheros-Comm",
    "001A00": "Atheros-Comm",
    "00179D": "Microsoft-Xbox",
    "0011F6": "Edimax", "0020ED": "Edimax",
    "0050FC": "TRENDnet",
    "0080C8": "TRENDnet",
    "00C04F": "3Com", "00025A": "3Com",
    "0011D8": "Belkin", "0017xx": "Belkin",
    "C06Fxx": "Belkin",
    "0017xx": "Tenda", "C83Axx": "Tenda",
    "C8ED93": "Tenda-Tech",
    "9C28AA": "Tenda-Router",
    "006038": "Belkin-Intl",
    "00C041": "Linksys", "0014BF": "Linksys", "0016B6": "Linksys", "005F1E": "Linksys",
    "001E58": "Netgear-Routers",
    "00247F": "Netgear-Routers",
    "001B2F": "Netgear-Print",
    "009027": "Cisco-Linksys",
    "002608xx": "Cisco-Linksys",
    "00404A": "D-Link-Wireless",
    "00179Axx": "D-Link-Wireless",
    "001111": "LightwaveRF",
    "00C0xx": "AMX-Corp",
    "000585xx": "Apple-Watch",
    "002268": "AOpen",
    "00237Dxx": "Intel-AMT",
    "001C42": "OpenBSD-RAID",
    "AC5F3E": "Apple-Mac",
    "002236": "ICP-Vortex",
    "001346xx": "Realtek-PCIE",
    "0021xx": "Trend-Micro",
    "B827xx": "Raspberry-Pi-0",
    "DC39xx": "Apple-AirPort",
    "00C0xx2": "QLogic",
    "000A95": "Apple-AirPort",
    "00D0CA": "Apple-AirPort",
    "0021CCxx": "TP-Link-TL",
    "000732": "Apple-iPhone",
    "002608xx2": "Brother-Printer",
}
# Дополнительная загрузка из файла oui.txt рядом с app.py (если есть)
_OUI_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oui.txt")
if os.path.isfile(_OUI_FILE):
    try:
        with open(_OUI_FILE, "r", encoding="utf-8", errors="replace") as _f:
            for _ln in _f:
                _p = _ln.split("\t", 1)
                if len(_p) == 2:
                    _k = re.sub(r"[^0-9A-Fa-f]", "", _p[0]).upper()[:6]
                    if len(_k) == 6 and _k not in OUI_DB:
                        OUI_DB[_k] = _p[1].strip()[:60]
    except Exception:  # noqa: BLE001
        pass


def oui_lookup(mac):
    """Имя производителя по MAC (первые 3 октета). '' если не знаем."""
    if not mac:
        return ""
    h = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(h) < 6:
        return ""
    return OUI_DB.get(h[:6], "")


# ───────────────────────── Зависимости и обслуживание ─────────────────────────
def is_in_maintenance(sw):
    """True, если свич сейчас в режиме обслуживания (alerting подавлено).
    Принимает dict, sqlite3.Row или строку maintenance_until."""
    if isinstance(sw, str):
        until = sw
    elif sw is None:
        return False
    else:
        try:
            until = sw["maintenance_until"]
        except (KeyError, TypeError, IndexError):
            return False
    if not until:
        return False
    try:
        return datetime.strptime(until, TS_FMT) > datetime.now()
    except (ValueError, TypeError):
        return False


def parent_chain(sid):
    """Список id родительских свичей от ближайшего до корня. Защита от циклов."""
    out = []
    seen = {sid}
    cur = sid
    while True:
        r = q("SELECT parent_id FROM switches WHERE id=?", (cur,), one=True)
        if not r or not r["parent_id"] or r["parent_id"] in seen:
            break
        out.append(r["parent_id"])
        seen.add(r["parent_id"])
        cur = r["parent_id"]
    return out


def is_parent_down(sid):
    """True, если какой-то родитель сейчас в статусе down (его дети, вероятно, упали из-за него)."""
    for pid in parent_chain(sid):
        r = q("SELECT status FROM switches WHERE id=?", (pid,), one=True)
        if r and r["status"] == "down":
            return True
    return False


def switch_depth(sid):
    """Глубина в дереве зависимостей: 0 = корень, 1 = ребёнок корня, и т.д."""
    return len(parent_chain(sid))


def record_uptime(sid, ok, latency_ms):
    """Записывает точку в uptime_log, но не чаще чем uptime_resolution минут."""
    s = get_settings()
    if s.get("uptime_track") != "1":
        return
    try:
        res = max(1, int(s.get("uptime_resolution", "5") or 5))
    except (ValueError, TypeError):
        res = 5
    since = (datetime.now() - timedelta(minutes=res)).strftime(TS_FMT)
    last = q("SELECT ts FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts DESC LIMIT 1",
             (sid, since), one=True)
    if last:
        return
    q("INSERT INTO uptime_log(switch_id, ts, ok, latency_ms) VALUES(?,?,?,?)",
      (sid, now(), 1 if ok else 0, int(latency_ms) if latency_ms else 0))


# ───────────────────────── Telegram ─────────────────────────
def build_proxies(proxy):
    proxy = (proxy or "").strip()
    if not proxy:
        return None
    # socks5h — DNS-запросы тоже идут через прокси
    if proxy.startswith("socks5://"):
        proxy = "socks5h://" + proxy[len("socks5://"):]
    return {"http": proxy, "https": proxy}


TOKEN_RE = re.compile(r"/bot[^/\s'\"]+")


def redact(text):
    """Прячет токен бота в тексте ошибок (requests пишет полный URL с токеном)."""
    return TOKEN_RE.sub("/bot***", str(text))


def mask_token(t):
    t = (t or "").strip()
    return ("•" * 8 + t[-4:]) if t else ""


def mask_pass(t):
    return "•" * 8 if t else ""


def send_telegram(text, s=None):
    """Возвращает (ok, error)."""
    s = s or get_settings()
    token, chat = s["tg_token"].strip(), s["tg_chat"].strip()
    if not token or not chat:
        return False, "Не заданы токен бота или chat id"
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": text},
            proxies=build_proxies(s["tg_proxy"]),
            timeout=15,
        )
        if r.status_code == 200 and r.json().get("ok"):
            return True, ""
        return False, redact(f"HTTP {r.status_code}: {r.text[:200]}")
    except Exception as e:  # noqa: BLE001
        return False, _tg_error(e)


def _tg_error(e):
    if "SOCKS" in str(e):
        return ("для SOCKS-прокси нужна библиотека PySocks. Установите: "
                "pip install pysocks (Windows: py -m pip install pysocks), "
                "затем перезапустите программу")
    return redact(e)[:300]


def find_chats(s=None):
    """Чаты, из которых боту писали (getUpdates). Возвращает (список, ошибка)."""
    s = s or get_settings()
    token = s["tg_token"].strip()
    if not token:
        return [], "Не задан токен бота"
    try:
        r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                         proxies=build_proxies(s["tg_proxy"]), timeout=15)
        data = r.json()
    except Exception as e:  # noqa: BLE001
        return [], _tg_error(e)
    if not data.get("ok"):
        return [], f"HTTP {r.status_code}: {data.get('description', r.text[:200])}"
    chats = {}
    for u in data.get("result", []):
        for key in ("message", "edited_message", "channel_post", "edited_channel_post", "my_chat_member"):
            chat = (u.get(key) or {}).get("chat")
            if chat:
                title = (chat.get("title")
                         or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x)
                         or chat.get("username") or "без названия")
                chats[chat["id"]] = {"id": chat["id"], "title": title, "type": chat.get("type", "")}
    return list(chats.values()), ""


def enqueue(text):
    q("INSERT INTO outbox(ts, text) VALUES(?, ?)", (now(), text))
    q("DELETE FROM outbox WHERE id NOT IN (SELECT id FROM outbox ORDER BY id DESC LIMIT 200)")


def notify(text, send=True):
    """Пишем в журнал и (если send) в очередь на отправку — при недоступном Telegram повторим позже."""
    q("INSERT INTO events(ts, text) VALUES(?, ?)", (now(), text))
    if send:
        enqueue(text)


def emit(kind, text, pend, send=True):
    """kind: 'down' | 'up'. Если передан pend — события копятся, чтобы при массовом падении
    отправить одно сводное сообщение вместо десятков."""
    if pend is None:
        notify(text, send)
        return
    notify(text, send=False)                  # в журнал — сразу, по каждому свичу
    if send:
        pend[kind].append(text)


def flush_pending(pend):
    titles = {"down": "🔴 Массовое падение: недоступно {n} свичей одновременно\n"
                      "(вероятно, отказ аплинка, питания или проблема на самом мониторе)",
              "up": "✅ Восстановились {n} свичей"}
    for kind in ("down", "up"):
        items = pend[kind]
        if len(items) <= STORM_N:
            for t in items:
                enqueue(t)
            continue
        lines = [t.split("\n")[0] for t in items]
        body = "\n".join(lines[:15]) + (f"\n…и ещё {len(lines) - 15}" if len(lines) > 15 else "")
        enqueue(titles[kind].format(n=len(items)) + "\n" + body)


def flush_outbox():
    rows = q("SELECT * FROM outbox ORDER BY id")
    if not rows:
        return
    s = get_settings()
    if len(rows) > 5:
        # накопилось много (Telegram был недоступен) — шлём дайджестами, чтобы не упереться в лимиты API
        batches, cur, size = [], [], 0
        for r in rows:
            line = f"{r['text'].splitlines()[0]}  🕒 {r['ts']}"
            if cur and size + len(line) + 1 > 3500:
                batches.append(cur)
                cur, size = [], 0
            cur.append((r["id"], line))
            size += len(line) + 1
        if cur:
            batches.append(cur)
        header = f"📦 Накопленные уведомления ({len(rows)}):\n"
    else:
        batches = [[(r["id"], f"{r['text']}\n🕒 {r['ts']}")] for r in rows]
        header = ""
    for b in batches:
        ok, err = send_telegram(header + "\n".join(line for _i, line in b), s)
        if ok:
            for rid, _line in b:
                q("DELETE FROM outbox WHERE id=?", (rid,))
            set_setting("tg_last_error", "")
        else:
            set_setting("tg_last_error", f"{now()} — {err}")
            break  # Telegram недоступен — попробуем в следующем цикле


# ───────────────────────── Проверки ─────────────────────────
# ───────────────────────── SNMP (v1 / v2c, без внешних библиотек) ─────────────────────────
OID_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYSNAME = "1.3.6.1.2.1.1.5.0"
OID_IFDESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IFSTATUS = "1.3.6.1.2.1.2.2.1.8"
MAX_WATCH_PORTS = 64
PORT_LABEL_MAX = 80
MAX_IF_INDEX = 2147483647
# ── Счётчики трафика и ошибок (ifXTable + ifTable) ──
OID_IFINOCT = "1.3.6.1.2.1.2.2.1.10"      # ifInOctets (32-bit)
OID_IFOUTOCT = "1.3.6.1.2.1.2.2.1.16"     # ifOutOctets
OID_IFINERR = "1.3.6.1.2.1.2.2.1.14"      # ifInErrors
OID_IFOUTERR = "1.3.6.1.2.1.2.2.1.20"     # ifOutErrors
OID_IFINDISC = "1.3.6.1.2.1.2.2.1.13"     # ifInDiscards
OID_IFOUTDISC = "1.3.6.1.2.1.2.2.1.19"    # ifOutDiscards
OID_IFSPEED = "1.3.6.1.2.1.2.2.1.5"       # ifSpeed (bps)
# 64-bit счётчики (ifXTable, v2c) — предпочтительнее, не переполняются на 4 ГБ
OID_IFHCINOCT = "1.3.6.1.2.1.31.1.1.1.6"
OID_IFHCOUTOCT = "1.3.6.1.2.1.31.1.1.1.10"
OID_IFHIGHSPEED = "1.3.6.1.2.1.31.1.1.1.15"  # Mbps
OID_ALIAS = "1.3.6.1.2.1.31.1.1.1.1"        # ifAlias: описание порта (Cisco/D-Link/MikroTik)

# ── SNMP Traps (v1 / v2c) — приём мгновенных уведомлений от свичей ──
SNMP_TRAP_PORT = int(os.environ.get("SNMP_TRAP_PORT", "162"))
TRAP_OID_VAR = "1.3.6.1.6.3.1.1.4.1.0"          # snmpTrapOID.0 (в v2c trap)
TRAP_OID_SYSUPTIME = "1.3.6.1.6.3.1.1.4.2.0"    # sysUpTime.0 (в v2c trap)
TRAP_OID_COLDSTART = "1.3.6.1.6.3.1.1.5.1"
TRAP_OID_WARMSTART = "1.3.6.1.6.3.1.1.5.2"
TRAP_OID_LINKDOWN = "1.3.6.1.6.3.1.1.5.3"
TRAP_OID_LINKUP = "1.3.6.1.6.3.1.1.5.4"
TRAP_OID_AUTHFAIL = "1.3.6.1.6.3.1.1.5.5"
TRAP_OID_EGPNEIGHBORLOSS = "1.3.6.1.6.3.1.1.5.6"
# v1 generic trap type → (имя, соответствующий v2c OID)
V1_GENERIC_TRAPS = {
    0: ("coldStart", TRAP_OID_COLDSTART),
    1: ("warmStart", TRAP_OID_WARMSTART),
    2: ("linkDown", TRAP_OID_LINKDOWN),
    3: ("linkUp", TRAP_OID_LINKUP),
    4: ("authenticationFailure", TRAP_OID_AUTHFAIL),
    5: ("egpNeighborLoss", TRAP_OID_EGPNEIGHBORLOSS),
    6: ("enterpriseSpecific", None),
}
OID_IFINDEX_PREFIX = "1.3.6.1.2.1.2.2.1.1."     # ifIndex.N — индекс интерфейса в trap'ах linkUp/linkDown

# ── Ubiquiti private MIB (1.3.6.1.4.1.41112) — airMAX wireless stats ──
UBNT_OID_RADIO_TABLE = "1.3.6.1.4.1.41112.1.2.1"    # ubntRadioEntry (таблица радиомодулей)
UBNT_OID_RADIO_MODE    = f"{UBNT_OID_RADIO_TABLE}.1"   # ap(1)/sta(2)
UBNT_OID_RADIO_FREQ    = f"{UBNT_OID_RADIO_TABLE}.2"   # MHz
UBNT_OID_RADIO_ESSID   = f"{UBNT_OID_RADIO_TABLE}.3"   # SSID
UBNT_OID_RADIO_RSSI    = f"{UBNT_OID_RADIO_TABLE}.4"   # dBm (отрицательное)
UBNT_OID_RADIO_CCQ     = f"{UBNT_OID_RADIO_TABLE}.5"   # 0-100 %
UBNT_OID_RADIO_TXPOWER = f"{UBNT_OID_RADIO_TABLE}.6"   # dBm
UBNT_OID_RADIO_NOISE   = f"{UBNT_OID_RADIO_TABLE}.7"   # dBm (отрицательное)
UBNT_OID_RADIO_TXRATE  = f"{UBNT_OID_RADIO_TABLE}.8"   # Mbps
UBNT_OID_RADIO_RXRATE  = f"{UBNT_OID_RADIO_TABLE}.9"   # Mbps
UBNT_OID_RADIO_WDS     = f"{UBNT_OID_RADIO_TABLE}.10"  # 0/1
UBNT_OID_RADIO_MAC     = f"{UBNT_OID_RADIO_TABLE}.11"  # MAC-адрес радиомодуля
UBNT_OID_AIRMAXAC      = "1.3.6.1.4.1.41112.1.3"       # airMAX AC sub-tree
UBNT_OID_AIRMAX        = "1.3.6.1.4.1.41112.1.5"       # airMAX sub-tree
UBNT_OID_SYSDESCR      = "1.3.6.1.2.1.1.1.0"            # sysDescr — для определения модели


class SnmpError(Exception):
    pass


def _blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _blen(len(body)) + body


def _int(n):
    if n == 0:
        return _tlv(0x02, b"\x00")
    return _tlv(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


def _oid(s):
    p = [int(x) for x in s.strip(".").split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _read(buf, i):
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[i:i + k], "big")
        i += k
    if i + ln > len(buf):
        raise ValueError("обрезанный пакет")
    return tag, buf[i:i + ln], i + ln


def _dec_oid(b):
    parts, n = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


class SnmpStr(str):
    """Строка из OCTET STRING; в .raw лежат исходные байты (для бинарных значений, например MAC)."""
    raw = b""


def _decode_value(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):      # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(body, "big")
    if tag == 0x04:
        v = SnmpStr(decode_text(body))
        v.raw = body
        return v
    if tag == 0x06:
        return _dec_oid(body)
    if tag == 0x40 and len(body) == 4:        # IpAddress
        return ".".join(str(x) for x in body)
    return None                               # NULL, noSuchObject, noSuchInstance, endOfMibView


def _build(rid, community, oids, version=1, pdu=0xA0, bulk=0):
    vbs = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    # у GETBULK (0xA5) вместо error-status/error-index идут non-repeaters и max-repetitions
    body = _tlv(pdu, _int(rid) + _int(0) + _int(bulk if pdu == 0xA5 else 0) + _tlv(0x30, vbs))
    return _tlv(0x30, _int(int(version)) + _tlv(0x04, community.encode()) + body)


def _parse_response(data, rid):
    tag, body, _ = _read(data, 0)
    if tag != 0x30:
        raise ValueError("не SNMP")
    _, _, i = _read(body, 0)                  # версия
    _, _, i = _read(body, i)                  # community
    tag, pdu, _ = _read(body, i)
    if tag != 0xA2:
        raise ValueError("не ответ")
    _, r, i = _read(pdu, 0)
    if int.from_bytes(r, "big") != rid:
        return None                           # чужой/устаревший ответ
    _, es, i = _read(pdu, i)
    _, _, i = _read(pdu, i)
    status = int.from_bytes(es, "big")
    if status:
        raise SnmpError(f"агент вернул ошибку {status}")
    _, vbl, _ = _read(pdu, i)
    out, j = [], 0
    while j < len(vbl):
        _, vb, j = _read(vbl, j)
        _, o, k = _read(vb, 0)
        vt, vv, _ = _read(vb, k)
        out.append((_dec_oid(o), _decode_value(vt, vv)))
    return out


def snmp_request(host, community, oids, port=161, version=1, pdu=0xA0, timeout=2.0, retries=1, bulk=0):
    """GET (0xA0), GETNEXT (0xA1) или GETBULK (0xA5, только v2c). Возвращает [(oid, значение), ...]."""
    rid = random.randint(1, 0x7FFFFFFF)
    msg = _build(rid, community, oids, version, pdu, bulk)
    fam, typ, proto, _canon, addr = socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM)[0]
    sock = socket.socket(fam, typ, proto)
    try:
        for _attempt in range(retries + 1):
            sock.sendto(msg, addr)
            end = time.time() + timeout
            while time.time() < end:
                sock.settimeout(max(0.05, end - time.time()))
                try:
                    data, _src = sock.recvfrom(65535)
                except socket.timeout:
                    break
                try:
                    res = _parse_response(data, rid)
                except SnmpError:
                    raise
                except Exception:  # noqa: BLE001  — мусорный пакет, ждём дальше
                    continue
                if res is not None:
                    return res
        raise SnmpError("нет ответа (таймаут) — проверьте адрес, community и доступ по SNMP")
    finally:
        sock.close()


def snmp_walk_ifaces(host, community, port=161, version=1):
    """Список интерфейсов: {ifIndex: {'descr': ..., 'status': 1|2|...}}."""
    bases = [OID_IFDESCR, OID_IFSTATUS]
    cur, rows = list(bases), {}
    for _ in range(400):
        try:
            vb = snmp_request(host, community, cur, port, version, pdu=0xA1)
        except SnmpError:
            if rows:
                break                         # SNMP v1: конец таблицы = ошибка noSuchName
            raise
        done = False
        for k, (oid, val) in enumerate(vb):
            if val is None or not oid.startswith(bases[k] + "."):
                done = True
                break
            rows.setdefault(int(oid.rsplit(".", 1)[1]), {})["descr" if k == 0 else "status"] = val
            cur[k] = oid
        if done:
            break
    return rows


OID_QFDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"      # dot1qTpFdbPort  (индекс: vlan.mac)
OID_QFDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
OID_DFDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"          # dot1dTpFdbPort  (индекс: mac)
OID_DFDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
OID_BPORT_IF = "1.3.6.1.2.1.17.1.4.1.2"           # dot1dBasePortIfIndex: номер порта моста → ifIndex


def snmp_walk_cols(host, community, bases, port=161, version=1, max_rows=4000, deadline=25):
    """Параллельный обход колонок одной таблицы (v2c — через GETBULK, v1 — GETNEXT).
    Возвращает ({суффикс_индекса: [значения по колонкам]}, обрезано_ли)."""
    n = len(bases)
    cur, rows, partial = list(bases), {}, False
    use_bulk = int(version) == 1               # GETBULK есть только в v2c
    t_end = time.time() + deadline
    if use_bulk and n > 1:
        # GETBULK возвращает повторения каждой запрошенной колонки отдельно, а не
        # гарантированные пары «порт, статус». Обходим колонки независимо и затем
        # соединяем их по одинаковому суффиксу индекса (VLAN + MAC для Q-BRIDGE).
        cols = []
        for base in bases:
            remaining = t_end - time.time()
            if remaining <= 0:
                return {}, True
            col, col_partial = snmp_walk_cols(
                host, community, [base], port, version, max_rows=max_rows,
                deadline=remaining)
            cols.append(col)
            if col_partial:
                partial = True
        for sfx in cols[0]:
            rows[sfx] = [col.get(sfx, [None])[0] for col in cols]
        return rows, partial
    while True:
        if len(rows) >= max_rows or time.time() > t_end:
            partial = True
            break
        try:
            if use_bulk:
                vb = snmp_request(host, community, cur, port, 1, pdu=0xA5, bulk=10)
            else:
                vb = snmp_request(host, community, cur, port, int(version), pdu=0xA1)
        except SnmpError:
            if use_bulk and not rows:
                use_bulk = False              # простой свич не умеет/глючит с GETBULK — идём по одной строке
                continue
            if rows:
                break                         # SNMP v1: конец таблицы = ошибка noSuchName
            raise
        progressed = done = False
        for r in range(0, len(vb) - n + 1, n):
            grp = vb[r:r + n]
            if any(v is None or not o.startswith(bases[k] + ".") for k, (o, v) in enumerate(grp)):
                done = True
                break
            sfx = [o[len(bases[k]) + 1:] for k, (o, _v) in enumerate(grp)]
            if len(set(sfx)) != 1:
                done = True
                break
            rows[sfx[0]] = [v for _o, v in grp]
            cur = [o for o, _v in grp]
            progressed = True
        if done or not progressed:
            break
    return rows, partial


FDB_CACHE = {}
FDB_SKIP = {}      # свичи, не отдающие таблицу MAC: не опрашиваем фоном час
MOVED_QUIET = {}   # {(sid, mac): last_notify_ts} — чтобы не спамить о переездах
LOOP_QUIET = {}    # {sid: last_notify_ts} — чтобы не спамить о петлях


def _client_label(mac):
    """Имя/IP/MAC + производитель (OUI) — для уведомлений."""
    r = q("SELECT ip, name, comment FROM clients WHERE mac=?", (mac,), one=True)
    parts = []
    if r:
        parts = [x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{mac}]") if x]
    else:
        parts = [mac]
    vendor = oui_lookup(mac)
    if vendor:
        parts.append(f"({vendor})")
    return " ".join(parts)


def _switch_label(sid):
    r = q("SELECT name, ip FROM switches WHERE id=?", (sid,), one=True)
    if not r:
        return f"#{sid}"
    return f"{r['name']} ({r['ip']})"


def _port_descr(sid, ifx):
    """Пользовательская подпись важнее SNMP ifDescr/ifAlias; исходное описание сохраняется."""
    r = q("SELECT s.port_state, l.label FROM switches s "
          "LEFT JOIN port_labels l ON l.switch_id=s.id AND l.if_index=? "
          "WHERE s.id=?", (int(ifx), sid), one=True)
    if r and r["label"]:
        return r["label"]
    if r and r["port_state"]:
        try:
            st = json.loads(r["port_state"])
            e = st.get(str(ifx))
            if e and e.get("descr"):
                return e["descr"]
        except (ValueError, TypeError):
            pass
    return f"#{ifx}"


def record_fdb(sid, fdb):
    """Запоминает, какие MAC видны на каких портах. Порты-аплинки (много MAC) пропускаем.
    Заодно детектим новые MAC и переехавшие между портами — шлём уведомления."""
    s = get_settings()
    if s["mac_history"] != "1":
        return
    ts = now()
    notify_new = s.get("notify_new_device") == "1"
    notify_moved = s.get("notify_moved_device") == "1"
    new_quiet_h = max(1, int(s.get("new_device_quiet_h", "24") or 24))
    moved_quiet_m = max(5, int(s.get("moved_device_quiet_m", "30") or 30))
    since_new = (datetime.now() - timedelta(hours=new_quiet_h)).strftime(TS_FMT)
    moved_cutoff = time.time() - moved_quiet_m * 60
    sw_label = _switch_label(sid) if (notify_new or notify_moved) else ""
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for ifx, items in fdb["ports"].items():
            if len(items) > HIST_MAX_PER_PORT:
                continue
            for mac, vlan in items:
                # Текущее положение MAC в port_clients (последнее известное)
                cur = c.execute("SELECT if_index, last_seen FROM port_clients "
                                "WHERE switch_id=? AND mac=? ORDER BY last_seen DESC LIMIT 1",
                                (sid, mac)).fetchone()
                cur_ifx = cur[0] if cur else None
                is_new_port = (cur_ifx is None) or (int(cur_ifx) != int(ifx))
                # Записываем в историю
                c.execute("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) "
                          "VALUES(?,?,?,?,?,?) ON CONFLICT(switch_id, if_index, mac) "
                          "DO UPDATE SET last_seen=excluded.last_seen, vlan=excluded.vlan",
                          (sid, ifx, mac, vlan, ts, ts))
                # Записываем каждое появление в mac_moves — для детекции петель
                c.execute("INSERT INTO mac_moves(ts, switch_id, mac, if_index, vlan) VALUES(?,?,?,?,?)",
                          (ts, sid, mac, int(ifx), int(vlan)))
                # Уведомления
                if not is_new_port:
                    continue
                if notify_moved and cur_ifx is not None:
                    key = (sid, mac)
                    if time.time() > MOVED_QUIET.get(key, 0):
                        old_descr = _port_descr(sid, cur_ifx)
                        new_descr = _port_descr(sid, ifx)
                        who = _client_label(mac)
                        notify(f"🔀 Устройство переехало: {who}\n"
                               f"   {sw_label}: порт {old_descr} → порт {new_descr}")
                        MOVED_QUIET[key] = time.time() + moved_quiet_m * 60
                elif notify_new and cur_ifx is None:
                    # Новый MAC? Проверяем, не появлялся ли за последние N часов
                    seen = c.execute("SELECT 1 FROM port_clients WHERE mac=? AND last_seen >= ? LIMIT 1",
                                     (mac, since_new)).fetchone()
                    if not seen:
                        who = _client_label(mac)
                        new_descr = _port_descr(sid, ifx)
                        notify(f"🆕 Новый MAC на {sw_label}: {who} на порту {new_descr}")
        c.commit()
    finally:
        c.close()


def _short_ts(t):
    return f"{t[8:10]}.{t[5:7]} {t[11:16]}" if t and len(t) >= 16 else ""


def last_clients_text(sid, ifx, limit=5):
    """Для уведомления «порт упал»: кто был подключён к порту в последний раз."""
    rows = q("SELECT p.mac, p.last_seen, c.ip, c.name, c.comment FROM port_clients p "
             "LEFT JOIN clients c ON c.mac = p.mac WHERE p.switch_id=? AND p.if_index=? "
             "ORDER BY p.last_seen DESC LIMIT ?", (sid, ifx, limit))
    if not rows:
        return ""
    parts = []
    for r in rows:
        who = " ".join(x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{r['mac']}]") if x)
        parts.append(f"{who} (был до {_short_ts(r['last_seen'])})")
    return "\n👥 Были на порту: " + "; ".join(parts)


OID_IFPHYS = "1.3.6.1.2.1.2.2.1.6"      # ifPhysAddress: собственные MAC свича
SW_MACS = {}


def switch_macs(sw):
    """MAC-адреса самого свича (из ifPhysAddress) — по ним ищем свич в таблицах MikroTik."""
    hit = SW_MACS.get(sw["id"])
    if hit and time.time() - hit[0] < (3600 if hit[1] else 120):
        return hit[1]
    macs = set()
    try:
        rows, _ = snmp_walk_cols(sw["ip"], sw["snmp_community"] or "public", [OID_IFPHYS], sw["port"] or 161,
                                 1 if sw["snmp_version"] is None else sw["snmp_version"], max_rows=80, deadline=6)
        for vals in rows.values():
            raw = getattr(vals[0], "raw", b"")
            if len(raw) == 6 and any(raw):
                macs.add(":".join("%02X" % b for b in raw))
    except Exception:  # noqa: BLE001
        pass
    SW_MACS[sw["id"]] = (time.time(), macs)
    return macs


def switch_macs_guess(sw):
    """MAC свича из SNMP + вероятные соседние: у D-Link/многих Smart-свичей порты идут с base+1,
    а сам свич (CPU) отвечает с base — его в ifPhysAddress нет, но он «на 1 меньше» первого порта."""
    macs = set(switch_macs(sw))
    groups = {}
    for m in macs:
        groups.setdefault(m[:14], []).append(int(m[15:], 16))
    if groups:
        pre, vals = max(groups.items(), key=lambda kv: len(kv[1]))
        if len(vals) >= 2:
            if min(vals) > 0:
                macs.add("%s:%02X" % (pre, min(vals) - 1))
            if max(vals) < 255:
                macs.add("%s:%02X" % (pre, max(vals) + 1))
    return macs


def mt_ports_summary():
    """Порты MikroTik, на которых сейчас виден трафик: [{'port', 'count', 'sample'}] — для выбора вручную."""
    fetch_ts = get_settings().get("mt_fetch_ts", "")
    agg = {}
    for r in q("SELECT mt_port, comment, name, ip FROM clients WHERE mt_port IS NOT NULL AND mt_port != '' "
               "AND host_ts >= ?", (fetch_ts,)):
        d = agg.setdefault(r["mt_port"], [0, []])
        d[0] += 1
        who = r["comment"] or r["name"] or r["ip"] or ""
        if who and len(d[1]) < 3:
            d[1].append(who)
    return sorted(({"port": p, "count": c, "sample": ", ".join(w)} for p, (c, w) in agg.items()),
                  key=lambda x: (-x["count"], x["port"]))


def behind_switch(sw):
    """Для свичей без таблицы MAC: устройства, которые MikroTik видит за портом, куда включён этот свич.
    Порт ищется: вручную (поле в карточке свича) → по IP свича (ARP/аренда/LLDP) → по MAC свича из SNMP.
    Возвращает ({'port', 'mac', 'how', 'now': [строки clients]}, '') либо (None, причина)."""
    rows = q("SELECT * FROM clients")
    own = set(switch_macs_guess(sw)) if sw["check_type"] == "snmp" else set()
    port, mymac, how, why = None, "", "", ""
    if sw["mt_uplink"]:
        port, how = sw["mt_uplink"], "указан вручную"
    else:
        by_ip = next((r for r in rows if sw["ip"] in [x.strip() for x in (r["ip"] or "").split(",")]), None)
        if by_ip and by_ip["mt_port"]:
            port, mymac, how = by_ip["mt_port"], by_ip["mac"], "по IP свича (ARP/LLDP)"
        else:
            by_mac = {r["mac"]: r for r in rows}
            for m in sorted(own):
                if by_mac.get(m) and by_mac[m]["mt_port"]:
                    port, mymac, how = by_mac[m]["mt_port"], m, "по MAC свича из SNMP (включая базовый)"
                    break
        if not port:
            why = ("MikroTik не нашёл этот свич ни по IP (ARP/LLDP), ни по его MAC из SNMP"
                   + (f" ({', '.join(sorted(own)[:3])}…)" if own else "")
                   + ". Укажите порт MikroTik вручную: «Изменить» у свича → «Порт MikroTik».")
            return None, why
    if mymac:
        own.add(mymac)
    fetch_ts = get_settings().get("mt_fetch_ts", "")
    items = [r for r in rows if r["mt_port"] == port and r["mac"] not in own]
    return {"port": port, "mac": mymac, "how": how,
            "now": [r for r in items if (r["host_ts"] or "") >= fetch_ts]}, ""


def record_behind(sw):
    s = get_settings()
    if s["mac_history"] != "1" or s["mt_enabled"] != "1":
        return
    info, _why = behind_switch(sw)
    if not info or len(info["now"]) > HIST_MAX_PER_PORT:
        return
    ts = now()
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for r in info["now"]:                  # if_index=0 — «весь свич»
            c.execute("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) "
                      "VALUES(?,?,?,?,?,?) ON CONFLICT(switch_id, if_index, mac) "
                      "DO UPDATE SET last_seen=excluded.last_seen", (sw["id"], 0, r["mac"], 0, ts, ts))
        c.commit()
    finally:
        c.close()


def snmp_diag(sw):
    """Что именно отдаёт свич: модель, GETBULK, таблицы MAC (Q-BRIDGE / BRIDGE), ветка D-Link."""
    host, comm = sw["ip"], sw["snmp_community"] or "public"
    port = sw["port"] or 161
    ver = 1 if sw["snmp_version"] is None else sw["snmp_version"]
    out = []

    def add(key, name, oid, st, detail):
        out.append({"key": key, "name": name, "oid": oid, "st": st, "detail": detail})
    try:
        vb = snmp_request(host, comm, ["1.3.6.1.2.1.1.1.0"], port, ver)
        add("descr", "Модель (sysDescr)", "1.3.6.1.2.1.1.1.0", "ok", str(vb[0][1])[:140])
    except Exception as e:  # noqa: BLE001
        add("descr", "Модель (sysDescr)", "1.3.6.1.2.1.1.1.0", "err", str(e)[:160])
    if int(ver) == 1:
        try:
            snmp_request(host, comm, [OID_QFDB_PORT], port, 1, pdu=0xA5, bulk=3, timeout=2.0, retries=0)
            add("bulk", "GETBULK (быстрое чтение таблиц)", "—", "ok", "поддерживается")
        except Exception as e:  # noqa: BLE001
            add("bulk", "GETBULK (быстрое чтение таблиц)", "—", "empty", "не работает (" + str(e)[:80] + ") — читаю по одной строке")
    for key, name, oid in (("q", "Таблица MAC, Q-BRIDGE (dot1qTpFdbPort)", OID_QFDB_PORT),
                           ("d", "Таблица MAC, BRIDGE (dot1dTpFdbPort)", OID_DFDB_PORT),
                           ("m", "Порты моста → ifIndex", OID_BPORT_IF),
                           ("v", "Ветка D-Link (enterprises.171)", "1.3.6.1.4.1.171")):
        try:
            rows, partial = snmp_walk_cols(host, comm, [oid], port, ver, max_rows=50, deadline=8)
            if rows:
                add(key, name, oid, "ok", f"записей: {len(rows)}{'+' if partial else ''}; пример индекса: {next(iter(rows))}")
            else:
                add(key, name, oid, "empty", "пусто — свич не публикует эту таблицу")
        except Exception as e:  # noqa: BLE001
            add(key, name, oid, "empty", "нет данных: " + str(e)[:100])
    # Ubiquiti private MIB (enterprises.41112) — airMAX wireless stats
    by = {p["key"]: p for p in out}
    if "ubiquiti" in str(by.get("descr", {}).get("detail", "")).lower() or \
       "airos" in str(by.get("descr", {}).get("detail", "")).lower() or \
       "edgeos" in str(by.get("descr", {}).get("detail", "")).lower():
        for key, name, oid in (("u1", "Ubiquiti airMAX radio table (ubntRadioEntry)", UBNT_OID_RADIO_TABLE),
                               ("u2", "Ubiquiti airMAX AC sub-tree", UBNT_OID_AIRMAXAC)):
            try:
                rows, partial = snmp_walk_cols(host, comm, [oid], port, ver, max_rows=20, deadline=8)
                if rows:
                    sample = "; ".join(f"{k}={v}" for k, v in list(rows.items())[:3])
                    add(key, name, oid, "ok", f"записей: {len(rows)}{'+' if partial else ''}; пример: {sample[:120]}")
                else:
                    add(key, name, oid, "empty", "пусто — устройство не airMAX или SNMP отключён")
            except Exception as e:  # noqa: BLE001
                add(key, name, oid, "empty", "нет данных: " + str(e)[:100])
        # Читаем wireless stats
        try:
            ubnt = read_ubnt_wireless(sw)
            if ubnt and ubnt.get("radios"):
                for r in ubnt["radios"]:
                    add(f"uw{r['index']}", f"airMAX радио #{r['index']} ({r['mode']}, {r.get('essid','')})",
                        UBNT_OID_RADIO_TABLE, "ok",
                        f"RSSI={r['rssi_dbm']} dBm, CCQ={r['ccq_pct']}%, noise={r['noise_dbm']} dBm, "
                        f"tx={r['tx_rate_mbps']}/rx={r['rx_rate_mbps']} Мбит, freq={r['freq_mhz']} МГц")
            elif ubnt:
                add("uw", "Ubiquiti wireless", UBNT_OID_RADIO_TABLE, "empty",
                    f"тип: {ubnt.get('type')}, радио не найдены")
        except Exception as e:  # noqa: BLE001
            add("uw", "Ubiquiti wireless", UBNT_OID_RADIO_TABLE, "empty", "ошибка: " + str(e)[:100])
    return out


def diag_verdict(probes, mt_on, info=None, why=""):
    by = {p["key"]: p for p in probes}
    if by["descr"]["st"] != "ok":
        return "Свич не отвечает по SNMP: проверьте community, версию (v1/v2c), порт и разрешённые адреса на самом свиче."
    if by["q"]["st"] == "ok" or by["d"]["st"] == "ok":
        return "Таблица MAC по SNMP доступна. Если на странице её нет — нажмите «Обновить MAC» и проверьте, что в настройках включена история/интеграция."
    t = ("Свич отвечает по SNMP, но не публикует таблицу MAC ни в Q-BRIDGE, ни в BRIDGE-MIB. "
         "Привязать MAC к конкретным портам по SNMP на нём нельзя. Ручные подписи портов при этом работают.")
    if "DGS-1100" in by["descr"]["detail"]:
        t += " Так бывает у D-Link DGS-1100: по отзывам пользователей, SNMP у этой серии сильно урезан."
    if not mt_on:
        t += (" Подключите MikroTik в настройках — тогда будут видны клиенты за свичем целиком (без привязки к портам). "
              "Точная таблица есть в веб-интерфейсе свича (L2 Features → FDB → MAC Address Table).")
    elif info:
        t += (f" Запасной режим работает: показаны устройства за портом MikroTik «{info['port']}» "
              f"({info['how']}), без привязки к портам свича.")
    else:
        t += " Запасной режим через MikroTik не сработал: " + why
    return t


def fdb_pass():
    """Один проход: читаем таблицу MAC у всех доступных SNMP-свичей (история копится и без открытой страницы)."""
    sws = [sw for sw in q("SELECT * FROM switches WHERE enabled=1 AND check_type='snmp' AND status!='down'")
           if time.time() > FDB_SKIP.get(sw["id"], 0)]

    def one(sw):
        if time.time() > FDB_SKIP.get(sw["id"], 0):
            try:
                get_fdb(sw, force=True)
                return
            except Exception:  # noqa: BLE001  — свич без таблицы MAC: не шумим, SNMP-опрос повторим через 15 мин
                FDB_SKIP[sw["id"]] = time.time() + 900
        try:
            record_behind(sw)                  # запасной вариант: клиенты за свичем по данным MikroTik
        except Exception as e:  # noqa: BLE001
            print("behind error:", e)
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(one, sws))


def fdb_loop():
    time.sleep(15)
    while True:
        wait = 60
        try:
            s = get_settings()
            wait = max(30, int(s["mac_refresh"]))
            if s["mac_history"] == "1" and cluster_am_i_primary():
                fdb_pass()
                if s.get("loop_detect") == "1":
                    detect_loops()
        except Exception as e:  # noqa: BLE001
            print("fdb error:", e)
        time.sleep(wait)


# ───────────────────────── Telegram-бот: входящие команды ─────────────────────────
def _tg_allowed_chats():
    """Список chat_id, которым разрешено слать команды боту."""
    s = get_settings()
    allowed = [c.strip() for c in (s.get("tg_bot_allowed") or "").split(",") if c.strip()]
    if not allowed and s.get("tg_chat"):
        allowed = [s["tg_chat"].strip()]
    return set(allowed)


def tg_command_status():
    """Текст для /status — краткая сводка."""
    rows = q("SELECT name, ip, status, last_latency_ms, check_type FROM switches WHERE enabled=1")
    up = sum(1 for r in rows if r["status"] == "up")
    down = [r for r in rows if r["status"] == "down"]
    paused = sum(1 for r in rows if r["status"] == "paused" or r["status"] == "unknown")
    out = [f"📊 Статус сети: ✅ {up} работают, 🔴 {len(down)} недоступны, ⏸ {paused} прочих (всего {len(rows)})"]
    if down:
        out.append("🔴 Недоступны:")
        for r in down[:15]:
            out.append(f"  • {r['name']} ({r['ip']})")
        if len(down) > 15:
            out.append(f"  …и ещё {len(down) - 15}")
    else:
        out.append("Всё в порядке 👍")
    return "\n".join(out)


def tg_command_down():
    """Текст для /down — список упавших."""
    rows = q("SELECT name, ip, status, last_error, last_change FROM switches "
             "WHERE enabled=1 AND status='down' ORDER BY last_change DESC")
    if not rows:
        return "✅ Сейчас все отслеживаемые свичи доступны."
    out = [f"🔴 Недоступны {len(rows)} свичей:"]
    for r in rows[:20]:
        line = f"  • {r['name']} ({r['ip']})"
        if r["last_change"]:
            try:
                mins = int((datetime.now() - datetime.strptime(r["last_change"], TS_FMT)).total_seconds() // 60)
                line += f" — {mins} мин."
            except (ValueError, TypeError):
                pass
        out.append(line)
    if len(rows) > 20:
        out.append(f"  …и ещё {len(rows) - 20}")
    return "\n".join(out)


def tg_command_find(query):
    """Текст для /find <mac|ip|name> — только АКТУАЛЬНОЕ местоположение.
    Показывает 1 запись на устройство (где оно сейчас), плюс краткую сводку истории."""
    if not query or not query.strip():
        return "Использование: /find MAC или /find IP или /find имя\nПример: /find 10.0.0.5"
    q_str = query.strip()
    mac_q = _norm_mac_query(q_str)
    # Шаг 1: находим уникальные MAC, соответствующие запросу
    if mac_q:
        macs = [r["mac"] for r in q("SELECT DISTINCT mac FROM port_clients WHERE mac=?", (mac_q,))]
    else:
        like = f"%{q_str.lower()}%"
        macs = [r["mac"] for r in q(
            "SELECT DISTINCT p.mac FROM port_clients p "
            "LEFT JOIN clients c ON c.mac = p.mac "
            "WHERE LOWER(c.ip) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(c.comment) LIKE ? "
            "LIMIT 5", (like, like, like))]
    if not macs:
        return f"Ничего не найдено по «{q_str}»."
    # Шаг 2: для каждого MAC берём только свежайшую запись
    out = [f"🔎 Поиск «{q_str}» — {len(macs)} устройств:"]
    for mac in macs[:5]:
        r = q("SELECT p.switch_id, p.if_index, p.mac, p.last_seen, p.first_seen, "
              "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip "
              "FROM port_clients p "
              "LEFT JOIN clients c ON c.mac = p.mac "
              "LEFT JOIN switches s ON s.id = p.switch_id "
              "WHERE p.mac = ? ORDER BY p.last_seen DESC LIMIT 1", (mac,), one=True)
        if not r:
            continue
        who = " ".join(x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{r['mac']}]") if x)
        vendor = oui_lookup(r["mac"])
        if vendor:
            who += f" ({vendor})"
        hist = q("SELECT COUNT(*) AS cnt, COUNT(DISTINCT switch_id) AS sw_cnt "
                 "FROM port_clients WHERE mac=?", (r["mac"],), one=True)
        hist_line = ""
        if hist and hist["cnt"] > 1:
            hist_line = f"\n    📊 ранее: {hist['cnt']} записей на {hist['sw_cnt']} свичах"
        out.append(f"  • {who}\n    📍 сейчас: {r['sw_name']} ({r['sw_ip']}), порт {r['if_index']}, {r['last_seen']}{hist_line}")
    return "\n".join(out)


def tg_handle_message(text, chat_id):
    """Маршрутизатор команд бота. Возвращает текст ответа или '' (не отвечаем)."""
    if not text or not text.startswith("/"):
        return ""
    cmd, _, arg = text.partition(" ")
    cmd = cmd.lower().split("@")[0]   # /status@mybot → /status
    allowed = _tg_allowed_chats()
    if allowed and str(chat_id) not in allowed:
        return ""   # чужой чат — молча игнорируем
    if cmd == "/status":
        return tg_command_status()
    if cmd == "/down":
        return tg_command_down()
    if cmd == "/find":
        return tg_command_find(arg)
    if cmd in ("/help", "/start"):
        return ("Команды Switch Monitor:\n"
                "  /status — краткая сводка по сети\n"
                "  /down — список упавших свичей\n"
                "  /find MAC — найти устройство по MAC/IP/имени\n"
                "  /help — эта подсказка")
    return ""


def tg_bot_loop():
    """Polling getUpdates и обработка команд."""
    time.sleep(20)
    last_offset = 0
    while True:
        try:
            s = get_settings()
            if s.get("tg_bot_enabled") != "1" or not cluster_am_i_primary():
                # На standby не опрашиваем — primary забирает offset себе
                time.sleep(60)
                continue
            token = s["tg_token"].strip()
            if not token:
                time.sleep(60)
                continue
            r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                             params={"offset": last_offset, "timeout": 0},
                             proxies=build_proxies(s["tg_proxy"]), timeout=15)
            data = r.json()
            if not data.get("ok"):
                time.sleep(30)
                continue
            for u in data.get("result", []):
                last_offset = max(last_offset, u.get("update_id", 0) + 1)
                msg = u.get("message") or u.get("edited_message") or u.get("channel_post")
                if not msg:
                    continue
                chat = msg.get("chat") or {}
                text = (msg.get("text") or "").strip()
                if not text:
                    continue
                reply = tg_handle_message(text, chat.get("id"))
                if reply:
                    send_telegram(reply, s)
        except Exception as e:  # noqa: BLE001
            print("tg_bot error:", e)
        try:
            time.sleep(max(2, int(get_settings().get("tg_bot_poll", "5") or 5)))
        except (ValueError, TypeError):
            time.sleep(5)


# ───────────────────────── Ежедневный отчёт ─────────────────────────
def daily_report_text():
    """Сводка за последние 24 часа для отправки в Telegram."""
    since = (datetime.now() - timedelta(hours=24)).strftime(TS_FMT)
    sections = []
    # 1. Упавшие свичи за сутки
    downs = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔴 Свич недоступен:%' "
              "ORDER BY id", (since,))
    # Группируем по имени свича (могут быть повторы от флаппинга)
    seen = {}
    for r in downs:
        # Извлекаем имя из «🔴 Свич недоступен: NAME (IP)»
        m = re.match(r"🔴 Свич недоступен: (.+?)(?:\n|$)", r["text"])
        key = m.group(1) if m else r["text"][:60]
        seen[key] = seen.get(key, 0) + 1
    if seen:
        sections.append(f"🔻 Падали за сутки ({len(seen)} свичей):")
        for k, n in list(sorted(seen.items(), key=lambda kv: -kv[1]))[:15]:
            extra = f" ({n} раз)" if n > 1 else ""
            sections.append(f"  • {k}{extra}")
        if len(seen) > 15:
            sections.append(f"  …и ещё {len(seen) - 15}")
    # 2. Сейчас недоступны
    cur_down = q("SELECT name, ip FROM switches WHERE enabled=1 AND status='down' ORDER BY name")
    if cur_down:
        sections.append(f"\n🔴 Сейчас недоступны ({len(cur_down)}):")
        for r in cur_down[:10]:
            sections.append(f"  • {r['name']} ({r['ip']})")
    # 3. Нестабильные порты (по событиям «порт упал»)
    port_falls = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔌 Порт% упал%' ORDER BY id", (since,))
    if port_falls:
        ports_seen = {}
        for r in port_falls:
            m = re.search(r"🔌 Порт (\S+).*на (.+?):", r["text"])
            if m:
                key = f"{m.group(2)} #{m.group(1)}"
                ports_seen[key] = ports_seen.get(key, 0) + 1
        unstable = [(k, n) for k, n in ports_seen.items() if n >= 2]
        if unstable:
            sections.append(f"\n🔌 Нестабильные порты ({len(unstable)}):")
            for k, n in sorted(unstable, key=lambda kv: -kv[1])[:10]:
                sections.append(f"  • {k} — упал {n} раз за сутки")
    # 4. Новые MAC
    new_macs = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🆕 Новый MAC%' ORDER BY id", (since,))
    if new_macs:
        sections.append(f"\n🆕 Новые устройства ({len(new_macs)}):")
        for r in new_macs[:10]:
            sections.append("  • " + r["text"].replace("🆕 Новый MAC на ", "").split("\n")[0])
        if len(new_macs) > 10:
            sections.append(f"  …и ещё {len(new_macs) - 10}")
    # 5. Переехавшие MAC
    moves = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔀 Устройство переехало%' ORDER BY id", (since,))
    if moves:
        sections.append(f"\n🔀 Переезды ({len(moves)}):")
        for r in moves[:8]:
            sections.append("  • " + r["text"].replace("🔀 Устройство переехало: ", "").split("\n")[0])
    # 6. Подозрения на петли
    loops = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '♻️%' ORDER BY id", (since,))
    if loops:
        sections.append(f"\n♻️ Подозрения на петли ({len(loops)}):")
        for r in loops[:5]:
            sections.append("  • " + r["text"].replace("♻️ Подозрение на петлю: ", "").split("\n")[0])
    # 7. Доступность за сутки по всем свичам
    sws = q("SELECT id, name, ip FROM switches WHERE enabled=1")
    ups_summary = []
    for sw in sws:
        rows = q("SELECT ok, COUNT(*) AS c FROM uptime_log WHERE switch_id=? AND ts >= ? "
                 "GROUP BY ok", (sw["id"], since))
        total = sum(r["c"] for r in rows)
        ok = sum(r["c"] for r in rows if r["ok"] == 1)
        if total > 0:
            pct = round(100 * ok / total, 1)
            ups_summary.append((sw["name"], pct, total))
    if ups_summary:
        low = [(n, p, t) for n, p, t in ups_summary if p < 99]
        if low:
            sections.append(f"\n📉 Доступность < 99% ({len(low)} свичей):")
            for n, p, t in sorted(low, key=lambda x: x[1])[:10]:
                sections.append(f"  • {n}: {p}% за {t} замеров")
    if not sections:
        sections.append("✅ За сутки ничего не падало, новых устройств и петель не обнаружено.")
    sections.insert(0, f"📅 Ежедневный отчёт за {now()}:")
    return "\n".join(sections)


_LAST_DAILY_SEND = {"date": None}


def daily_report_loop():
    """Раз в день в заданный час отправляет сводку в Telegram."""
    time.sleep(60)
    while True:
        try:
            s = get_settings()
            if s.get("daily_report") == "1" and cluster_am_i_primary():
                try:
                    hour = max(0, min(23, int(s.get("daily_report_hour", "9") or 9)))
                except (ValueError, TypeError):
                    hour = 9
                today = datetime.now().strftime("%Y-%m-%d")
                if _LAST_DAILY_SEND["date"] != today and datetime.now().hour == hour:
                    text = daily_report_text()
                    send_telegram(text, s)
                    _LAST_DAILY_SEND["date"] = today
        except Exception as e:  # noqa: BLE001
            print("daily_report error:", e)
        # Проверяем раз в 30 минут — час ровно ловим с задержкой не более 30 мин
        time.sleep(1800)


def detect_loops():
    """Ищет MAC, которые за последние loop_window_min минут переключались между >= 2 портами
    одного свича >= loop_jumps раз. Это почти всегда петля в сети."""
    s = get_settings()
    if s.get("loop_detect") != "1":
        return
    try:
        window_min = max(5, int(s.get("loop_window_min", "60") or 60))
        jumps = max(2, int(s.get("loop_jumps", "4") or 4))
        quiet_h = max(1, int(s.get("loop_quiet_h", "6") or 6))
    except (ValueError, TypeError):
        window_min, jumps, quiet_h = 60, 4, 6
    since = (datetime.now() - timedelta(minutes=window_min)).strftime(TS_FMT)
    quiet_cutoff = time.time() - quiet_h * 3600
    # Группируем mac_moves по (switch_id, mac): считаем число записей и уникальных портов
    rows = q("""
        SELECT switch_id, mac, COUNT(*) as cnt, COUNT(DISTINCT if_index) as ports,
               GROUP_CONCAT(DISTINCT if_index) as ifxs
        FROM mac_moves
        WHERE ts >= ?
        GROUP BY switch_id, mac
        HAVING ports >= 2 AND cnt >= ?
    """, (since, jumps))
    if not rows:
        return
    now_t = time.time()
    for r in rows:
        sid = r["switch_id"]
        if now_t < LOOP_QUIET.get(sid, 0):
            continue
        who = _client_label(r["mac"])
        sw_label = _switch_label(sid)
        ports_list = r["ifxs"] or ""
        notify(f"♻️ Подозрение на петлю: {who}\n"
               f"   {sw_label}: MAC мелькал на {r['ports']} портах ({ports_list[:60]}), "
               f"{r['cnt']} перемещений за {window_min} мин — проверьте STP/кабель")
        LOOP_QUIET[sid] = now_t + quiet_h * 3600


def _fmt_mac(nums):
    return ":".join("%02X" % x for x in nums)


def get_fdb(sw, force=False):
    """MAC-адреса, изученные свичем, по портам: {'ports': {ifIndex: [(mac, vlan)]}, 'total': N, ...}."""
    hit = FDB_CACHE.get(sw["id"])
    if hit and not force and time.time() - hit[0] < 20:
        return hit[1]
    host, comm = sw["ip"], sw["snmp_community"] or "public"
    port = sw["port"] or 161
    ver = 1 if sw["snmp_version"] is None else sw["snmp_version"]
    rows, partial, last_err = {}, False, None
    # Q-BRIDGE (с VLAN) → BRIDGE-MIB; если нет колонки статуса — только порты
    for bases in ([OID_QFDB_PORT, OID_QFDB_STATUS], [OID_QFDB_PORT],
                  [OID_DFDB_PORT, OID_DFDB_STATUS], [OID_DFDB_PORT]):
        try:
            rows, partial = snmp_walk_cols(host, comm, bases, port, ver)
        except SnmpError as e:
            last_err = e
            continue
        if rows:
            break
    try:
        ifmap = {int(k): v[0] for k, v in snmp_walk_cols(host, comm, [OID_BPORT_IF], port, ver)[0].items()
                 if isinstance(v[0], int)}
    except (SnmpError, ValueError):
        ifmap = {}                            # нет таблицы — считаем, что номер порта моста = ifIndex
    if not rows:
        if last_err:
            raise SnmpError("свич не отдаёт таблицу MAC по SNMP (BRIDGE-MIB/Q-BRIDGE-MIB): " + str(last_err))
        if not ifmap:                         # таблицы пусты и моста нет — свич просто не публикует MAC
            raise SnmpError("свич не публикует таблицу MAC по SNMP (BRIDGE-MIB и Q-BRIDGE-MIB пусты)")
    ports, total = {}, 0
    for sfx, vals in rows.items():
        try:
            nums = [int(x) for x in sfx.split(".")]
        except ValueError:
            continue
        if len(nums) < 6 or not isinstance(vals[0], int) or vals[0] == 0:
            continue
        if len(vals) > 1 and vals[1] in (2, 4, 5):   # invalid / self / mgmt — собственные MAC свича
            continue
        vlan = nums[0] if len(nums) == 7 else 0
        ports.setdefault(ifmap.get(vals[0], vals[0]), []).append((_fmt_mac(nums[-6:]), vlan))
        total += 1
    res = {"ports": ports, "total": total, "partial": partial}
    FDB_CACHE[sw["id"]] = (time.time(), res)
    try:
        if cluster_am_i_primary():
            record_fdb(sw["id"], res)
    except Exception as e:  # noqa: BLE001  — история не должна ломать показ текущих данных
        print("mac history error:", e)
    return res


# ───────────────────────── Ubiquiti (airMAX wireless) ─────────────────────────
def _parse_ubnt_model(sysdescr):
    """Извлекает модель устройства из sysDescr Ubiquiti.
    Примеры: 'EdgeOS v1.10.11 (EdgeRouter X)', 'airOS AC.V8.7.4.42175.200316.1558 (Rocket 5AC Lite)',
    'UniFi 6.1.66 (USW-24-PoE)', 'EdgeSwitch 1.8.2 (ES-24-250W)'."""
    if not sysdescr:
        return ""
    s = sysdescr
    # Ищем модель в скобках
    m = re.search(r"\(([^\)]+)\)", s)
    if m:
        return m.group(1).strip()
    # Если скобок нет — берём первое слово после airOS/EdgeOS/UniFi
    m = re.match(r"^(airOS|EdgeOS|UniFi|EdgeSwitch|airMAX)[\s.]*(\S+)", s, re.I)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return s[:40]


def _is_ubnt_device(sysdescr):
    """True, если sysDescr указывает на устройство Ubiquiti."""
    if not sysdescr:
        return False
    s = sysdescr.lower()
    return any(k in s for k in ("ubiquiti", "airos", "airmax", "edgeos", "edgeswitch",
                                "unifi", "udm", "rocket", "nano", "powerbeam", "aircube"))


def read_ubnt_wireless(sw):
    """Читает беспроводные статистики airMAX (RSSI, CCQ, noise, tx/rx rate, ESSID).
    Возвращает dict {'type': 'airmax'|'airmax-ac', 'radios': [...]} или None.
    Вызывается только если устройство — airMAX (по sysDescr)."""
    host = sw["ip"]
    comm = sw["snmp_community"] or "public"
    port = int(sw["port"] or 161)
    ver = 1 if sw["snmp_version"] is None else int(sw["snmp_version"])
    bases = [UBNT_OID_RADIO_MODE, UBNT_OID_RADIO_FREQ, UBNT_OID_RADIO_ESSID,
             UBNT_OID_RADIO_RSSI, UBNT_OID_RADIO_CCQ, UBNT_OID_RADIO_TXPOWER,
             UBNT_OID_RADIO_NOISE, UBNT_OID_RADIO_TXRATE, UBNT_OID_RADIO_RXRATE,
             UBNT_OID_RADIO_MAC]
    try:
        rows, _ = snmp_walk_cols(host, comm, bases, port, ver, max_rows=10, deadline=10)
    except SnmpError:
        return None
    if not rows:
        # Возможно airMAX AC — там другая структура OIDs. Пробуем обходом ветки 1.3
        try:
            rows_ac, _ = snmp_walk_cols(host, comm, [UBNT_OID_AIRMAXAC], port, ver,
                                        max_rows=50, deadline=10)
        except SnmpError:
            rows_ac = {}
        if rows_ac:
            # У airMAX AC OIDs не задокументированы стабильно — просто отмечаем наличие
            return {"type": "airmax-ac", "radios": [], "raw_oids": len(rows_ac)}
        return None
    # Парсим таблицу радиомодулей
    radios = []
    for sfx, vals in rows.items():
        try:
            def _i(idx, default=0):
                v = vals[idx] if idx < len(vals) else None
                return v if isinstance(v, int) else default
            def _s(idx, default=""):
                v = vals[idx] if idx < len(vals) else None
                return str(v) if v else default
            mode = _i(0)
            radio = {
                "index": sfx,
                "mode": "AP" if mode == 1 else "station" if mode == 2 else str(mode),
                "freq_mhz": _i(1),
                "essid": _s(2),
                "rssi_dbm": _i(3),
                "ccq_pct": _i(4),
                "txpower_dbm": _i(5),
                "noise_dbm": _i(6),
                "tx_rate_mbps": _i(7),
                "rx_rate_mbps": _i(8),
                "mac": _s(9),
            }
            radios.append(radio)
        except (IndexError, TypeError, ValueError):
            continue
    if not radios:
        return None
    return {"type": "airmax", "radios": radios}


# ───────────────────────── SNMP Trap Listener (UDP/162) ─────────────────────────
def _parse_varbinds(vbl):
    """Разбирает VarBindList → dict {oid: value}."""
    out = {}
    j = 0
    while j < len(vbl):
        try:
            _, vb, j = _read(vbl, j)
            _, o_b, k = _read(vb, 0)
            vt, vv, _ = _read(vb, k)
            oid = _dec_oid(o_b)
            out[oid] = _decode_value(vt, vv)
        except Exception:  # noqa: BLE001
            break
    return out


def parse_trap(data, src_ip):
    """Разбирает SNMP v1/v2c trap-PDU. Возвращает dict или None."""
    try:
        tag, body, _ = _read(data, 0)
        if tag != 0x30:
            return None
        _, ver_b, i = _read(body, 0)
        version = int.from_bytes(ver_b, "big", signed=True)
        _, comm_b, i = _read(body, i)
        community = decode_text(comm_b)
        pdu_tag, pdu, _ = _read(body, i)
        if pdu_tag == 0xA4:          # v1 Trap-PDU
            return _parse_v1_trap(pdu, version, community, src_ip)
        if pdu_tag == 0xA7:          # v2c SNMPv2-Trap-PDU
            return _parse_v2c_trap(pdu, version, community, src_ip)
        return None
    except Exception:  # noqa: BLE001
        return None


def _parse_v1_trap(pdu, version, community, src_ip):
    _, ent_b, i = _read(pdu, 0)
    enterprise = _dec_oid(ent_b)
    _, agent_b, i = _read(pdu, i)
    agent_addr = ".".join(str(b) for b in agent_b) if len(agent_b) == 4 else src_ip
    _, gt_b, i = _read(pdu, i)
    generic_trap = int.from_bytes(gt_b, "big", signed=True)
    _, st_b, i = _read(pdu, i)
    specific_trap = int.from_bytes(st_b, "big", signed=True)
    _, ts_b, i = _read(pdu, i)
    uptime = int.from_bytes(ts_b, "big")
    _, vbl, _ = _read(pdu, i)
    varbinds = _parse_varbinds(vbl)
    kind, std_oid = V1_GENERIC_TRAPS.get(generic_trap, ("unknown", None))
    return {
        "version": "v1", "community": community, "src": src_ip,
        "agent_addr": agent_addr, "enterprise": enterprise,
        "generic_trap": generic_trap, "specific_trap": specific_trap,
        "uptime": uptime, "varbinds": varbinds,
        "trap_oid": std_oid or f"{enterprise}.0.{specific_trap}",
        "kind": kind,
    }


def _parse_v2c_trap(pdu, version, community, src_ip):
    _, _rid_b, i = _read(pdu, 0)         # request-id (не нужен)
    _, _es_b, i = _read(pdu, i)          # error-status
    _, _ei_b, i = _read(pdu, i)          # error-index
    _, vbl, _ = _read(pdu, i)
    varbinds = _parse_varbinds(vbl)
    trap_oid = varbinds.get(TRAP_OID_VAR, "")
    if isinstance(trap_oid, str):
        trap_oid = trap_oid.strip()
    uptime = varbinds.get(TRAP_OID_SYSUPTIME, 0) or 0
    kind = "unknown"
    if trap_oid == TRAP_OID_COLDSTART:
        kind = "coldStart"
    elif trap_oid == TRAP_OID_WARMSTART:
        kind = "warmStart"
    elif trap_oid == TRAP_OID_LINKDOWN:
        kind = "linkDown"
    elif trap_oid == TRAP_OID_LINKUP:
        kind = "linkUp"
    elif trap_oid == TRAP_OID_AUTHFAIL:
        kind = "authenticationFailure"
    elif trap_oid == TRAP_OID_EGPNEIGHBORLOSS:
        kind = "egpNeighborLoss"
    return {
        "version": "v2c", "community": community, "src": src_ip,
        "agent_addr": src_ip, "uptime": uptime, "varbinds": varbinds,
        "trap_oid": trap_oid, "kind": kind,
    }


def _extract_ifindex_from_varbinds(varbinds):
    """Извлекает ifIndex из varbinds linkUp/linkDown trap'а.
    Ищет OID вида 1.3.6.1.2.1.2.2.1.1.N со значением int — это и есть ifIndex.
    Некоторые свичи кладут ifIndex.N (1.3.6.1.2.1.2.2.1.1.<ifx>) со значением = ifx."""
    for oid, val in varbinds.items():
        if oid.startswith(OID_IFINDEX_PREFIX) and isinstance(val, int):
            try:
                # OID оканчивается на номер индекса, значение часто совпадает
                suffix = int(oid[len(OID_IFINDEX_PREFIX):].split(".")[0])
                return suffix if suffix > 0 else val
            except (ValueError, IndexError):
                return val
    return None


TRAP_STATS = {"count": 0, "last_ts": "", "last_src": "", "last_kind": "", "started": ""}


def handle_trap(data, src_ip):
    """Сопоставляет trap со свичом по IP и генерирует событие."""
    parsed = parse_trap(data, src_ip)
    if not parsed:
        return
    TRAP_STATS["count"] += 1
    TRAP_STATS["last_ts"] = now()
    TRAP_STATS["last_src"] = src_ip
    TRAP_STATS["last_kind"] = parsed["kind"]
    # Ищем свич по IP отправителя
    sw = q("SELECT * FROM switches WHERE ip=?", (src_ip,), one=True)
    if not sw:
        # Может быть свич с этим адресом как маршрутизатор trap'а (agent_addr отличается) — попробуем agent_addr
        agent = parsed.get("agent_addr")
        if agent and agent != src_ip:
            sw = q("SELECT * FROM switches WHERE ip=?", (agent,), one=True)
    if not sw:
        return   # trap от неизвестного устройства — игнорируем
    label = f"{sw['name']} ({sw['ip']})"
    kind = parsed["kind"]
    # Подавление если свич в обслуживании или родитель упал
    in_maint = is_in_maintenance(sw)
    parent_down = is_parent_down(sw["id"]) if get_settings().get("parent_suppress") == "1" else False
    suppress = in_maint or parent_down
    if kind in ("coldStart", "warmStart"):
        notify(f"🔄 Свич {label}: {kind} (trap, uptime={parsed.get('uptime', 0)} с)")
        return
    if kind == "authenticationFailure":
        notify(f"⚠️ SNMP auth failure на {label} (trap от {parsed.get('agent_addr', src_ip)})")
        return
    if kind in ("linkDown", "linkUp"):
        ifx = _extract_ifindex_from_varbinds(parsed["varbinds"])
        descr = _port_descr(sw["id"], ifx) if ifx else "?"
        # Обновляем port_state, чтобы последующий poll не алертил повторно
        try:
            state = json.loads(sw["port_state"] or "{}")
        except (ValueError, TypeError):
            state = {}
        idx = str(ifx) if ifx else "0"
        e = state.get(idx) or {"state": "up", "pending": None, "cnt": 0}
        new_state = "up" if kind == "linkUp" else "down"
        e["state"] = new_state
        e["pending"] = None
        e["cnt"] = 0
        if descr and descr != f"#{ifx}":
            e["descr"] = descr
        state[idx] = e
        ts = now()
        q("UPDATE switches SET port_state=?, last_check=?, last_change=? WHERE id=?",
          (json.dumps(state), ts, ts, sw["id"]))
        if suppress:
            why = " (обслуживание)" if in_maint else " (родитель недоступен)"
            q("INSERT INTO events(ts, text) VALUES(?, ?)",
              (ts, f"🔌 Порт {descr} (#{ifx}) на {label}: " +
               ("🟢 поднялся" if kind == "linkUp" else "🔴 упал") + f" (trap){why}"))
            return
        msg = f"🔌 Порт {descr} (#{ifx}) на {label}: " + ("🟢 поднялся" if kind == "linkUp" else "🔴 упал")
        msg += " (trap, мгновенно)"
        if kind == "linkDown":
            try:
                msg += last_clients_text(sw["id"], int(ifx)) if ifx else ""
            except Exception:  # noqa: BLE001
                pass
        notify(msg)
        return
    # enterpriseSpecific или неизвестный — просто логируем
    notify(f"ℹ️ Enterprise trap от {label}: {parsed.get('trap_oid', '?')} "
           f"(generic={parsed.get('generic_trap')}, specific={parsed.get('specific_trap')})")


def trap_loop():
    """Слушает UDP-порт SNMP traps — только если узел primary.
    Standby держит сокет закрытым, чтобы при failover новый primary мог забиндить порт."""
    time.sleep(15)
    sock = None
    last_primary_check = 0
    while True:
        try:
            # Проверяем primary-статус каждые 5 секунд
            if time.time() - last_primary_check > 5:
                last_primary_check = time.time()
                is_prim = cluster_am_i_primary()
                if is_prim and sock is None:
                    fam, typ, proto, _, _ = socket.getaddrinfo("0.0.0.0", SNMP_TRAP_PORT,
                                                                type=socket.SOCK_DGRAM)[0]
                    sock = socket.socket(fam, typ, proto)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("0.0.0.0", SNMP_TRAP_PORT))
                    sock.settimeout(1)   # короткий таймаут для частых проверок primary-статуса
                    TRAP_STATS["started"] = now()
                    print(f"trap listener: primary, listening UDP/{SNMP_TRAP_PORT}")
                elif not is_prim and sock is not None:
                    try: sock.close()
                    except Exception: pass
                    sock = None
                    TRAP_STATS["started"] = ""
                    print("trap listener: lost primary, socket closed")
            if sock is not None:
                try:
                    data, src = sock.recvfrom(65535)
                    try:
                        handle_trap(data, src[0])
                    except Exception as e:  # noqa: BLE001
                        print(f"trap handle error from {src[0]}:", e)
                except socket.timeout:
                    pass
            else:
                time.sleep(1)
        except OSError as e:
            if sock is None:
                # Вероятно: нет прав на порт < 1024 (CAP_NET_BIND_SERVICE) или порт занят
                if not TRAP_STATS.get("started"):
                    print(f"trap listener: не удалось bind UDP/{SNMP_TRAP_PORT}: {e}. "
                          f"Добавьте CAP_NET_BIND_SERVICE в systemd или SNMP_TRAP_PORT=1162 + iptables redirect.")
            time.sleep(60)
            if sock:
                try: sock.close()
                except Exception: pass
                sock = None
        except Exception as e:  # noqa: BLE001
            print("trap listener error:", e)
            time.sleep(30)
            if sock:
                try: sock.close()
                except Exception: pass
                sock = None


# ───────────────────────── MikroTik (RouterOS API) ─────────────────────────
class MtError(Exception):
    pass


def _mt_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return (n | 0x8000).to_bytes(2, "big")
    if n < 0x200000:
        return (n | 0xC00000).to_bytes(3, "big")
    if n < 0x10000000:
        return (n | 0xE0000000).to_bytes(4, "big")
    return b"\xF0" + n.to_bytes(4, "big")


class MtApi:
    """Минимальный клиент RouterOS API (порт 8728 / 8729 TLS), без внешних библиотек."""

    def __init__(self, host, port=8728, tls=False, timeout=6, enc="auto"):
        self.enc = enc
        raw = socket.create_connection((host, int(port)), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE            # у роутера обычно самоподписанный сертификат
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        self.sock = raw

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise MtError("MikroTik закрыл соединение")
            buf += chunk
        return buf

    def _read_len(self):
        b = self._recv(1)[0]
        if b < 0x80:
            return b
        if b < 0xC0:
            return ((b & 0x3F) << 8) | self._recv(1)[0]
        if b < 0xE0:
            return ((b & 0x1F) << 16) | int.from_bytes(self._recv(2), "big")
        if b < 0xF0:
            return ((b & 0x0F) << 24) | int.from_bytes(self._recv(3), "big")
        return int.from_bytes(self._recv(4), "big")

    def _sentence(self):
        words = []
        while True:
            n = self._read_len()
            if n == 0:
                return words
            words.append(decode_text(self._recv(n), self.enc))

    def talk(self, words):
        """Отправляет команду, возвращает ([строки !re как dict], атрибуты !done)."""
        data = b""
        for w in words:
            wb = w.encode("utf-8")
            data += _mt_len(len(wb)) + wb
        self.sock.sendall(data + b"\x00")
        rows = []
        while True:
            sent = self._sentence()
            if not sent:
                continue
            attrs = {}
            for w in sent[1:]:
                if w.startswith("=") and "=" in w[1:]:
                    k, _, v = w[1:].partition("=")
                    attrs[k] = v
            if sent[0] == "!re":
                rows.append(attrs)
            elif sent[0] == "!done":
                return rows, attrs
            elif sent[0] in ("!trap", "!fatal"):
                raise MtError(attrs.get("message") or (sent[1] if len(sent) > 1 else "ошибка RouterOS"))

    def login(self, user, pw):
        _rows, done = self.talk(["/login", "=name=" + user, "=password=" + pw])
        if "ret" in done:                      # RouterOS < 6.43: ответ на challenge
            chal = bytes.fromhex(done["ret"])
            resp = "00" + hashlib.md5(b"\x00" + pw.encode() + chal).hexdigest()
            self.talk(["/login", "=name=" + user, "=response=" + resp])


def norm_mac(x):
    h = re.sub(r"[^0-9A-Fa-f]", "", x or "")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper() if len(h) == 12 else ""


def mikrotik_fetch(s):
    """{MAC: {ip, name, comment, iface}} из DHCP-аренд и ARP-таблицы MikroTik."""
    host = s["mt_host"].strip()
    api = MtApi(host, int(s["mt_port"] or 8728), s["mt_tls"] == "1", enc=s["mt_encoding"])
    try:
        api.login(s["mt_user"].strip(), s["mt_pass"])
        arp, _ = api.talk(["/ip/arp/print", "=.proplist=address,mac-address,interface"])
        try:
            leases, _ = api.talk(["/ip/dhcp-server/lease/print", "=.proplist=address,active-address,"
                                  "mac-address,active-mac-address,host-name,comment"])
        except MtError:
            leases = []                        # DHCP-сервера на роутере может не быть
        try:
            hosts, _ = api.talk(["/interface/bridge/host/print", "=.proplist=mac-address,on-interface,local"])
        except MtError:
            hosts = []                         # нет моста / нет прав — не критично
        try:
            neigh, _ = api.talk(["/ip/neighbor/print", "=.proplist=address,mac-address,interface,identity"])
        except MtError:
            neigh = []
    finally:
        api.close()
    clients = {}
    for lease in leases:
        mac = norm_mac(lease.get("active-mac-address") or lease.get("mac-address"))
        if mac:
            clients[mac] = {"ip": lease.get("active-address") or lease.get("address") or "",
                            "name": lease.get("host-name", ""), "comment": lease.get("comment", ""), "iface": "", "port": ""}
    arp_ips = {}
    for a in arp:
        mac = norm_mac(a.get("mac-address"))
        if not mac:
            continue
        c = clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})
        if a.get("address"):
            arp_ips.setdefault(mac, []).append(a["address"])
        c["iface"] = a.get("interface", "")
    for mac, ips in arp_ips.items():           # ARP — текущая правда; несколько адресов на один MAC перечисляем
        clients[mac]["ip"] = ", ".join(dict.fromkeys(ips))
    for h in hosts:                            # на каком физическом порту MikroTik виден MAC
        mac = norm_mac(h.get("mac-address"))
        if mac and h.get("local") != "true" and h.get("on-interface"):
            clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})["port"] = h["on-interface"]
    for n in neigh:                            # соседи по LLDP/MNDP: точный физический порт роутера
        mac = norm_mac(n.get("mac-address"))
        ports = [t for t in (n.get("interface") or "").split(",") if t and not t.lower().startswith("bridge")]
        if not mac or not ports:
            continue
        c = clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})
        c["port"] = ports[0]
        addr = n.get("address") or ""
        if not c["ip"] and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", addr):
            c["ip"] = addr
        if not c["name"]:
            c["name"] = n.get("identity", "")
    return clients


def mt_error_text(e):
    if isinstance(e, MtError):
        return str(e)
    if isinstance(e, socket.timeout):
        return "таймаут подключения к MikroTik — проверьте адрес и порт API"
    if isinstance(e, ConnectionRefusedError):
        return "порт закрыт — включите службу: /ip service enable api (или api-ssl)"
    if isinstance(e, socket.gaierror):
        return "не удалось определить адрес MikroTik"
    if isinstance(e, ssl.SSLError):
        return "ошибка TLS (api-ssl): " + str(e)[:120]
    return str(e)[:200] or e.__class__.__name__


def update_clients(force=False):
    """Обновляет таблицу clients из MikroTik. Возвращает (кол-во, ошибка)."""
    s = get_settings()
    if not s["mt_host"].strip() or (s["mt_enabled"] != "1" and not force):
        return 0, ""
    try:
        found = mikrotik_fetch(s)
    except Exception as e:  # noqa: BLE001
        msg = mt_error_text(e)
        set_setting("mt_last_error", f"{now()} — {msg}")
        return 0, msg
    ts = now()
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for mac, d in found.items():
            c.execute(
                "INSERT INTO clients(mac, ip, name, comment, iface, updated, mt_port, host_ts) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, iface=excluded.iface, updated=excluded.updated, "
                "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE clients.name END, "
                "comment=CASE WHEN excluded.comment!='' THEN excluded.comment ELSE clients.comment END, "
                "mt_port=CASE WHEN excluded.mt_port!='' THEN excluded.mt_port ELSE clients.mt_port END, "
                "host_ts=CASE WHEN excluded.mt_port!='' THEN excluded.host_ts ELSE clients.host_ts END",
                (mac, d["ip"], d["name"], d["comment"], d["iface"], ts, d["port"], ts if d["port"] else ""))
        c.commit()
    finally:
        c.close()
    set_setting("mt_fetch_ts", ts)
    set_setting("mt_last", f"{ts} — клиентов: {len(found)}")
    set_setting("mt_last_error", "")
    return len(found), ""


def clients_loop():
    while True:
        try:
            if cluster_am_i_primary():
                update_clients()
        except Exception as e:  # noqa: BLE001
            print("mikrotik error:", e)
        try:
            time.sleep(max(15, int(get_settings()["mt_refresh"])))
        except (ValueError, TypeError):
            time.sleep(60)


def _ip_key(ip):
    try:
        return (0, int(ipaddress.ip_address((ip or "").split(",")[0].strip())))
    except ValueError:
        return (1, 0)


def _fmt_ticks(t):
    s = int(t) // 100
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    return f"{d} д {h} ч {s // 60} мин"


def check_snmp(sw):
    """Доступность = ответ на запрос sysUpTime. Заодно читаем состояние выбранных портов,
    счётчики трафика/ошибок (если включены) и беспроводные метрики Ubiquiti airMAX."""
    host, port = sw["ip"], int(sw["port"] or 161)
    comm = sw["snmp_community"] or "public"
    ver = 1 if sw["snmp_version"] is None else int(sw["snmp_version"])
    up = dict(snmp_request(host, comm, [OID_UPTIME], port, ver)).get(OID_UPTIME)
    extra = {"uptime": up if isinstance(up, int) else None, "ports": {}, "name": None,
             "counters": {}, "ubnt": None, "model": None}
    # sysDescr — для определения модели и Ubiquiti-устройств
    sysdescr = None
    try:
        sysdescr = dict(snmp_request(host, comm, [UBNT_OID_SYSDESCR], port, ver)).get(UBNT_OID_SYSDESCR)
    except SnmpError:
        pass
    if isinstance(sysdescr, str) and sysdescr.strip():
        extra["model"] = _parse_ubnt_model(sysdescr)
        if _is_ubnt_device(sysdescr):
            # Читаем беспроводные метрики airMAX
            try:
                ubnt = read_ubnt_wireless(sw)
                if ubnt:
                    extra["ubnt"] = ubnt
            except Exception:  # noqa: BLE001
                pass
    if sw["name"] == sw["ip"]:                # имя не задано вручную — берём sysName со свича
        try:
            nm = dict(snmp_request(host, comm, [OID_SYSNAME], port, ver)).get(OID_SYSNAME)
            if isinstance(nm, str) and nm.strip():
                extra["name"] = nm.strip()[:100]
        except SnmpError:
            pass
    ports = [int(x) for x in (sw["watch_ports"] or "").split(",") if x.strip().isdigit()][:MAX_WATCH_PORTS]
    s = get_settings()
    want_counters = s.get("port_counters") == "1"
    # v2c → предпочитаем 64-битные счётчики; v1 — только 32-битные
    use_hc = want_counters and ver == 2
    for i in range(0, len(ports), 4):         # небольшими пачками (по 4 порта = 8-12 OID)
        chunk = ports[i:i + 4]
        oids = []
        for n in chunk:
            oids += [f"{OID_IFSTATUS}.{n}", f"{OID_IFDESCR}.{n}"]
            if want_counters:
                # 32-битные всегда читаем (есть на любом свиче)
                oids += [f"{OID_IFINOCT}.{n}", f"{OID_IFOUTOCT}.{n}",
                         f"{OID_IFINERR}.{n}", f"{OID_IFOUTERR}.{n}",
                         f"{OID_IFINDISC}.{n}", f"{OID_IFOUTDISC}.{n}",
                         f"{OID_IFSPEED}.{n}"]
                if use_hc:
                    oids += [f"{OID_IFHCINOCT}.{n}", f"{OID_IFHCOUTOCT}.{n}",
                             f"{OID_IFHIGHSPEED}.{n}", f"{OID_ALIAS}.{n}"]
        try:
            vals = dict(snmp_request(host, comm, oids, port, ver))
        except SnmpError:
            continue                          # порты — вторичны, на доступность свича не влияют
        for n in chunk:
            st = vals.get(f"{OID_IFSTATUS}.{n}")
            if isinstance(st, int):
                descr = str(vals.get(f"{OID_IFDESCR}.{n}") or f"порт {n}")
                if use_hc:
                    alias = vals.get(f"{OID_ALIAS}.{n}")
                    if isinstance(alias, str) and alias.strip():
                        descr = f"{descr} ({alias.strip()[:40]})"
                extra["ports"][n] = (descr, st)
            if want_counters and isinstance(st, int) and st == 1:
                # HC-счётчики если есть, иначе 32-бит
                in_oct = vals.get(f"{OID_IFHCINOCT}.{n}") if use_hc else None
                if not isinstance(in_oct, int):
                    in_oct = vals.get(f"{OID_IFINOCT}.{n}")
                out_oct = vals.get(f"{OID_IFHCOUTOCT}.{n}") if use_hc else None
                if not isinstance(out_oct, int):
                    out_oct = vals.get(f"{OID_IFOUTOCT}.{n}")
                speed = vals.get(f"{OID_IFSPEED}.{n}")
                if use_hc and isinstance(vals.get(f"{OID_IFHIGHSPEED}.{n}"), int):
                    # ifHighSpeed в Mbps → переводим в bps для единообразия
                    speed = int(vals.get(f"{OID_IFHIGHSPEED}.{n}")) * 1_000_000
                extra["counters"][n] = {
                    "in_oct": in_oct if isinstance(in_oct, int) else 0,
                    "out_oct": out_oct if isinstance(out_oct, int) else 0,
                    "in_err": vals.get(f"{OID_IFINERR}.{n}") or 0,
                    "out_err": vals.get(f"{OID_IFOUTERR}.{n}") or 0,
                    "in_disc": vals.get(f"{OID_IFINDISC}.{n}") or 0,
                    "out_disc": vals.get(f"{OID_IFOUTDISC}.{n}") or 0,
                    "speed": speed if isinstance(speed, int) else 0,
                    "descr": extra["ports"].get(n, (f"порт {n}", 0))[0],
                }
    return True, extra


def apply_snmp_extra(sw, extra, threshold):
    label = f"{sw['name']} ({sw['ip']})"
    if extra.get("name"):
        q("UPDATE switches SET name=? WHERE id=? AND name=ip", (extra["name"], sw["id"]))
    up, last = extra.get("uptime"), sw["last_uptime"]
    if up is not None and last is not None and up < last and last < 0xF0000000:
        notify(f"🔄 Свич перезагрузился: {label}. Аптайм сейчас: {_fmt_ticks(up)}")
    # Модель из sysDescr (для всех SNMP-свичей, не только Ubiquiti)
    if extra.get("model"):
        # Сохраняем модель в last_error? Нет — отдельной колонки нет, показываем в UI
        # через /api/switches. Пока просто логируем при первом появлении.
        pass
    try:
        state = json.loads(sw["port_state"] or "{}")
    except ValueError:
        state = {}
    for idx, (descr, st) in extra["ports"].items():
        cur = "up" if st == 1 else "down"
        e = state.get(str(idx)) or {"state": cur, "pending": None, "cnt": 0}
        if cur == e["state"]:
            e["pending"], e["cnt"] = None, 0
        else:
            if e.get("pending") == cur:
                e["cnt"] += 1
            else:
                e["pending"], e["cnt"] = cur, 1
            if e["cnt"] >= threshold:         # подтверждено несколькими проверками подряд
                e["state"], e["pending"], e["cnt"] = cur, None, 0
                msg = f"🔌 Порт {_port_descr(sw['id'], int(idx))} (#{idx}) на {label}: " + ("🟢 поднялся" if cur == "up" else "🔴 упал")
                if cur == "down":
                    try:
                        msg += last_clients_text(sw["id"], int(idx))
                    except Exception:  # noqa: BLE001
                        pass
                notify(msg)
        e["descr"] = descr
        state[str(idx)] = e
    q("UPDATE switches SET last_uptime=?, port_state=? WHERE id=?",
      (up if up is not None else last, json.dumps(state), sw["id"]))
    # Счётчики трафика/ошибок
    if extra.get("counters"):
        try:
            apply_port_counters(sw, extra["counters"], threshold)
        except Exception as e:  # noqa: BLE001
            print(f"counters error for {sw['ip']}:", e)
    # Ubiquiti airMAX wireless stats
    if extra.get("ubnt"):
        try:
            apply_ubnt_extra(sw, extra["ubnt"], threshold)
        except Exception as e:  # noqa: BLE001
            print(f"ubnt error for {sw['ip']}:", e)


# ───────────────────────── Ubiquiti wireless alerts ─────────────────────────
_UBNT_WIRELESS_QUIET = {}   # {(sid, radio_idx): last_alert_ts} — троттлинг тревог


def apply_ubnt_extra(sw, ubnt, threshold):
    """Проверяет беспроводные метрики airMAX и алертит при деградации радиосвязи.
    Сохраняет wireless stats в БД (колонка ubnt_state) для отображения в UI.
    Тревоги:
    - RSSI < -75 dBm → «Слабый сигнал беспроводной связи»
    - CCQ < 50% → «Низкое качество связи (CCQ)»
    - Noise floor > -85 dBm → «Высокий уровень шума»
    Троттлинг: не чаще раза в 30 минут на каждый радиомодуль."""
    sid = sw["id"]
    label = f"{sw['name']} ({sw['ip']})"
    # Сохраняем stats в БД
    try:
        q("UPDATE switches SET ubnt_state=? WHERE id=?", (json.dumps(ubnt), sid))
    except Exception:  # noqa: BLE001
        pass
    now_t = time.time()
    quiet_cutoff = now_t - 1800   # 30 минут
    # Чистим устаревшие записи троттлинга
    for k in list(_UBNT_WIRELESS_QUIET.keys()):
        if _UBNT_WIRELESS_QUIET[k] < quiet_cutoff:
            del _UBNT_WIRELESS_QUIET[k]
    for radio in ubnt.get("radios", []):
        idx = radio.get("index", "0")
        key = (sid, idx)
        rssi = radio.get("rssi_dbm", 0)
        ccq = radio.get("ccq_pct", 0)
        noise = radio.get("noise_dbm", 0)
        essid = radio.get("essid", "")
        mode = radio.get("mode", "?")
        freq = radio.get("freq_mhz", 0)
        tx = radio.get("tx_rate_mbps", 0)
        rx = radio.get("rx_rate_mbps", 0)
        alerts = []
        if rssi < -75 and rssi != 0:
            alerts.append(f"слабый сигнал: RSSI={rssi} dBm")
        if ccq < 50 and ccq != 0:
            alerts.append(f"низкое качество: CCQ={ccq}%")
        if noise > -85 and noise != 0:
            alerts.append(f"высокий шум: noise={noise} dBm")
        if alerts and now_t > _UBNT_WIRELESS_QUIET.get(key, 0):
            radio_desc = f"радио #{idx} ({mode}"
            if essid:
                radio_desc += f", {essid}"
            if freq:
                radio_desc += f", {freq} МГц"
            radio_desc += f", tx={tx}/rx={rx} Мбит/с)"
            notify(f"📡 Деградация радиосвязи на {label} — {radio_desc}:\n   " + "; ".join(alerts))
            _UBNT_WIRELESS_QUIET[key] = now_t


def _fmt_rate(bps):
    """Человекочитаемая скорость: 1.2 Мбит/с, 850 Кбит/с."""
    if not bps or bps < 0:
        return "0"
    units = [(1_000_000_000, "Гбит/с"), (1_000_000, "Мбит/с"), (1_000, "Кбит/с")]
    for v, u in units:
        if bps >= v:
            return f"{bps / v:.1f} {u}"
    return f"{bps} бит/с"


def apply_port_counters(sw, counters, threshold):
    """Сравнивает счётчики с предыдущим циклом, пишет в port_counters и алертит при росте ошибок."""
    s = get_settings()
    err_thr = max(1, int(s.get("port_err_threshold", "10") or 10))
    speed_alert_pct = max(50, min(99, int(s.get("port_speed_alert", "90") or 90)))
    label = f"{sw['name']} ({sw['ip']})"
    ts = now()
    sid = sw["id"]
    # Берём последние сохранённые значения для каждого порта
    last = {}
    for r in q("SELECT if_index, in_octets, out_octets, in_errors, out_errors, "
               "in_discards, out_discards, ts, speed_bps FROM port_counters "
               "WHERE switch_id=? AND ts = (SELECT MAX(ts) FROM port_counters p2 "
               "WHERE p2.switch_id=? AND p2.if_index=port_counters.if_index)",
               (sid, sid)):
        last[int(r["if_index"])] = r
    for ifx, cur in counters.items():
        ifx = int(ifx)
        prev = last.get(ifx)
        # Записываем текущие значения
        q("INSERT OR REPLACE INTO port_counters(switch_id, if_index, ts, "
          "in_octets, out_octets, in_errors, out_errors, in_discards, out_discards, speed_bps) "
          "VALUES(?,?,?,?,?,?,?,?,?,?)",
          (sid, ifx, ts, cur["in_oct"], cur["out_oct"], cur["in_err"], cur["out_err"],
           cur["in_disc"], cur["out_disc"], cur["speed"]))
        if not prev:
            continue
        # Дельта за время между замерами
        try:
            dt = (datetime.strptime(ts, TS_FMT) - datetime.strptime(prev["ts"], TS_FMT)).total_seconds()
        except (ValueError, TypeError):
            dt = 0
        if dt <= 0:
            continue
        # Счётчик мог сброситься (перезагрузка свича) — пропускаем такой цикл
        d_in = max(0, cur["in_oct"] - prev["in_octets"])
        d_out = max(0, cur["out_oct"] - prev["out_octets"])
        d_in_err = max(0, cur["in_err"] - prev["in_errors"])
        d_out_err = max(0, cur["out_err"] - prev["out_errors"])
        d_in_disc = max(0, cur["in_disc"] - prev["in_discards"])
        d_out_disc = max(0, cur["out_disc"] - prev["out_discards"])
        # Тревоги об ошибках
        total_err = d_in_err + d_out_err + d_in_disc + d_out_disc
        if total_err >= err_thr:
            notify(f"⚠️ Ошибки на порту {cur['descr']} (#{ifx}) свича {label}: "
                   f"+{total_err} за {int(dt)}с "
                   f"(in_err=+{d_in_err}, out_err=+{d_out_err}, "
                   f"in_disc=+{d_in_disc}, out_disc=+{d_out_disc}). "
                   f"Проверьте кабель и порт.")
        # Предупреждение о высокой загрузке
        speed = cur["speed"] or prev["speed_bps"] or 0
        if speed > 0:
            in_bps = d_in * 8 / dt
            out_bps = d_out * 8 / dt
            pct = max(in_bps, out_bps) * 100 / speed
            if pct >= speed_alert_pct:
                notify(f"📈 Высокая загрузка порта {cur['descr']} (#{ifx}) на {label}: "
                       f"{_fmt_rate(in_bps)} in / {_fmt_rate(out_bps)} out "
                       f"({pct:.0f}% от {speed / 1_000_000:.0f} Мбит/с). "
                       f"Возможно, узкое место.")


def check_switch(sw, strict=True):
    """Возвращает (доступен, данные SNMP | None, текст ошибки, snmp_не_ответил, latency_ms).
    SNMP-свич, у которого молчит SNMP, при strict=True считается недоступным; ping нужен лишь
    чтобы в причине написать, что именно не отвечает («свич лёг» или «закрыт SNMP/community»)."""
    if sw["check_type"] == "snmp":
        try:
            ok, extra = check_snmp(sw)
            return ok, extra, "", False, 0     # SNMP-запрос = собственная «задержка», отдельно не измеряем
        except Exception as e:  # noqa: BLE001
            err = str(e)[:200] or e.__class__.__name__
            ok, lat = _check_basic(sw)
            if ok:
                if not strict:
                    return True, None, err, True, lat
                return False, None, "SNMP не отвечает (ping проходит — проверьте SNMP/community на свиче): " + err, True, lat
            return False, None, "SNMP и ping не отвечают: " + err, True, 0
    ok, lat = _check_basic(sw)
    return ok, None, "", False, lat


def _check_basic(sw):
    """Возвращает (ok, latency_ms) — пинг/TCP с измерением задержки."""
    ip = sw["ip"]
    try:
        if sw["check_type"] == "tcp" and sw["port"]:
            t0 = time.time()
            with socket.create_connection((ip, int(sw["port"])), timeout=3):
                return True, int((time.time() - t0) * 1000)
        # ping: парсим вывод чтобы вытащить latency (Linux: «time=12.3 ms», Windows: «time=12ms»)
        cmd = (["ping", "-n", "1", "-w", "2000", ip] if IS_WIN
               else ["ping", "-c", "1", "-W", "2", ip])
        cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=6, text=True)
        if cp.returncode != 0:
            return False, 0
        m = re.search(r"time[=<]([\d.]+)\s*ms", cp.stdout or "")
        lat = int(float(m.group(1))) if m else 0
        return True, lat
    except Exception:  # noqa: BLE001
        return False, 0


def recent_downs(label, hours=1):
    since = (datetime.now() - timedelta(hours=hours)).strftime(TS_FMT)
    return q("SELECT COUNT(*) c FROM events WHERE ts>=? AND text LIKE ?",
             (since, f"🔴 Свич недоступен: {label}%"), one=True)["c"]


def apply_result(sw, ok, threshold, err="", snmp_failed=False, pend=None, latency_ms=0):
    ts = now()
    label = f"{sw['name']} ({sw['ip']})"
    sid = sw["id"]
    # Зависимости и обслуживание: пишем в uptime_log всегда, но тревоги можем подавить
    in_maint = is_in_maintenance(sw)
    parent_down = is_parent_down(sid) if get_settings().get("parent_suppress") == "1" else False
    suppress_alerts = in_maint or parent_down
    # Записываем latency и uptime-точку
    if latency_ms is not None:
        q("UPDATE switches SET last_latency_ms=? WHERE id=?", (int(latency_ms), sid))
    try:
        record_uptime(sid, ok, latency_ms)
    except Exception:  # noqa: BLE001
        pass
    if ok:
        if sw["status"] == "down":
            try:
                delta = datetime.now() - datetime.strptime(sw["last_change"], TS_FMT)
                dur = f" Простой: {int(delta.total_seconds() // 60)} мин."
            except Exception:  # noqa: BLE001
                dur = ""
            if suppress_alerts:
                # свич поднялся, но мы его не алертили как упавший — не алертим и восстановление
                pass
            else:
                emit("up", f"✅ Свич снова доступен: {label}.{dur}", pend,
                     send=get_settings()["notify_up"] == "1")
        changed = ts if sw["status"] != "up" else sw["last_change"]
        q("UPDATE switches SET status='up', fail_count=0, last_check=?, last_change=?, last_error=? WHERE id=?",
          (ts, changed, err or None, sid))
        if sw["check_type"] == "snmp":        # свич жив по ping, но SNMP молчит — отдельное предупреждение
            warn = sw["snmp_warn"] or 0
            if snmp_failed:
                sf = (sw["snmp_fail"] or 0) + 1
                if sf >= threshold and not warn and not suppress_alerts:
                    notify(f"⚠️ SNMP не отвечает, хотя свич пингуется: {label}. {err}")
                    warn = 1
                q("UPDATE switches SET snmp_fail=?, snmp_warn=? WHERE id=?", (sf, warn, sid))
            elif warn or sw["snmp_fail"]:
                if warn and not suppress_alerts:
                    notify(f"✅ SNMP снова отвечает: {label}")
                q("UPDATE switches SET snmp_fail=0, snmp_warn=0 WHERE id=?", (sid,))
    else:
        fc = sw["fail_count"] + 1
        if fc >= threshold and sw["status"] != "down":
            if suppress_alerts:
                # Не алертим: свич в обслуживании, либо родитель уже упал и мы об этом сообщили
                # В журнал всё же пишем — для отчётов
                why = " (обслуживание)" if in_maint else " (родитель недоступен)"
                q("INSERT INTO events(ts, text) VALUES(?, ?)",
                  (ts, f"🔴 Свич недоступен: {label}{why}" + (f"\n{err}" if err else "")))
                q("UPDATE switches SET status='down', snmp_warn=0, snmp_fail=0, fail_count=?, "
                  "last_check=?, last_change=?, last_error=? WHERE id=?",
                  (fc, ts, ts, err or None, sid))
            else:
                flaps = recent_downs(label) + 1
                text = f"🔴 Свич недоступен: {label}"
                if err:
                    text += f"\n{err}"
                if flaps >= FLAP_N:
                    text += f"\n⚠️ Нестабильная связь: {flaps}-е падение за последний час"
                emit("down", text, pend)
                q("UPDATE switches SET status='down', snmp_warn=0, snmp_fail=0, fail_count=?, "
                  "last_check=?, last_change=?, last_error=? WHERE id=?",
                  (fc, ts, ts, err or None, sid))
        else:
            q("UPDATE switches SET fail_count=?, last_check=?, last_error=? WHERE id=?",
              (fc, ts, err or None, sid))


def run_checks():
    s = get_settings()
    threshold = max(1, int(s["threshold"] or 1))
    strict = s["snmp_strict"] != "0"
    switches = q("SELECT * FROM switches WHERE enabled=1")
    if not switches:
        return
    # Сортируем свичи по глубине в дереве зависимостей (родители вперёд).
    # Так при apply_result дочерних уже будет знать статус родителя.
    depth_cache = {}
    def _depth(sw):
        sid = sw["id"]
        if sid not in depth_cache:
            depth_cache[sid] = switch_depth(sid)
        return depth_cache[sid]
    switches = sorted(switches, key=_depth)
    with ThreadPoolExecutor(max_workers=min(32, len(switches))) as ex:
        results = list(ex.map(lambda sw: (sw, *check_switch(sw, strict)), switches))
    pend = {"down": [], "up": []}
    for sw, ok, extra, err, snmp_failed, lat in results:
        try:
            apply_result(sw, ok, threshold, err, snmp_failed, pend, latency_ms=lat)
            if ok and extra:
                apply_snmp_extra(sw, extra, threshold)
        except Exception as e:  # noqa: BLE001  — сбой по одному свичу не должен останавливать остальных
            print(f"apply error for {sw['ip']}:", e)
    flush_pending(pend)


CHECK_LOCK = threading.Lock()
MONITOR_PROCESS_STARTED = time.monotonic()
LAST_CYCLE = None
LAST_CYCLE_MONOTONIC = None
CYCLE_STARTED = ""
CYCLE_STARTED_MONOTONIC = None
LAST_CYCLE_ERROR = ""
CYCLES_TOTAL = 0


def cycle():
    """Один полный цикл: проверка всех свичей + отправка очереди в Telegram."""
    global LAST_CYCLE, LAST_CYCLE_MONOTONIC, CYCLE_STARTED, CYCLE_STARTED_MONOTONIC
    global LAST_CYCLE_ERROR, CYCLES_TOTAL
    with CHECK_LOCK:
        CYCLE_STARTED = now()
        CYCLE_STARTED_MONOTONIC = time.monotonic()
        try:
            run_checks()
            flush_outbox()
            LAST_CYCLE = time.time()
            LAST_CYCLE_MONOTONIC = time.monotonic()
            LAST_CYCLE_ERROR = ""
        except Exception as e:  # noqa: BLE001
            LAST_CYCLE_ERROR = f"{now()} — {e}"
            raise
        finally:
            CYCLE_STARTED = ""
            CYCLE_STARTED_MONOTONIC = None
            CYCLES_TOTAL += 1


def monitor_health():
    """Watchdog незавершённого опроса: LAST_CYCLE сам по себе зависший lock не замечает."""
    try:
        interval = max(5, int(get_settings()["interval"]))
    except (ValueError, TypeError):
        interval = 30
    limit = MONITOR_STALE_AFTER or interval * 3 + 60
    current_mono = time.monotonic()
    running = CYCLE_STARTED_MONOTONIC is not None
    if running:
        reference = CYCLE_STARTED_MONOTONIC
    elif LAST_CYCLE_MONOTONIC is not None:
        reference = LAST_CYCLE_MONOTONIC
    else:
        reference = MONITOR_PROCESS_STARTED
    age = max(0, int(current_mono - reference))
    last_age = (max(0, int(current_mono - LAST_CYCLE_MONOTONIC))
                if LAST_CYCLE_MONOTONIC is not None else None)
    primary = cluster_am_i_primary()
    grace = primary and current_mono - _cluster_primary_since < max(15, interval + 10)
    stale = current_mono - reference > limit and not grace
    return {
        "ok": not stale,
        "stale": stale,
        "primary": primary,
        "running": running,
        "current_cycle_started": CYCLE_STARTED or None,
        "current_cycle_age_sec": age if running else None,
        "last_cycle": datetime.fromtimestamp(LAST_CYCLE).strftime(TS_FMT) if LAST_CYCLE else None,
        "last_cycle_age_sec": last_age,
        "age_sec": age,
        "limit_sec": limit,
        "starting_grace": grace,
        "last_error": LAST_CYCLE_ERROR,
        "cycles_total": CYCLES_TOTAL,
    }


def prune_events():
    cutoff = (datetime.now() - timedelta(days=EVENTS_KEEP_DAYS)).strftime(TS_FMT)
    q("DELETE FROM events WHERE ts<?", (cutoff,))
    q("DELETE FROM port_clients WHERE last_seen<?", ((datetime.now() - timedelta(days=HIST_KEEP_DAYS)).strftime(TS_FMT),))
    q("DELETE FROM port_clients WHERE switch_id NOT IN (SELECT id FROM switches)")
    q("DELETE FROM clients WHERE updated<?", ((datetime.now() - timedelta(days=90)).strftime(TS_FMT),))


def _file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def db_stats():
    """Размер файла/WAL и свободные страницы без тяжёлой проверки целостности."""
    stats = {
        "ok": True, "error": "", "path": DB_PATH,
        "db_bytes": _file_size(DB_PATH), "wal_bytes": _file_size(DB_PATH + "-wal"),
        "page_count": 0, "freelist_count": 0, "page_size": 0, "free_bytes": 0,
        "busy": _db_maintenance_lock.locked(),
    }
    c = None
    try:
        c = sqlite3.connect(DB_PATH, timeout=10)
        stats["page_count"] = int(c.execute("PRAGMA page_count").fetchone()[0])
        stats["freelist_count"] = int(c.execute("PRAGMA freelist_count").fetchone()[0])
        stats["page_size"] = int(c.execute("PRAGMA page_size").fetchone()[0])
        stats["free_bytes"] = stats["freelist_count"] * stats["page_size"]
    except Exception as e:  # noqa: BLE001 — карточка настроек должна показать ошибку, а не упасть
        stats.update(ok=False, error=str(e))
    finally:
        if c is not None:
            c.close()
    stats["total_bytes"] = stats["db_bytes"] + stats["wal_bytes"]
    for key in ("db_bytes", "wal_bytes", "total_bytes", "free_bytes"):
        stats[key.replace("_bytes", "_human")] = _format_bytes(stats[key])
    stats.update(_db_maintenance_state)
    return stats


def db_maintenance(vacuum=False):
    """Проверка, очистка, optimize и checkpoint; VACUUM только вручную после копии."""
    if CLUSTER_ENABLED and not cluster_am_i_primary():
        raise RuntimeError("обслуживание БД доступно только на primary")
    if not _db_maintenance_lock.acquire(blocking=False):
        raise RuntimeError("обслуживание БД уже выполняется")
    started = time.monotonic()
    _db_maintenance_state.update(last_attempt=now(), last_error="")
    c = None
    backup = None
    try:
        before = db_stats()
        if not before["ok"]:
            raise RuntimeError("не удалось прочитать состояние БД: " + before["error"])
        if vacuum:
            # До VACUUM обязателен независимый согласованный снимок.
            backup = create_backup("manual", "pre-vacuum")
        c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.execute("PRAGMA busy_timeout=30000")
        errors = [r[0] for r in c.execute("PRAGMA integrity_check")]
        if errors != ["ok"]:
            raise ValueError("integrity_check: " + "; ".join(errors[:3]))
        prune_events()
        c.execute("PRAGMA optimize").fetchall()
        if vacuum:
            c.execute("VACUUM")
            errors = [r[0] for r in c.execute("PRAGMA integrity_check")]
            if errors != ["ok"]:
                raise ValueError("integrity_check после VACUUM: " + "; ".join(errors[:3]))
        checkpoint = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint and checkpoint[0]:
            raise sqlite3.OperationalError("WAL checkpoint отложен: база занята другой транзакцией")
        after = db_stats()
        reclaimed = before["total_bytes"] - after["total_bytes"]
        result = {
            "vacuum": bool(vacuum), "before": before, "after": after,
            "reclaimed_bytes": reclaimed,
            "reclaimed_human": ("−" if reclaimed < 0 else "") + _format_bytes(abs(reclaimed)),
            "duration_sec": round(time.monotonic() - started, 2),
            "backup": backup,
        }
        _db_maintenance_state.update(
            last_success=now(), last_error="",
            last_duration_sec=result["duration_sec"],
            last_vacuum=now() if vacuum else _db_maintenance_state["last_vacuum"])
        print(f"db maintenance: {'VACUUM' if vacuum else 'optimize'} завершён за "
              f"{result['duration_sec']} с; изменение размера {result['reclaimed_human']}")
        return result
    except Exception as e:  # noqa: BLE001
        _db_maintenance_state["last_error"] = f"{now()} — {e}"
        raise
    finally:
        if c is not None:
            c.close()
        _db_maintenance_lock.release()


def cycle_age():
    """(секунд с последнего цикла | None, порог «монитор завис»)."""
    try:
        interval = max(5, int(get_settings()["interval"]))
    except (ValueError, TypeError):
        interval = 30
    age = None if LAST_CYCLE is None else int(time.time() - LAST_CYCLE)
    return age, interval * 3 + 60


def monitor_loop():
    last_prune = 0
    last_maintenance = 0.0
    while True:
        try:
            if cluster_am_i_primary():
                cycle()
                if time.time() - last_prune > 3600:
                    try:
                        prune_events()
                    except Exception as e:  # noqa: BLE001
                        print("prune error:", e)
                    last_prune = time.time()
                if not last_maintenance or time.monotonic() - last_maintenance >= DB_MAINTENANCE_INTERVAL:
                    try:
                        # Автоматически только лёгкое обслуживание, никогда не VACUUM.
                        db_maintenance(vacuum=False)
                    except Exception as e:  # noqa: BLE001
                        print("db maintenance error:", e)
                    last_maintenance = time.monotonic()
        except Exception as e:  # noqa: BLE001
            print("monitor error:", e)
        try:
            interval = max(5, int(get_settings()["interval"]))
        except Exception:  # noqa: BLE001
            interval = 30
        MONITOR_WAKE.wait(interval)      # повышение в MASTER будит цикл немедленно
        MONITOR_WAKE.clear()


# ───────────────────────── Веб ─────────────────────────
def auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        cred = request.authorization
        if not cred or not (
            hmac.compare_digest((cred.username or "").encode(), WEB_USER.encode())
            and hmac.compare_digest((cred.password or "").encode(), WEB_PASS.encode())
        ):
            return Response("Нужна авторизация", 401,
                            {"WWW-Authenticate": 'Basic realm="Switch Monitor"'})
        return f(*a, **kw)
    return wrapper


def parse_line(line):
    """'Имя IP' | 'Имя IP порт' | 'Имя IP snmp[:community]' | 'Имя;IP;порт|snmp:community'.
    Возвращает (имя, ip, tcp-порт, community); community не None, если выбран SNMP."""
    line = line.strip()
    if not line:
        return None
    if ";" in line:
        parts = [x.strip() for x in line.split(";")]
        name, ip = parts[0], (parts[1] if len(parts) > 1 else parts[0])
        extra = parts[2] if len(parts) > 2 else ""
    else:
        t = line.split()
        extra = ""
        if len(t) >= 2 and t[-1].lower().startswith("snmp"):
            extra = t.pop()
        elif len(t) >= 3 and t[-1].isdigit():
            extra = t.pop()
        ip = t[-1]
        name = " ".join(t[:-1]) or ip
    if not HOST_RE.match(ip):
        return None
    port = comm = None
    if extra.lower().startswith("snmp"):
        comm = extra.partition(":")[2] or "public"
    elif extra.isdigit():
        port = int(extra)
    return name, ip, port, comm


CONFIG_FIELDS = ("name", "ip", "check_type", "port", "enabled",
                 "snmp_community", "snmp_version", "watch_ports", "mt_uplink")


def switch_list():
    """Данные для таблицы на главной и для автообновления."""
    n = datetime.now()

    def ago(ts):
        if not ts:
            return None
        try:
            return max(0, int((n - datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")).total_seconds()))
        except ValueError:
            return None

    out = []
    # Словарь parent_id -> name для подсказок
    sw_names = {r["id"]: r["name"] for r in q("SELECT id, name FROM switches")}
    # Переходы в down за сутки: видны даже после восстановления устройства.
    # Читаем журнал одним запросом, а не делаем отдельный запрос для каждого свича.
    down_24h_at = {}
    down_prefix = "🔴 Свич недоступен: "
    since_24h = (n - timedelta(hours=24)).strftime(TS_FMT)
    recent_down_events = q(
        "SELECT ts, text FROM events WHERE ts>=? AND text LIKE ? ORDER BY ts DESC",
        (since_24h, down_prefix + "%"))
    for event in recent_down_events:
        first_line = (event["text"] or "").split("\n", 1)[0]
        if not first_line.startswith(down_prefix):
            continue
        label = first_line[len(down_prefix):]
        for suffix in (" (обслуживание)", " (родитель недоступен)"):
            if label.endswith(suffix):
                label = label[:-len(suffix)]
                break
        down_24h_at.setdefault(label, event["ts"])
    manual_port_labels = {(r["switch_id"], str(r["if_index"])): r["label"]
                          for r in q("SELECT switch_id, if_index, label FROM port_labels")}
    for r in q("SELECT * FROM switches"):
        down_ports = []
        try:
            for idx, e in json.loads(r["port_state"] or "{}").items():
                if e.get("state") == "down":
                    down_ports.append(manual_port_labels.get((r["id"], str(idx)))
                                      or e.get("descr") or f"#{idx}")
        except (ValueError, AttributeError):
            pass
        # maintenance: True если сейчас активно
        maint_until = r["maintenance_until"]
        maint_active = False
        if maint_until:
            try:
                maint_active = datetime.strptime(maint_until, TS_FMT) > n
            except (ValueError, TypeError):
                maint_active = False
        label = f"{r['name']} ({r['ip']})"
        currently_down = r["status"] == "down" and bool(r["enabled"])
        had_down_24h = currently_down or label in down_24h_at
        last_down = down_24h_at.get(label) or (r["last_change"] if currently_down else None)
        out.append({
            "id": r["id"], "name": r["name"], "ip": r["ip"], "type": r["check_type"],
            "port": r["port"], "enabled": bool(r["enabled"]), "status": r["status"],
            "watch": len([x for x in (r["watch_ports"] or "").split(",") if x.strip()]),
            "down_ports": down_ports,
            "check_ago": ago(r["last_check"]), "since": ago(r["last_change"]),
            "last_check": r["last_check"], "last_change": r["last_change"],
            "err": r["last_error"] or "", "snmp_warn": bool(r["snmp_warn"]),
            "parent_id": r["parent_id"], "parent_name": sw_names.get(r["parent_id"], "") if r["parent_id"] else "",
            "maintenance": maint_active, "maintenance_until": maint_until if maint_active else None,
            "latency_ms": r["last_latency_ms"] or 0,
            "down_24h": had_down_24h, "last_down": last_down,
            "ubnt": _parse_ubnt_for_list(r["ubnt_state"]),
        })
    return out


def _parse_ubnt_for_list(raw):
    """Извлекает wireless RSSI/CCQ из ubnt_state для краткого отображения в таблице."""
    if not raw:
        return None
    try:
        ubnt = json.loads(raw)
    except (ValueError, TypeError):
        return None
    radios = ubnt.get("radios", [])
    if not radios:
        return {"type": ubnt.get("type", ""), "radios": 0}
    # Краткая сводка — первый радио
    r = radios[0]
    return {
        "type": ubnt.get("type", ""),
        "radios": len(radios),
        "rssi": r.get("rssi_dbm", 0),
        "ccq": r.get("ccq_pct", 0),
        "noise": r.get("noise_dbm", 0),
        "tx": r.get("tx_rate_mbps", 0),
        "rx": r.get("rx_rate_mbps", 0),
        "essid": r.get("essid", ""),
        "mode": r.get("mode", ""),
        "freq": r.get("freq_mhz", 0),
    }


def import_config(data, mode, with_settings):
    """Возвращает (добавлено, пропущено_дублей, с_ошибками, настройки_загружены)."""
    if (not isinstance(data, dict) or data.get("app") != "switch-monitor"
            or not isinstance(data.get("switches"), list)):
        raise ValueError("это не файл конфигурации Switch Monitor")
    clean, bad = [], 0
    for it in data["switches"]:
        try:
            ip = str(it["ip"]).strip()
            if not HOST_RE.match(ip):
                raise ValueError
            ctype = it.get("check_type") or "ping"
            if ctype not in ("ping", "tcp", "snmp"):
                raise ValueError
            port = it.get("port")
            port = int(port) if port not in (None, "") else None
            if port is not None and not 1 <= port <= 65535:
                raise ValueError
            if ctype == "tcp" and port is None:
                raise ValueError
            if ctype == "ping":
                port = None
            comm = ver = watch = None
            if ctype == "snmp":
                comm = str(it.get("snmp_community") or "public").strip() or "public"
                watch = ",".join(str(int(x)) for x in str(it.get("watch_ports") or "").split(",")
                                 if x.strip().isdigit()) or None
            ver = 0 if str(it.get("snmp_version", 1)) == "0" else 1
            enabled = 0 if str(it.get("enabled", 1)).lower() in ("0", "false") else 1
            uplink = re.sub(r"[^\w.\-/ ]", "", str(it.get("mt_uplink") or "")).strip()[:40] or None
            clean.append((str(it.get("name") or ip).strip()[:100], ip, ctype, port, enabled, comm, ver, watch, uplink))
        except (KeyError, ValueError, TypeError, AttributeError):
            bad += 1
    added = skipped = 0
    applied = False
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        if mode == "replace":
            c.execute("DELETE FROM switches")
        seen = {(r[0], r[1], r[2]) for r in c.execute("SELECT ip, check_type, port FROM switches")}
        for row in clean:
            key = (row[1], row[2], row[3])
            if key in seen:
                skipped += 1
                continue
            seen.add(key)
            c.execute("INSERT INTO switches(name, ip, check_type, port, enabled, snmp_community, "
                      "snmp_version, watch_ports, mt_uplink) VALUES(?,?,?,?,?,?,?,?,?)", row)
            added += 1
        st = data.get("settings")
        if with_settings and isinstance(st, dict):
            for k, v in st.items():
                if k not in DEFAULTS:
                    continue
                v = str(v).strip()
                if k in ("interval", "threshold"):
                    try:
                        v = str(max(5 if k == "interval" else 1, int(v)))
                    except ValueError:
                        continue
                elif k in ("mt_port", "mt_refresh", "mac_refresh"):
                    try:
                        v = str(max({"mt_port": 1, "mt_refresh": 15}.get(k, 30), int(v)))
                    except ValueError:
                        continue
                elif k in ("notify_up", "snmp_strict", "mt_enabled", "mt_tls", "mac_history"):
                    v = "1" if v == "1" else "0"
                elif k == "mt_encoding":
                    v = v if v in MT_ENCODINGS else "auto"
                c.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
                applied = True
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()
    return added, skipped, bad, applied


@app.route("/")
@auth
def index():
    return render_template("index.html", data=switch_list(), icons=ICONS)


@app.route("/api/switches")
@auth
def api_switches():
    monitor = monitor_health()
    return jsonify(switches=switch_list(), server_time=now(),
                   stale=monitor["primary"] and monitor["stale"], monitor=monitor)


@app.route("/healthz")
def healthz():
    """Без авторизации: 503, если текущий опрос завис или успешных циклов давно не было."""
    monitor = monitor_health()
    return jsonify(ok=monitor["ok"], last_cycle_ago=monitor["last_cycle_age_sec"],
                   monitor=monitor), (200 if monitor["ok"] else 503)


@app.route("/healthz/ready")
def healthz_ready():
    """Keepalived: БД обязательна всегда, свежий опрос — только на primary."""
    try:
        q("SELECT count(*) FROM sqlite_master", one=True)
        primary = cluster_am_i_primary()
        monitor = monitor_health()
        ok = not primary or monitor["ok"]
        return jsonify(ok=ok, node_id=CLUSTER_NODE_ID, primary=primary, monitor=monitor), (200 if ok else 503)
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=str(e)), 503


@app.route("/api/check-now", methods=["POST"])
@auth
def api_check_now():
    if CHECK_LOCK.locked():                   # проверка уже идёт — не ждём, отдаём текущее состояние
        return jsonify(switches=switch_list(), server_time=now(), busy=True)
    cycle()
    return jsonify(switches=switch_list(), server_time=now())


@app.route("/config/export")
@auth
def config_export():
    data = {"app": "switch-monitor", "format": 1, "exported": now(),
            "switches": [{k: r[k] for k in CONFIG_FIELDS} for r in q("SELECT * FROM switches ORDER BY id")]}
    if request.args.get("settings") == "1":
        cur = get_settings()
        data["settings"] = {k: cur[k] for k in DEFAULTS}
    fname = "switch-monitor-config-" + datetime.now().strftime("%Y%m%d-%H%M") + ".json"
    return Response(json.dumps(data, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.route("/config/import", methods=["POST"])
@auth
def config_import():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Выберите файл конфигурации (.json)")
        return redirect(url_for("settings"))
    try:
        data = json.loads(f.read().decode("utf-8-sig"))
        added, skipped, bad, applied = import_config(
            data, request.form.get("mode", "merge"), bool(request.form.get("with_settings")))
    except ValueError as e:                   # в т.ч. ошибки разбора JSON
        flash(f"Не удалось импортировать: {e}")
        return redirect(url_for("settings"))
    except Exception as e:  # noqa: BLE001
        flash(f"Не удалось импортировать: {e}")
        return redirect(url_for("settings"))
    msg = f"Импорт завершён: добавлено {added}, пропущено повторов {skipped}"
    if bad:
        msg += f", не распознано записей {bad}"
    if applied:
        msg += ", настройки загружены"
    flash(msg)
    return redirect(url_for("index"))


# ───────────────────────── Резервные копии ─────────────────────────
@app.route("/backups")
@auth
def backups_page():
    labels = {"daily": "Авто", "weekly": "Еженедельная", "manual": "Ручная / служебная"}
    return render_template(
        "backups.html", backups=list_backups(), category_labels=labels,
        interval=BACKUP_INTERVAL_HOURS, retention=BACKUP_CATEGORIES,
        can_write=cluster_am_i_primary(),
    )


@app.route("/backups/create", methods=["POST"])
@auth
def backup_create():
    try:
        backup = create_backup("manual", "manual")
        flash(f"Резервная копия создана: {backup['name']} ({backup['size_human']})")
    except Exception as e:  # noqa: BLE001
        flash(f"Не удалось создать резервную копию: {e}")
    return redirect(url_for("backups_page"))


@app.route("/backups/<category>/<name>/download")
@auth
def backup_download(category, name):
    try:
        path = _backup_file(category, name)
    except (ValueError, FileNotFoundError):
        return Response("Резервная копия не найдена", 404)
    return send_file(path, mimetype="application/gzip", as_attachment=True,
                     download_name=name, conditional=True)


@app.route("/backups/<category>/<name>/restore", methods=["POST"])
@auth
def backup_restore(category, name):
    try:
        safety = restore_backup(category, name)
        flash(f"БД восстановлена из {name}. Состояние перед восстановлением: {safety['id']}")
    except Exception as e:  # noqa: BLE001
        flash(f"Восстановление не выполнено: {e}")
    return redirect(url_for("backups_page"))


@app.route("/api/backups")
@auth
def api_backups():
    return jsonify(ok=True, backups=list_backups(), interval_hours=BACKUP_INTERVAL_HOURS,
                   retention=BACKUP_CATEGORIES, primary=cluster_am_i_primary())


@app.route("/api/backups/create", methods=["POST"])
@auth
def api_backup_create():
    try:
        return jsonify(ok=True, backup=create_backup("manual", "manual")), 201
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"не удалось создать резервную копию: {e}"), 500


@app.route("/api/backups/<category>/<name>/restore", methods=["POST"])
@auth
def api_backup_restore(category, name):
    try:
        safety = restore_backup(category, name)
        return jsonify(ok=True, restored=f"{category}/{name}", safety_backup=safety,
                       message="База данных восстановлена; спасательная копия создана")
    except FileNotFoundError as e:
        return jsonify(ok=False, err=str(e)), 404
    except (ValueError, OSError, sqlite3.Error) as e:
        return jsonify(ok=False, err=f"восстановление не выполнено: {e}"), 400
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"восстановление не выполнено: {e}"), 500


@app.route("/add", methods=["POST"])
@auth
def add():
    added, dups, bad = 0, 0, []
    for line in request.form.get("lines", "").splitlines():
        if not line.strip():
            continue
        p = parse_line(line)
        if not p:
            bad.append(line.strip())
            continue
        name, ip, port, comm = p
        ctype = "snmp" if comm else ("tcp" if port else "ping")
        if q("SELECT 1 FROM switches WHERE ip=? AND check_type=? AND IFNULL(port,0)=IFNULL(?,0)",
             (ip, ctype, port), one=True):
            dups += 1
            continue
        name = name[:100]
        q("INSERT INTO switches(name, ip, check_type, port, snmp_community, snmp_version) "
          "VALUES(?,?,?,?,?,1)", (name, ip, ctype, port, comm))
        added += 1
    if added:
        flash(f"Добавлено: {added}")
    if dups:
        flash(f"Пропущено повторов (уже есть в списке): {dups}")
    if bad:
        flash("Не удалось разобрать: " + "; ".join(bad))
    return redirect(url_for("index"))


@app.route("/delete/<int:sid>", methods=["POST"])
@auth
def delete(sid):
    q("DELETE FROM port_labels WHERE switch_id=?", (sid,))
    q("DELETE FROM switches WHERE id=?", (sid,))
    return redirect(url_for("index"))


@app.route("/edit/<int:sid>", methods=["GET", "POST"])
@auth
def edit(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        flash("Свич не найден")
        return redirect(url_for("index"))
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        name = request.form.get("name", "").strip() or ip
        ctype = request.form.get("check_type", "ping")
        if ctype not in ("ping", "tcp", "snmp"):
            ctype = "ping"
        if not HOST_RE.match(ip):
            flash("Некорректный адрес (допустимы IP или имя хоста)")
            return redirect(url_for("edit", sid=sid))
        port, p = None, request.form.get("port", "").strip()
        if ctype == "tcp" or (ctype == "snmp" and p):
            if not (p.isdigit() and 1 <= int(p) <= 65535):
                flash("Укажите порт от 1 до 65535")
                return redirect(url_for("edit", sid=sid))
            port = int(p)
        comm = (request.form.get("snmp_community", "").strip() or "public") if ctype == "snmp" else None
        ver = 0 if request.form.get("snmp_version") == "0" else 1
        enabled = 1 if request.form.get("enabled") else 0
        old_ver = 1 if sw["snmp_version"] is None else sw["snmp_version"]
        # Родительский свич (зависимости) — None или валидный id, не циклический
        parent_raw = request.form.get("parent_id", "").strip()
        parent_id = None
        if parent_raw.isdigit():
            pid = int(parent_raw)
            if pid != sid and pid not in parent_chain(sid):  # защита от циклов
                parent_id = pid
        changed = (ip != sw["ip"] or ctype != sw["check_type"] or port != sw["port"]
                   or enabled != sw["enabled"] or comm != sw["snmp_community"]
                   or (ctype == "snmp" and ver != old_ver)
                   or parent_id != sw["parent_id"])
        if changed:
            # сбрасываем состояние, чтобы не было ложных уведомлений
            q("UPDATE switches SET name=?, ip=?, check_type=?, port=?, enabled=?, snmp_community=?, "
              "snmp_version=?, watch_ports=?, parent_id=?, status='unknown', fail_count=0, last_uptime=NULL, "
              "port_state=NULL WHERE id=?",
              (name, ip, ctype, port, enabled, comm, ver,
               sw["watch_ports"] if ctype == "snmp" else None, parent_id, sid))
        else:
            q("UPDATE switches SET name=? WHERE id=?", (name, sid))
        uplink = re.sub(r"[^\w.\-/ ]", "", request.form.get("mt_uplink", "")).strip()[:40] or None
        q("UPDATE switches SET mt_uplink=? WHERE id=?", (uplink if ctype == "snmp" else None, sid))
        flash("Изменения сохранены")
        if ctype == "snmp" and not sw["watch_ports"]:
            flash("SNMP настроен. Кнопка «Порты» в таблице позволяет выбрать порты для контроля.")
        return redirect(url_for("edit", sid=sid))
    # Кандидаты в родители — все свичи кроме текущего и его потомков
    all_sw = q("SELECT id, name, ip FROM switches WHERE id != ? ORDER BY name", (sid,))
    children = {sid}
    for r in q("SELECT id FROM switches WHERE parent_id=?", (sid,)):
        children.add(r["id"])
    candidates = [r for r in all_sw if r["id"] not in children]
    # uptime % за 30 дней для графика
    since30 = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    ups_rows = q("SELECT ts, ok, latency_ms FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts",
                 (sid, since30))
    total = len(ups_rows)
    ok_cnt = sum(1 for r in ups_rows if r["ok"] == 1)
    uptime_pct = round(100 * ok_cnt / total, 2) if total else None
    avg_lat = (sum(r["latency_ms"] for r in ups_rows if r["latency_ms"]) /
               max(1, sum(1 for r in ups_rows if r["latency_ms"])))
    avg_lat = int(avg_lat) if avg_lat else 0
    # Точки для графика (не более 300, прореживаем)
    pts = ups_rows
    if len(pts) > 300:
        step = len(pts) // 300
        pts = pts[::step]
    return render_template("edit.html", sw=sw, mt_ports=mt_ports_summary(),
                           parent_candidates=candidates, parent_id=sw["parent_id"],
                           uptime_pct=uptime_pct, avg_lat=avg_lat, uptime_pts=pts,
                           total_pts=total)


@app.route("/ports/<int:sid>", methods=["GET", "POST"])
@auth
def ports(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        flash("Выбор портов доступен только для свичей с проверкой SNMP")
        return redirect(url_for("index"))
    if request.method == "POST":
        sel = sorted({int(x) for x in request.form.getlist("p")
                      if x.isdigit() and 0 < int(x) <= MAX_IF_INDEX})[:MAX_WATCH_PORTS]
        new_watch = ",".join(map(str, sel)) or None
        submitted = {}
        for key, value in request.form.items():
            m = re.fullmatch(r"label_([1-9]\d{0,9})", key)
            if not m:
                continue
            ifx = int(m.group(1))
            if ifx > MAX_IF_INDEX:
                flash("Некорректный ifIndex в подписи порта")
                return redirect(url_for("ports", sid=sid))
            # Поле однострочное: убираем управляющие пробелы и ограничиваем длину.
            label = " ".join((value or "").split())
            if len(label) > PORT_LABEL_MAX:
                flash(f"Подпись порта #{ifx} длиннее {PORT_LABEL_MAX} символов")
                return redirect(url_for("ports", sid=sid))
            submitted[ifx] = label
        if len(submitted) > 400:
            flash("За один раз можно сохранить не более 400 подписей")
            return redirect(url_for("ports", sid=sid))
        ts = now()
        c = sqlite3.connect(DB_PATH, timeout=10)
        try:
            if new_watch != sw["watch_ports"]:
                c.execute("UPDATE switches SET watch_ports=?, port_state=NULL WHERE id=?",
                          (new_watch, sid))
            else:
                c.execute("UPDATE switches SET watch_ports=? WHERE id=?", (new_watch, sid))
            for ifx, label in submitted.items():
                if label:
                    c.execute("INSERT INTO port_labels(switch_id, if_index, label, updated) "
                              "VALUES(?,?,?,?) ON CONFLICT(switch_id, if_index) "
                              "DO UPDATE SET label=excluded.label, updated=excluded.updated",
                              (sid, ifx, label, ts))
                else:
                    c.execute("DELETE FROM port_labels WHERE switch_id=? AND if_index=?", (sid, ifx))
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()
        flash(f"Контролируемых портов: {len(sel)}; пользовательских подписей: "
              f"{sum(bool(x) for x in submitted.values())}")
        return redirect(url_for("ports", sid=sid) if submitted else url_for("index"))
    try:
        rows = snmp_walk_ifaces(sw["ip"], sw["snmp_community"] or "public", sw["port"] or 161,
                                1 if sw["snmp_version"] is None else sw["snmp_version"])
        err = ""
    except Exception as e:  # noqa: BLE001
        rows, err = {}, str(e)
    watched = {int(x) for x in (sw["watch_ports"] or "").split(",") if x.isdigit()}
    labels = {r["if_index"]: r["label"]
              for r in q("SELECT if_index, label FROM port_labels WHERE switch_id=?", (sid,))}
    return render_template("ports.html", sw=sw, rows=sorted(rows.items()), err=err,
                           watched=watched, labels=labels, label_max=PORT_LABEL_MAX)


@app.route("/ports/<int:sid>/uplink", methods=["POST"])
@auth
def ports_uplink(sid):
    """Быстрый выбор порта MikroTik, в который включён свич (кнопки на странице «Порты»)."""
    up = re.sub(r"[^\w.\-/ ]", "", request.form.get("mt_uplink", "")).strip()[:40] or None
    q("UPDATE switches SET mt_uplink=? WHERE id=?", (up, sid))
    flash(f"Порт MikroTik: {up}" if up else "Порт MikroTik сброшен — будет определяться автоматически")
    return redirect(url_for("ports", sid=sid))


@app.route("/ports/<int:sid>/diag")
@auth
def ports_diag(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False), 404
    s = get_settings()
    probes = snmp_diag(sw)
    mt_on = s["mt_enabled"] == "1" and bool(s["mt_host"].strip())
    info, why = behind_switch(sw) if mt_on else (None, "")
    macs, guess = sorted(switch_macs(sw)), sorted(switch_macs_guess(sw) - switch_macs(sw))
    probes.append({"key": "own", "name": "MAC самого свича (ifPhysAddress)", "oid": OID_IFPHYS,
                   "st": "ok" if macs else "empty",
                   "detail": ((", ".join(macs[:4]) + ("…" if len(macs) > 4 else "")
                               + (f"; вероятный базовый: {', '.join(guess)}" if guess else "")) if macs else "свич не отдал свои MAC")})
    if mt_on:
        probes.append({"key": "mt", "name": "Порт MikroTik, за которым стоит свич", "oid": "—",
                       "st": "ok" if info else "empty",
                       "detail": (f"{info['port']} ({info['how']}), клиентов сейчас: {len(info['now'])}" if info else
                                  why + " Порты MikroTik сейчас: " + (", ".join(f"{p['port']} ({p['count']})" for p in mt_ports_summary()[:8]) or "нет данных"))})
    return jsonify(ok=True, probes=probes, verdict=diag_verdict(probes, mt_on, info, why))


@app.route("/ports/<int:sid>/macs")
@auth
def ports_macs(sid):
    """MAC-адреса по портам свича + IP/имя клиента из MikroTik (JSON для страницы портов)."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False, err="доступно только для свичей с проверкой SNMP"), 404
    force = request.args.get("refresh") == "1"
    s = get_settings()
    mt_on = s["mt_enabled"] == "1" and bool(s["mt_host"].strip())
    if force and mt_on and cluster_am_i_primary():
        update_clients()
    mode, note = "snmp", ""
    try:
        fdb = get_fdb(sw, force)
    except Exception as e:  # noqa: BLE001
        snmp_err = str(e)
        info, why = behind_switch(sw) if mt_on else (None, "MikroTik не подключён (Настройки) — запасной вариант недоступен")
        if not info:
            return jsonify(ok=False, err=snmp_err, hint=why, mt_ports=(mt_ports_summary() if mt_on else []))
        mode = "mikrotik"
        note = (f"свич не отдаёт таблицу MAC по SNMP — показаны все устройства за портом MikroTik «{info['port']}» "
                f"({info['how']}), привязки к портам свича нет")
        fdb = {"ports": {0: [(r["mac"], 0) for r in info["now"]]}, "total": len(info["now"]), "partial": False}
        try:
            if cluster_am_i_primary():
                record_behind(sw)
        except Exception as e2:  # noqa: BLE001
            print("behind error:", e2)
    known = {r["mac"]: r for r in q("SELECT * FROM clients")}
    out = {}
    for ifx, items in fdb["ports"].items():
        lst = []
        for mac, vlan in items:
            c = known.get(mac)
            lst.append({"mac": mac, "vlan": vlan, "ip": c["ip"] if c else "",
                        "name": c["name"] if c else "", "comment": c["comment"] if c else ""})
        lst.sort(key=lambda x: (_ip_key(x["ip"]), x["mac"]))
        out[str(ifx)] = lst
    here = {mac: ifx for ifx, items in fdb["ports"].items() for mac, _v in items}   # где MAC виден сейчас
    was = {}
    for r in q("SELECT * FROM port_clients WHERE switch_id=? ORDER BY last_seen DESC", (sid,)):
        if here.get(r["mac"]) == r["if_index"]:
            continue                                   # всё ещё на этом порту — он в списке «сейчас»
        lst = was.setdefault(str(r["if_index"]), [])
        if len(lst) >= 30:
            continue
        c = known.get(r["mac"])
        lst.append({"mac": r["mac"], "vlan": r["vlan"], "first": r["first_seen"], "last": r["last_seen"],
                    "ip": c["ip"] if c else "", "name": c["name"] if c else "",
                    "comment": c["comment"] if c else "", "moved_to": here.get(r["mac"])})
    mt_err = s.get("mt_last_error", "")
    return jsonify(ok=True, mode=mode, note=note, ports=out, was=was, history=(s["mac_history"] == "1"),
                   total=fdb["total"], partial=fdb["partial"],
                   mt=("off" if not mt_on else ("error" if mt_err else "ok")),
                   mt_last=s.get("mt_last", ""), mt_err=mt_err)


@app.route("/toggle/<int:sid>", methods=["POST"])
@auth
def toggle(sid):
    q("UPDATE switches SET enabled = 1 - enabled, status='unknown', fail_count=0 WHERE id=?", (sid,))
    return redirect(url_for("index"))


@app.route("/maintenance/<int:sid>", methods=["POST"])
@auth
def maintenance(sid):
    """Включить/выключить режим обслуживания. Без аргумента — на 2 часа;?hours=N — на N часов;
    ?off — выключить."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        flash("Свич не найден")
        return redirect(url_for("edit", sid=sid))
    if request.args.get("off") == "1" or request.form.get("off") == "1":
        q("UPDATE switches SET maintenance_until=NULL WHERE id=?", (sid,))
        flash("Режим обслуживания выключен")
    else:
        try:
            hours = max(1, int(request.form.get("hours", request.args.get("hours", "2"))))
        except (ValueError, TypeError):
            hours = 2
        until = (datetime.now() + timedelta(hours=hours)).strftime(TS_FMT)
        q("UPDATE switches SET maintenance_until=? WHERE id=?", (until, sid))
        flash(f"Режим обслуживания на {hours} ч (до {until}). Тревоги подавлены.")
    return redirect(url_for("edit", sid=sid))


@app.route("/uptime/<int:sid>")
@auth
def uptime(sid):
    """JSON с историей доступности за 30 дней для графиков."""
    sw = q("SELECT id FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        return jsonify(ok=False, err="свич не найден"), 404
    since = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    rows = q("SELECT ts, ok, latency_ms FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts",
             (sid, since))
    return jsonify(ok=True, points=[{"ts": r["ts"], "ok": r["ok"], "lat": r["latency_ms"]} for r in rows])


@app.route("/api/daily-preview")
@auth
def daily_preview():
    """Предпросмотр ежедневного отчёта прямо в браузере (для проверки)."""
    return Response(daily_report_text(), mimetype="text/plain; charset=utf-8")


@app.route("/api/traps")
@auth
def api_traps():
    """Статистика приёмника SNMP traps — для отображения в настройках."""
    return jsonify(
        port=SNMP_TRAP_PORT,
        started=TRAP_STATS["started"],
        count=TRAP_STATS["count"],
        last_ts=TRAP_STATS["last_ts"],
        last_src=TRAP_STATS["last_src"],
        last_kind=TRAP_STATS["last_kind"],
    )


def cluster_enable_available():
    """Root-helper должен быть root-owned и не доступен веб-пользователю на запись."""
    try:
        st = os.stat(CLUSTER_ENABLE_HELPER)
        return (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_mode & 0o111
                and not st.st_mode & 0o022 and os.path.isfile(CLUSTER_ENABLE_PATH_UNIT))
    except OSError:
        return False


def cluster_enable_status():
    out = {"state": "idle", "message": "", "updated": "",
           "available": cluster_enable_available(), "restarting": False}
    try:
        with open(CLUSTER_ENABLE_STATUS, encoding="utf-8") as f:
            data = json.loads(f.read(32768))
        if isinstance(data, dict):
            for key in ("state", "message", "updated", "vip", "prefix", "restarting"):
                if key in data:
                    out[key] = data[key]
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        out.update(state="error", message="Не удалось прочитать состояние включения кластера")
    if os.path.lexists(CLUSTER_ENABLE_REQUEST) and out["state"] != "running":
        out.update(state="queued", message="Запрос передан системной службе")
    return out


def _cluster_enable_status_write(state, message):
    directory = os.path.dirname(CLUSTER_ENABLE_STATUS)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cluster-enable-status-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"state": state, "message": message, "updated": now()}, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CLUSTER_ENABLE_STATUS)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _cluster_enable_params(data):
    if not isinstance(data, dict):
        raise ValueError("передайте параметры в JSON")
    try:
        vip_addr = ipaddress.IPv4Address(str(data.get("vip", "")).strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError("укажите корректный IPv4-адрес VIP") from exc
    if vip_addr.is_unspecified or vip_addr.is_loopback or vip_addr.is_multicast:
        raise ValueError("VIP должен быть unicast-адресом локальной сети")
    try:
        prefix = int(data.get("prefix", 24))
        router_id = int(data.get("router_id", 51))
    except (TypeError, ValueError) as exc:
        raise ValueError("маска и VRID должны быть числами") from exc
    if not 1 <= prefix <= 32:
        raise ValueError("маска должна быть в диапазоне 1–32")
    if not 1 <= router_id <= 255:
        raise ValueError("VRID должен быть в диапазоне 1–255")
    iface = str(data.get("interface", "")).strip()
    if iface and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", iface):
        raise ValueError("некорректное имя сетевого интерфейса")
    peer = str(data.get("peer_ip", "")).strip()
    if peer:
        try:
            peer_addr = ipaddress.IPv4Address(peer)
        except ipaddress.AddressValueError as exc:
            raise ValueError("укажите корректный IPv4-адрес standby") from exc
        if peer_addr == vip_addr:
            raise ValueError("IP standby не должен совпадать с VIP")
        peer = str(peer_addr)
    return {"vip": str(vip_addr), "prefix": prefix, "router_id": router_id,
            "interface": iface, "peer_ip": peer}


@app.route("/api/cluster/enable/status")
@auth
def api_cluster_enable_status():
    return jsonify(ok=True, **cluster_enable_status())


@app.route("/api/cluster/enable", methods=["POST"])
@auth
def api_cluster_enable():
    if CLUSTER_ENABLED:
        return jsonify(ok=False, err="кластер уже включён"), 409
    if not cluster_enable_available():
        return jsonify(ok=False, err="Системный помощник не установлен. Один раз обновите установку новым install.sh, затем повторите включение."), 503
    if not _cluster_enable_lock.acquire(blocking=False):
        return jsonify(ok=False, err="другой запрос на включение уже обрабатывается"), 409
    try:
        state = cluster_enable_status()
        if state.get("state") == "running" or os.path.lexists(CLUSTER_ENABLE_REQUEST):
            return jsonify(ok=False, err="включение кластера уже выполняется"), 409
        try:
            data = request.get_json(silent=True)
            if data is None:
                data = request.form.to_dict()
            params = _cluster_enable_params(data)
        except ValueError as exc:
            return jsonify(ok=False, err=str(exc)), 400
        _cluster_enable_status_write("queued", "Запрос передан системной службе")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(CLUSTER_ENABLE_REQUEST, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(params, f, ensure_ascii=False)
        except Exception:
            _cluster_enable_status_write("error", "Не удалось создать запрос на включение кластера")
            raise
        return jsonify(ok=True, message="Настройка кластера запущена",
                       status=cluster_enable_status()), 202
    except OSError as exc:
        return jsonify(ok=False, err="не удалось передать запрос системной службе: " + str(exc)), 500
    finally:
        _cluster_enable_lock.release()


@app.route("/api/cluster/peer")
@cluster_auth
def api_cluster_peer():
    """Межузловой heartbeat по HTTP; не зависит от доступности какой-либо другой БД."""
    info = _cluster_local_info()
    return jsonify(ok=info["db_ready"], **info), (200 if info["db_ready"] else 503)


@app.route("/api/cluster/replicate", methods=["POST"])
@cluster_auth
def api_cluster_replicate():
    """Принудительная синхронизация по запросу primary перед плановым switchover."""
    if cluster_am_i_primary():
        return jsonify(ok=False, err="принудительно забирать снимок может только standby"), 409
    if not _cluster_poll_peers(force=True):
        return jsonify(ok=False, err=_cluster_replication["last_error"] or "primary недоступен",
                       replication=cluster_replication_status()), 503
    return jsonify(ok=True, node_id=CLUSTER_NODE_ID, replication=cluster_replication_status())


@app.route("/api/cluster/update/apply", methods=["POST"])
@cluster_auth
def api_cluster_update_apply():
    """Обновление/откат соседа до коммита, выбранного primary; без рекурсивного fan-out."""
    data = request.get_json(silent=True) or {}
    target = data.get("commit", "")
    ok, msg = git_apply_update(target, rollback=bool(data.get("rollback")))
    if not ok:
        return jsonify(ok=False, err=msg), 400
    _trigger_restart(2)
    return jsonify(ok=True, message=msg, node_id=CLUSTER_NODE_ID,
                   commit=target, restarting=True)


@app.route("/api/cluster/snapshot")
@cluster_auth
def api_cluster_snapshot():
    """Согласованный online-backup локальной БД primary, включая изменения из WAL."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="снимки отдаёт только primary"), 409
    fd, tmp = tempfile.mkstemp(prefix=".snapshot-", dir=os.path.dirname(DB_PATH))
    os.close(fd)
    try:
        src = sqlite3.connect(DB_PATH, timeout=30)
        dst = sqlite3.connect(tmp)
        try:
            src.backup(dst)
            dst.commit()
            errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
            if errors != ["ok"]:
                raise ValueError("integrity_check: " + "; ".join(errors[:3]))
        finally:
            dst.close()
            src.close()
        size = os.path.getsize(tmp)
        if size > CLUSTER_MAX_SNAPSHOT_BYTES:
            os.unlink(tmp)
            return jsonify(ok=False, err="снимок превышает CLUSTER_MAX_SNAPSHOT_BYTES"), 413
        digest = hashlib.sha256()
        with open(tmp, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(block)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    def stream():
        try:
            with open(tmp, "rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    yield block
        finally:
            cleanup()               # нормальное завершение или обрыв соединения

    def cleanup():
        try:
            os.unlink(tmp)
        except OSError:
            pass

    response = Response(stream(), mimetype="application/octet-stream", direct_passthrough=True, headers={
        "Content-Length": str(size),
        "Content-Disposition": "attachment; filename=monitor-replica.db",
        "X-SHA256": digest.hexdigest(),
        "X-Cluster-Node": CLUSTER_NODE_ID,
        "Cache-Control": "no-store",
    })
    response.call_on_close(cleanup)
    return response


@app.route("/api/cluster")
@auth
def api_cluster():
    """VRRP-роль, состояние соседей и последней HTTP-репликации."""
    nodes = cluster_status()
    me_primary = cluster_am_i_primary()
    primary_node = next((n for n in nodes if n["is_primary"] and n["alive"]), None)
    return jsonify(
        enabled=CLUSTER_ENABLED,
        mode="local-sqlite-http-replica",
        node_id=CLUSTER_NODE_ID,
        am_i_primary=me_primary,
        primary=primary_node,
        nodes=nodes,
        replication_interval=CLUSTER_REPLICATION_INTERVAL,
        replication_stale_after=CLUSTER_REPLICATION_STALE_AFTER,
        replication=cluster_replication_status(),
        switchover_in_progress=_cluster_switchover_in_progress,
    )


@app.route("/api/cluster/switchover", methods=["POST"])
@auth
def api_cluster_switchover():
    """Проверяет standby, принудительно реплицирует БД и только затем освобождает VIP."""
    global _cluster_switchover_in_progress
    if not CLUSTER_ENABLED:
        return jsonify(ok=False, err="кластер не включён"), 400
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="этот узел не primary — переключать нечего"), 409
    if not _cluster_switchover_lock.acquire(blocking=False):
        return jsonify(ok=False, err="другое переключение уже выполняется"), 409
    try:
        target_peer, target = cluster_switchover_target()
        _cluster_switchover_in_progress = True   # новые HTTP-изменения временно блокируются
        try:
            synced = cluster_force_peer_sync(target_peer)
            if not cluster_release_primary():
                raise RuntimeError("роль primary изменилась до освобождения — операция отменена")
        finally:
            _cluster_switchover_in_progress = False
        target_id = target["node_id"]
        try:
            notify(f"🔄 Плановое переключение primary и VIP: {CLUSTER_NODE_ID} → {target_id}; "
                   "перед переключением получен свежий снимок БД")
        except Exception:  # noqa: BLE001
            pass
        return jsonify(
            ok=True,
            message=f"Standby {target_id} синхронизирован. Узел {CLUSTER_NODE_ID} освобождает VIP и роль primary.",
            target_node=target_id,
            replication=synced.get("replication", {}),
            released_at=now(),
        )
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"переключение отменено: {e}"), 409
    finally:
        _cluster_switchover_in_progress = False
        _cluster_switchover_lock.release()


# ───────────────────────── Обслуживание SQLite ─────────────────────────
@app.route("/api/db/maintenance", methods=["POST"])
@auth
def api_db_maintenance():
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="обслуживание БД доступно только на primary"), 409
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form
    vacuum = str(data.get("vacuum", "0")).lower() in ("1", "true", "yes")
    try:
        result = db_maintenance(vacuum=vacuum)
        action = "VACUUM" if vacuum else "Оптимизация"
        return jsonify(
            ok=True, maintenance=result,
            message=f"{action} завершена за {result['duration_sec']} с. "
                    f"Размер до: {result['before']['total_human']}; "
                    f"после: {result['after']['total_human']}.")
    except RuntimeError as e:
        return jsonify(ok=False, err=str(e)), 409
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"обслуживание БД не выполнено: {e}"), 500


# ───────────────────────── Git-обновление ─────────────────────────
@app.route("/api/update")
@auth
def api_update():
    """Проверяет наличие обновлений в git-репозитории."""
    info = git_check_update()
    info["repo"] = git_status_info()
    return jsonify(info)


@app.route("/api/update/apply", methods=["POST"])
@auth
def api_update_apply():
    """Обновляет все standby и primary до одного remote-коммита."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="обновление доступно только на primary-узле"), 400
    info = git_check_update()
    if not info.get("available"):
        return jsonify(ok=False, err=info.get("err") or "новых коммитов нет"), 400
    data = request.get_json(silent=True) or {}
    requested = data.get("commit", "")
    # Не позволяем применить более новый коммит, который появился уже после предпросмотра.
    if requested and requested != info["remote_full"]:
        return jsonify(ok=False, err="на remote появился другой коммит; обновите предпросмотр",
                       preview_changed=True), 409
    ok, msg = git_apply_update_cluster(info["remote_full"])
    if ok:
        _trigger_restart(2)
        return jsonify(ok=True, message=msg, restarting=True, cluster=CLUSTER_ENABLED)
    return jsonify(ok=False, err=msg), 400


@app.route("/api/update/rollback", methods=["POST"])
@auth
def api_update_rollback():
    """Откат всех узлов на локально сохранённый предыдущий коммит."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="откат доступен только на primary-узле"), 400
    rollback = git_rollback_info()
    if not rollback.get("available"):
        return jsonify(ok=False, err="точка отката отсутствует или совпадает с текущим коммитом"), 400
    ok, msg = git_apply_update_cluster(rollback["previous"], rollback=True)
    if ok:
        _trigger_restart(2)
        return jsonify(ok=True, message=msg, restarting=True, cluster=CLUSTER_ENABLED)
    return jsonify(ok=False, err=msg), 400


def save_mt_settings(f):
    set_setting("mt_enabled", "1" if f.get("mt_enabled") else "0")
    set_setting("mt_tls", "1" if f.get("mt_tls") else "0")
    for k in ("mt_host", "mt_user"):
        set_setting(k, f.get(k, "").strip())
    enc = f.get("mt_encoding", "auto")
    set_setting("mt_encoding", enc if enc in MT_ENCODINGS else "auto")
    pw = f.get("mt_pass", "")
    if pw != mask_pass(get_settings()["mt_pass"]):          # маска = «не менять»
        set_setting("mt_pass", pw)
    for k, lo in (("mt_port", 1), ("mt_refresh", 15)):
        try:
            set_setting(k, str(max(lo, int(f.get(k, DEFAULTS[k])))))
        except ValueError:
            set_setting(k, DEFAULTS[k])


@app.route("/settings/mikrotik-test", methods=["POST"])
@auth
def settings_mt_test():
    save_mt_settings(request.form)
    if not get_settings()["mt_host"].strip():
        flash("Укажите адрес MikroTik")
        return redirect(url_for("settings"))
    n, err = update_clients(force=True)
    flash(f"MikroTik: подключение успешно, получено клиентов: {n}" if not err else f"MikroTik: ошибка — {err}")
    return redirect(url_for("settings"))


@app.route("/settings", methods=["GET", "POST"])
@auth
def settings():
    if request.method == "POST":
        tok = request.form.get("tg_token", "").strip()
        if tok != mask_token(get_settings()["tg_token"]):   # маска = «не менять»
            set_setting("tg_token", tok)
        for k in ("tg_chat", "tg_proxy"):
            set_setting(k, request.form.get(k, "").strip())
        for k, lo in (("interval", 5), ("threshold", 1)):
            try:
                set_setting(k, str(max(lo, int(request.form.get(k, DEFAULTS[k])))))
            except ValueError:
                set_setting(k, DEFAULTS[k])
        set_setting("notify_up", "1" if request.form.get("notify_up") else "0")
        set_setting("snmp_strict", "1" if request.form.get("snmp_strict") else "0")
        save_mt_settings(request.form)
        set_setting("mac_history", "1" if request.form.get("mac_history") else "0")
        # Новые настройки v2
        set_setting("notify_new_device", "1" if request.form.get("notify_new_device") else "0")
        set_setting("notify_moved_device", "1" if request.form.get("notify_moved_device") else "0")
        set_setting("loop_detect", "1" if request.form.get("loop_detect") else "0")
        set_setting("port_counters", "1" if request.form.get("port_counters") else "0")
        # v3: бот, ежедневный отчёт, зависимости, uptime
        set_setting("parent_suppress", "1" if request.form.get("parent_suppress") else "0")
        set_setting("tg_bot_enabled", "1" if request.form.get("tg_bot_enabled") else "0")
        set_setting("daily_report", "1" if request.form.get("daily_report") else "0")
        set_setting("uptime_track", "1" if request.form.get("uptime_track") else "0")
        set_setting("tg_bot_allowed", request.form.get("tg_bot_allowed", "").strip())
        # Git-обновление
        set_setting("auto_update", "1" if request.form.get("auto_update") else "0")
        try:
            set_setting("update_check_interval_h", str(max(1, int(request.form.get("update_check_interval_h", "6")))))
        except ValueError:
            set_setting("update_check_interval_h", "6")
        for k, lo, default in (("new_device_quiet_h", 1, "24"), ("moved_device_quiet_m", 5, "30"),
                                ("loop_window_min", 5, "60"), ("loop_jumps", 2, "4"),
                                ("loop_quiet_h", 1, "6"), ("port_err_threshold", 1, "10"),
                                ("port_speed_alert", 50, "90"),
                                ("tg_bot_poll", 2, "5"),
                                ("daily_report_hour", 0, "9"),
                                ("uptime_resolution", 1, "5")):
            try:
                v = int(request.form.get(k, default))
                if k == "daily_report_hour":
                    v = max(0, min(23, v))
                set_setting(k, str(max(lo, v)))
            except ValueError:
                set_setting(k, default)
        try:
            set_setting("mac_refresh", str(max(30, int(request.form.get("mac_refresh", "60")))))
        except ValueError:
            set_setting("mac_refresh", "60")
        flash("Настройки сохранены")
        return redirect(url_for("settings"))
    s = get_settings()
    return render_template("settings.html", s=s, tg_mask=mask_token(s["tg_token"]),
                           mt_mask=mask_pass(s["mt_pass"]), mt_encs=MT_ENC_LABELS, mt_last=s.get("mt_last", ""),
                           mt_err=s.get("mt_last_error", ""),
                           last_error=s.get("tg_last_error", ""),
                           pending=q("SELECT COUNT(*) c FROM outbox", one=True)["c"],
                           trap_stats=TRAP_STATS, trap_port=SNMP_TRAP_PORT,
                           cluster_nodes=cluster_status(), cluster_am_primary=cluster_am_i_primary(),
                           cluster_node_id=CLUSTER_NODE_ID, cluster_enabled=CLUSTER_ENABLED,
                           cluster_enable=cluster_enable_status(),
                           cluster_replication=cluster_replication_status(),
                           cluster_replication_interval=CLUSTER_REPLICATION_INTERVAL,
                           cluster_replication_stale_after=CLUSTER_REPLICATION_STALE_AFTER,
                           monitor=monitor_health(), db=db_stats(),
                           db_maintenance_interval=DB_MAINTENANCE_INTERVAL)


@app.route("/settings/chats", methods=["POST"])
@auth
def settings_chats():
    chats, err = find_chats()
    if err:
        flash(f"Не удалось получить чаты: {err}")
    elif not chats:
        flash("Telegram не вернул ни одного чата. Напишите боту сообщение (в личке — /start; "
              "для группы добавьте бота в группу и напишите там) и нажмите кнопку ещё раз.")
    else:
        flash("Найдено — скопируйте нужный ID в поле Chat ID: "
              + "; ".join(f"{c['title']} [{c['type']}] → {c['id']}" for c in chats))
    return redirect(url_for("settings"))


@app.route("/settings/test", methods=["POST"])
@auth
def settings_test():
    ok, err = send_telegram("✅ Тестовое сообщение от Switch Monitor")
    flash("Сообщение отправлено в Telegram" if ok else f"Ошибка отправки: {err}")
    return redirect(url_for("settings"))


@app.route("/events")
@auth
def events():
    return render_template("events.html", events=q("SELECT * FROM events ORDER BY id DESC LIMIT 200"))


# ───────────────────────── Управление устройствами (клиентами) ─────────────────────────
@app.route("/clients")
@auth
def clients_page():
    """Список всех известных устройств (MAC → IP/имя/комментарий).
    Часть данных из MikroTik, часть — введена вручную."""
    rows = q("SELECT mac, ip, name, comment, iface, updated, mt_port FROM clients ORDER BY "
             "CASE WHEN name != '' THEN 0 ELSE 1 END, name, mac")
    total = len(rows)
    named = sum(1 for r in rows if r["name"])
    stats = {
        "all": total,
        "with_ip": sum(1 for r in rows if r["ip"]),
        "named": named,
        "unnamed": total - named,
    }
    return render_template("clients.html", clients=rows, total=total, stats=stats, icons=ICONS)


@app.route("/clients/add", methods=["POST"])
@auth
def clients_add():
    mac = norm_mac(request.form.get("mac", ""))
    if not mac:
        flash("Некорректный MAC — нужен формат AA:BB:CC:DD:EE:FF (12 hex-символов)")
        return redirect(url_for("clients_page"))
    ip = request.form.get("ip", "").strip()[:40] or None
    name = request.form.get("name", "").strip()[:100] or None
    comment = request.form.get("comment", "").strip()[:200] or None
    q("INSERT INTO clients(mac, ip, name, comment, iface, updated) VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, name=excluded.name, comment=excluded.comment, updated=excluded.updated",
      (mac, ip, name, comment, "", now()))
    flash(f"Устройство {mac} сохранено")
    return redirect(url_for("clients_page"))


@app.route("/clients/edit/<path:mac>", methods=["POST"])
@auth
def clients_edit(mac):
    mac = norm_mac(mac)
    if not mac:
        flash("Некорректный MAC")
        return redirect(url_for("clients_page"))
    ip = request.form.get("ip", "").strip()[:40] or None
    name = request.form.get("name", "").strip()[:100] or None
    comment = request.form.get("comment", "").strip()[:200] or None
    q("UPDATE clients SET ip=?, name=?, comment=?, updated=? WHERE mac=?",
      (ip, name, comment, now(), mac))
    flash(f"Устройство {mac} обновлено")
    return redirect(url_for("clients_page"))


@app.route("/clients/delete/<path:mac>", methods=["POST"])
@auth
def clients_delete(mac):
    mac = norm_mac(mac)
    if not mac:
        flash("Некорректный MAC")
        return redirect(url_for("clients_page"))
    q("DELETE FROM clients WHERE mac=?", (mac,))
    flash(f"Устройство {mac} удалено")
    return redirect(url_for("clients_page"))


@app.route("/clients/import", methods=["POST"])
@auth
def clients_import():
    """Импорт MAC-таблицы из CSV. Формат: MAC,IP,Имя,Комментарий (заголовок пропускается).
    Разделитель — запятая или точка с запятой. MAC в любом формате."""
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Выберите CSV-файл")
        return redirect(url_for("clients_page"))
    try:
        raw = f.read().decode("utf-8-sig", errors="replace")
    except Exception as e:  # noqa: BLE001
        flash(f"Ошибка чтения файла: {e}")
        return redirect(url_for("clients_page"))
    added = updated = errors = 0
    ts = now()
    for i, line in enumerate(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        # Пропускаем заголовок
        if i == 0 and ("mac" in line.lower() or "MAC" in line):
            continue
        # Разделитель — ; или , или табуляция
        parts = re.split(r"[;,\t]", line)
        if len(parts) < 1:
            continue
        mac = norm_mac(parts[0])
        if not mac:
            errors += 1
            continue
        ip = parts[1].strip()[:40] if len(parts) > 1 and parts[1].strip() else ""
        name = parts[2].strip()[:100] if len(parts) > 2 and parts[2].strip() else ""
        comment = parts[3].strip()[:200] if len(parts) > 3 and parts[3].strip() else ""
        try:
            existing = q("SELECT 1 FROM clients WHERE mac=?", (mac,), one=True)
            q("INSERT INTO clients(mac, ip, name, comment, iface, updated) VALUES(?,?,?,?,?,?) "
              "ON CONFLICT(mac) DO UPDATE SET ip=CASE WHEN excluded.ip!='' THEN excluded.ip ELSE clients.ip END, "
              "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE clients.name END, "
              "comment=CASE WHEN excluded.comment!='' THEN excluded.comment ELSE clients.comment END, "
              "updated=excluded.updated",
              (mac, ip, name, comment, "", ts))
            if existing:
                updated += 1
            else:
                added += 1
        except Exception:  # noqa: BLE001
            errors += 1
    msg = f"Импорт: добавлено {added}, обновлено {updated}"
    if errors:
        msg += f", ошибок {errors}"
    flash(msg)
    return redirect(url_for("clients_page"))


# ───────────────────────── Поиск устройств / Петли ─────────────────────────
def _norm_mac_query(s):
    """Если строка похожа на MAC — нормализуем; иначе возвращаем как есть."""
    h = re.sub(r"[^0-9A-Fa-f]", "", s or "")
    if len(h) == 12:
        return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper()
    return None


@app.route("/search")
@auth
def search():
    q_str = request.args.get("q", "").strip()
    results = []
    err = ""
    if q_str:
        mac_q = _norm_mac_query(q_str)
        # Строим условия: MAC (точное), IP/имя (LIKE) по таблице clients
        # port_clients покрывает все MAC на всех свичах
        sql = ("SELECT p.switch_id, p.if_index, p.mac, p.vlan, p.first_seen, p.last_seen, "
               "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip, s.check_type "
               "FROM port_clients p "
               "LEFT JOIN clients c ON c.mac = p.mac "
               "LEFT JOIN switches s ON s.id = p.switch_id "
               "WHERE 1=0")
        args = []
        conditions = []
        if mac_q:
            conditions.append("p.mac = ?")
            args.append(mac_q)
        else:
            # Поиск по IP или имени — через JOIN с clients
            like = f"%{q_str.lower()}%"
            conditions.append("(LOWER(c.ip) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(c.comment) LIKE ?)")
            args += [like, like, like]
        if conditions:
            # Двухшаговый поиск: сначала уникальные MAC, потом свежайшая запись каждого
            if mac_q:
                macs_sql = "SELECT DISTINCT mac FROM port_clients WHERE mac=?"
                macs_args = [mac_q]
            else:
                macs_sql = ("SELECT DISTINCT p.mac FROM port_clients p "
                            "LEFT JOIN clients c ON c.mac = p.mac "
                            "WHERE " + " OR ".join(conditions))
                macs_args = args
            try:
                matching_macs = [r["mac"] for r in q(macs_sql, macs_args)]
                results = []
                for mac in matching_macs[:50]:
                    r = q("SELECT p.switch_id, p.if_index, p.mac, p.vlan, p.first_seen, p.last_seen, "
                          "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip, s.check_type "
                          "FROM port_clients p "
                          "LEFT JOIN clients c ON c.mac = p.mac "
                          "LEFT JOIN switches s ON s.id = p.switch_id "
                          "WHERE p.mac = ? ORDER BY p.last_seen DESC LIMIT 1", (mac,), one=True)
                    if not r:
                        continue
                    d = dict(r)
                    d["oui"] = oui_lookup(d.get("mac", ""))
                    hist = q("SELECT COUNT(*) AS cnt, COUNT(DISTINCT switch_id) AS sw_cnt "
                             "FROM port_clients WHERE mac=?", (d["mac"],), one=True)
                    d["hist_cnt"] = hist["cnt"] if hist else 1
                    d["hist_sw"] = hist["sw_cnt"] if hist else 1
                    results.append(d)
            except Exception as e:  # noqa: BLE001
                err = str(e)[:200]
    return render_template("search.html", q=q_str, results=results, err=err, icons=ICONS)


@app.route("/loops")
@auth
def loops():
    """Список «прыгающих» MAC — тех, что за последнее время мелькали на >=2 портах."""
    s = get_settings()
    try:
        window_min = max(5, int(s.get("loop_window_min", "60") or 60))
        jumps = max(2, int(s.get("loop_jumps", "4") or 4))
    except (ValueError, TypeError):
        window_min, jumps = 60, 4
    since = (datetime.now() - timedelta(minutes=window_min)).strftime(TS_FMT)
    rows = q("""
        SELECT switch_id, mac, COUNT(*) AS cnt, COUNT(DISTINCT if_index) AS ports,
               GROUP_CONCAT(DISTINCT if_index) AS ifxs,
               MIN(ts) AS first_ts, MAX(ts) AS last_ts
        FROM mac_moves
        WHERE ts >= ?
        GROUP BY switch_id, mac
        HAVING ports >= 2
        ORDER BY cnt DESC
        LIMIT 100
    """, (since,))
    # Дополним именами свичей и клиентов
    out = []
    sw_names = {r["id"]: r for r in q("SELECT id, name, ip FROM switches")}
    for r in rows:
        sw = sw_names.get(r["switch_id"])
        cl = q("SELECT ip, name, comment FROM clients WHERE mac=?", (r["mac"],), one=True)
        out.append({
            "switch_id": r["switch_id"],
            "sw_name": sw["name"] if sw else f"#{r['switch_id']}",
            "sw_ip": sw["ip"] if sw else "",
            "mac": r["mac"],
            "ports_cnt": r["ports"],
            "moves": r["cnt"],
            "ifxs": r["ifxs"] or "",
            "first_ts": r["first_ts"],
            "last_ts": r["last_ts"],
            "client_ip": cl["ip"] if cl else "",
            "client_name": cl["name"] if cl else "",
            "client_comment": cl["comment"] if cl else "",
        })
    return render_template("loops.html", rows=out, window_min=window_min, jumps=jumps, icons=ICONS)


@app.route("/ports/<int:sid>/counters")
@auth
def ports_counters(sid):
    """JSON со счётчиками трафика/ошибок портов свича — для таблицы на странице «Порты»."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False, err="доступно только для SNMP-свичей"), 404
    s = get_settings()
    if s.get("port_counters") != "1":
        return jsonify(ok=False, err="счётчики выключены в настройках")
    # Берём последние 2 замера на каждый порт для вычисления дельты
    ports = [int(x) for x in (sw["watch_ports"] or "").split(",") if x.strip().isdigit()][:MAX_WATCH_PORTS]
    out = {}
    for ifx in ports:
        rows = q("SELECT * FROM port_counters WHERE switch_id=? AND if_index=? "
                 "ORDER BY ts DESC LIMIT 2", (sid, ifx))
        if not rows:
            continue
        cur = rows[0]
        prev = rows[1] if len(rows) > 1 else None
        dt = 0
        if prev:
            try:
                dt = (datetime.strptime(cur["ts"], TS_FMT) - datetime.strptime(prev["ts"], TS_FMT)).total_seconds()
            except (ValueError, TypeError):
                dt = 0
        item = {
            "in_oct": cur["in_octets"], "out_oct": cur["out_octets"],
            "in_err": cur["in_errors"], "out_err": cur["out_errors"],
            "in_disc": cur["in_discards"], "out_disc": cur["out_discards"],
            "speed": cur["speed_bps"], "ts": cur["ts"], "dt": dt,
        }
        if prev and dt > 0:
            item["in_bps"] = max(0, cur["in_octets"] - prev["in_octets"]) * 8 / dt
            item["out_bps"] = max(0, cur["out_octets"] - prev["out_octets"]) * 8 / dt
            item["d_in_err"] = max(0, cur["in_errors"] - prev["in_errors"])
            item["d_out_err"] = max(0, cur["out_errors"] - prev["out_errors"])
            item["d_in_disc"] = max(0, cur["in_discards"] - prev["in_discards"])
            item["d_out_disc"] = max(0, cur["out_discards"] - prev["out_discards"])
        else:
            item["in_bps"] = item["out_bps"] = 0
            item["d_in_err"] = item["d_out_err"] = item["d_in_disc"] = item["d_out_disc"] = 0
        out[str(ifx)] = item
    return jsonify(ok=True, ports=out)


# ───────────────────────── Шаблоны ─────────────────────────
TEMPLATES = {
"base.html": r"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Switch Monitor</title>
<link rel="icon" href="{{ favicon }}">
<script>(function(){try{var t=localStorage.getItem('sm_theme');if(t)document.documentElement.setAttribute('data-theme',t);}catch(e){}})();</script>
<style>
:root{color-scheme:light;--bg:#f3f4f6;--card:#fff;--text:#1f2937;--muted:#6b7280;--line:#e5e7eb;--head:#111827;
--primary:#2563eb;--primary-h:#1d4ed8;--ok:#15803d;--ok-bg:#dcfce7;--bad:#dc2626;--bad-bg:#fee2e2;--row-bad:#fef6f6;
--warn:#b45309;--warn-bg:#fef3c7;--idle-bg:#eceff3;--input:#fff;--info:#1e40af;--info-bg:#dbeafe;
--shadow:0 1px 2px #0000000d,0 1px 3px #0000001a}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;
--line:#334155;--head:#0b1220;--ok:#4ade80;--ok-bg:#14532d;--bad:#f87171;--bad-bg:#5b1a1a;--row-bad:#2a1a21;--warn:#fbbf24;--warn-bg:#451a03;
--idle-bg:#2b3a50;--input:#0f172a;--info:#bfdbfe;--info-bg:#1e3a5f;--shadow:none}}
:root[data-theme=dark]{color-scheme:dark;--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;
--line:#334155;--head:#0b1220;--ok:#4ade80;--ok-bg:#14532d;--bad:#f87171;--bad-bg:#5b1a1a;--row-bad:#2a1a21;--warn:#fbbf24;--warn-bg:#451a03;
--idle-bg:#2b3a50;--input:#0f172a;--info:#bfdbfe;--info-bg:#1e3a5f;--shadow:none}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1280px;margin:0 auto;padding:0 20px}
header{background:var(--head);color:#fff}
header .wrap{display:flex;align-items:center;gap:6px;height:54px}
.brand{font-weight:700;font-size:16px;margin-right:auto;white-space:nowrap}
nav{display:flex;gap:4px}
nav a{color:#cbd5e1;text-decoration:none;padding:8px 13px;border-radius:7px}
nav a:hover{background:#ffffff1a;color:#fff}
nav a.on{background:#ffffff26;color:#fff}
#theme{background:none;border:0;color:#cbd5e1;cursor:pointer;padding:8px 9px;border-radius:7px;display:inline-flex}
#theme:hover{background:#ffffff1a}
main{padding:20px 0 40px}
h3{margin:0 0 4px;font-size:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);padding:18px;margin-bottom:16px}
.card.narrow{max-width:700px}
.muted,small{color:var(--muted)}
small{font-size:12.5px}
code{background:var(--idle-bg);padding:1px 5px;border-radius:4px}
.btn,button{font:inherit;display:inline-flex;align-items:center;gap:6px;padding:7px 13px;border:1px solid var(--line);border-radius:7px;
background:var(--card);color:var(--text);cursor:pointer;text-decoration:none;line-height:1.2}
.btn:hover,button:hover{background:var(--idle-bg)}
.btn.primary,button.primary{background:var(--primary);border-color:var(--primary);color:#fff}
.btn.primary:hover,button.primary:hover{background:var(--primary-h)}
.btn.danger{color:var(--bad)}
button:disabled{opacity:.6;cursor:wait}
input:not([type=checkbox]):not([type=radio]):not([type=file]),select,textarea{width:100%;padding:8px 10px;border:1px solid var(--line);
border-radius:7px;background:var(--input);color:var(--text);font:inherit}
input:focus,select:focus,textarea:focus{outline:2px solid var(--primary);outline-offset:-1px}
label{display:block;margin:14px 0 5px;font-weight:600}
label.chk{display:flex;align-items:center;gap:8px;font-weight:500;margin:12px 0}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
.grid2 .card{margin-bottom:0}
.flash{background:var(--info-bg);color:var(--info);padding:11px 14px;border-radius:8px;margin-bottom:14px;word-break:break-word}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.tile{display:block;width:100%;text-align:left;padding:12px 16px;border-radius:10px;box-shadow:var(--shadow)}
.tile .n{font-size:28px;font-weight:700;line-height:1.1}
.tile .l{color:var(--muted);font-size:13px;margin-top:2px}
.tile.on{outline:2px solid var(--primary);outline-offset:-1px}
.tile.up .n{color:var(--ok)}.tile.down .n{color:var(--bad)}
.toolbar{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.toolbar #q{width:300px;flex:0 0 300px}
.toolbar label.chk{margin:0}
.grow{flex:1}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap;vertical-align:middle}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:600;user-select:none}
th.s{cursor:pointer}th.s:hover{color:var(--text)}
th .arr{font-size:9px;margin-left:4px;color:var(--primary)}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--idle-bg)}
tr.down{background:var(--row-bad);box-shadow:inset 3px 0 0 var(--bad)}
tr.paused td:not(:last-child){opacity:.6}
td.ip,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
td .sub{font-size:12px;color:var(--muted);margin-top:2px}
.tablecard{padding:0;overflow:hidden}
.search-results .h{margin:0;padding:16px 18px 12px}
.search-results table th,.search-results table td{padding:11px 14px}
.search-results table th:first-child,.search-results table td:first-child{padding-left:18px}
.search-results table th:last-child,.search-results table td:last-child{padding-right:18px}
.search-results>.search-note{display:block;margin:0;padding:12px 18px 14px;line-height:1.5}
@media (max-width:720px){.search-results .h{padding:14px 14px 10px}.search-results>.search-note{padding:12px 14px 14px}.search-results table th:first-child,.search-results table td:first-child{padding-left:14px}.search-results table th:last-child,.search-results table td:last-child{padding-right:14px}}
.pill{display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12.5px}
.pill.up{background:var(--ok-bg);color:var(--ok)}.pill.down{background:var(--bad-bg);color:var(--bad)}
.pill.unknown,.pill.paused{background:var(--idle-bg);color:var(--muted)}
.tag{display:inline-block;padding:1px 8px;border-radius:5px;background:var(--idle-bg);font-size:12px;font-weight:600}
.chip{display:inline-block;margin-left:6px;padding:1px 8px;border-radius:5px;font-size:12px;font-weight:600;background:var(--warn-bg);color:var(--warn)}
.acts{display:flex;gap:4px;justify-content:flex-end}
.ib{display:inline-flex;align-items:center;justify-content:center;width:31px;height:31px;padding:0;border:1px solid var(--line);border-radius:7px;
background:var(--card);color:var(--muted);cursor:pointer;text-decoration:none}
.ib:hover{background:var(--idle-bg);color:var(--text)}
.ib.danger:hover{color:var(--bad);border-color:var(--bad)}
.ib svg{width:16px;height:16px}
.empty{padding:36px;text-align:center;color:var(--muted)}
details.card>summary{cursor:pointer;font-weight:600;list-style:none}
details.card>summary::-webkit-details-marker{display:none}
details[open].card>summary{margin-bottom:10px}
.dn{color:var(--bad)}
.ic{width:1em;height:1em;flex:none;vertical-align:-.14em}
.btn .ic,button .ic{width:16px;height:16px}
.brand{display:flex;align-items:center;gap:10px}
.logo{display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:9px;
background:linear-gradient(135deg,#3b82f6,#1d4ed8);color:#fff;box-shadow:0 2px 6px #1d4ed866}
.logo .ic{width:19px;height:19px}
nav a{display:inline-flex;align-items:center;gap:7px}nav a .ic{width:17px;height:17px}
.tile{position:relative;overflow:hidden}
.tile .ti{position:absolute;right:14px;top:12px;display:flex;color:var(--muted);opacity:.3}
.tile .ti .ic{width:30px;height:30px}
.tile.up .ti{color:var(--ok);opacity:.45}.tile.down .ti{color:var(--bad);opacity:.45}
.pill .ic{width:14px;height:14px}
.pill.down .ic{animation:pulse 1.6s ease-in-out infinite}
.tag{display:inline-flex;align-items:center;gap:5px}.tag .ic{width:13px;height:13px;opacity:.8}
.chip{display:inline-flex;align-items:center;gap:4px;vertical-align:middle}.chip .ic{width:12px;height:12px}
.nm{display:flex;align-items:center;gap:9px}.dev{width:18px;height:18px;color:var(--muted)}
tr.up .dev{color:var(--ok)}tr.down .dev{color:var(--bad)}
h3.h{display:flex;align-items:center;gap:8px}h3.h .ic{width:18px;height:18px;color:var(--primary)}
details.card>summary{display:flex;align-items:center;gap:8px}
.toolbar2{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:6px 0 12px}.toolbar2 input{max-width:340px}
#ptab input[name^=label_]{min-height:44px}
@media(max-width:720px){.ports-card .btn,.ports-card button.primary{min-height:44px}}
.db-maintenance-btn{min-height:44px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
main{--dashboard-accent:#0064e6}
.dashboard-head{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin:2px 0 20px}
.dashboard-head h1{margin:2px 0 0;font-size:30px;line-height:1.15;letter-spacing:-.025em}.dashboard-head p{margin:7px 0 0;color:var(--muted);font-size:14px}
.eyebrow{color:var(--dashboard-accent);font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase}
.dashboard-title{display:flex;align-items:center;gap:14px;flex-wrap:wrap}.dashboard-actions{display:flex;gap:10px;flex-wrap:wrap}.dashboard-actions .btn{min-height:44px}
.live-badge{display:inline-flex;align-items:center;gap:7px;padding:5px 10px;border-radius:999px;background:var(--ok-bg);color:var(--ok);font-size:12px;font-weight:700;white-space:nowrap}
.live-badge[data-state=down]{background:var(--bad-bg);color:var(--bad)}.live-badge[data-state=paused]{background:var(--idle-bg);color:var(--muted)}
.live-dot{width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 4px color-mix(in srgb,currentColor 14%,transparent);animation:live-pulse 1.6s ease-in-out infinite}
.live-badge[data-state=down] .live-dot,.live-badge[data-state=paused] .live-dot{animation:none}
.status-overview{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));margin-bottom:22px;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;box-shadow:var(--shadow)}
.status-filter{position:relative;display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:88px;padding:15px 18px;border:0;border-right:1px solid var(--line);border-radius:0;background:var(--card);text-align:left;color:var(--text)}
.status-filter:last-child{border-right:0}.status-filter:hover{background:var(--idle-bg)}.status-filter.on{background:#0064e60b;box-shadow:inset 0 -3px 0 var(--dashboard-accent)}
.status-filter:focus-visible{z-index:1;outline:3px solid var(--dashboard-accent);outline-offset:-3px}.status-filter .n{font-size:29px;line-height:1;font-weight:750;font-variant-numeric:tabular-nums;letter-spacing:-.04em}
.status-filter.up .n{color:var(--ok)}.status-filter.down .n{color:var(--bad)}.status-filter.daily .n{color:var(--warn)}.metric-copy{display:flex;flex-direction:column;gap:3px;min-width:0}.metric-copy .l{font-weight:700}.metric-hint{font-size:11.5px;color:var(--muted);white-space:nowrap}
.devices-section{margin-bottom:18px}.devices-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:10px}.devices-head>div{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}.devices-head h2{margin:0;font-size:19px}.devices-head #visible-count{font-size:12.5px}
.update-state{color:var(--muted);font-size:12px;text-align:right}.update-state.error{color:var(--bad);font-weight:600}
.device-controls{display:flex;align-items:center;gap:10px;margin-bottom:12px}.search-box{position:relative;display:flex;align-items:center;flex:1;max-width:480px;margin:0;font-weight:400}.search-box>.ic{position:absolute;left:12px;width:17px;height:17px;color:var(--muted);pointer-events:none}.search-box input{padding-left:38px!important;min-height:44px}
.device-controls .btn{min-height:44px}.auto-refresh{display:flex;align-items:center;gap:7px;margin:0 0 0 auto;font-size:13px;font-weight:500;white-space:nowrap;min-height:44px}.auto-refresh input{width:16px;height:16px;margin:0}.auto-refresh .muted{font-size:11px}
.devices-card{box-shadow:none}.devices-card .scroll{overflow:visible}.devices-table{table-layout:auto}.devices-table th{background:var(--card);font-size:10.5px;letter-spacing:.08em}.devices-table th.s{outline:none}.devices-table th.s:focus-visible{box-shadow:inset 0 0 0 2px var(--dashboard-accent);color:var(--dashboard-accent)}
.devices-table tbody tr.device-row{cursor:pointer;transition:background-color .15s ease}.devices-table tbody tr.device-row:hover{background:var(--idle-bg)}.devices-table tbody tr.device-row.expanded{background:var(--idle-bg)}
.devices-table td{vertical-align:middle}.devices-table .cell-name{min-width:190px}.devices-table .cell-ip{white-space:nowrap}.devices-table .cell-status{min-width:150px}.devices-table .cell-actions{min-width:142px}
.nm .switch-name{display:inline-flex;align-items:center;gap:6px;min-height:32px;padding:0;border:0;background:none;color:var(--text);font-weight:700;text-align:left}.switch-name:hover{color:var(--dashboard-accent)}.switch-name:focus-visible{outline:2px solid var(--dashboard-accent);outline-offset:3px;border-radius:3px}.expand-chevron{width:14px;height:14px;color:var(--muted);transition:transform .2s ease}.switch-name[aria-expanded=true] .expand-chevron{transform:rotate(180deg);color:var(--dashboard-accent)}
.devices-table .acts .ib{width:34px;height:34px}.devices-table tr.device-detail>td{padding:0 14px;border-bottom:0;white-space:normal}.devices-table tr.device-detail.open>td{padding-bottom:14px;border-bottom:1px solid var(--line)}.device-detail-wrap{display:grid;grid-template-rows:0fr;opacity:0;visibility:hidden;transition:grid-template-rows .22s ease,opacity .18s ease,visibility .22s}.device-detail.open .device-detail-wrap{grid-template-rows:1fr;opacity:1;visibility:visible}.device-detail-inner{min-height:0;overflow:hidden}
.device-detail-body{padding:15px 16px;background:var(--card);border-left:3px solid var(--dashboard-accent)}.device-detail-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px 22px;margin:0}.device-detail-grid>div{min-width:0}.device-detail-grid dt{margin-bottom:3px;color:var(--muted);font-size:10.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase}.device-detail-grid dd{margin:0;overflow-wrap:anywhere}.detail-error{margin:14px 0 0;padding:10px 12px;background:var(--bad-bg);border-radius:6px;overflow-wrap:anywhere}
.empty{line-height:1.6}.empty-icon{display:block;width:30px;height:30px;margin:0 auto 10px;color:var(--muted)}.empty h3{margin:0 0 5px;font-size:16px}.empty p{margin:0 0 14px}.addbox{margin-top:18px}.addbox>summary{min-height:24px}.addbox[open]>summary{color:var(--dashboard-accent)}
@keyframes live-pulse{50%{opacity:.45}}@media (prefers-reduced-motion:reduce){.live-dot{animation:none}.device-detail-wrap,.expand-chevron,.devices-table tbody tr.device-row{transition:none}}
.update-preview{margin-top:12px;padding:13px 14px;border:1px solid var(--line);border-radius:8px;background:var(--bg)}
.update-preview h4{margin:0 0 9px;font-size:14px}.update-preview-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.update-list{max-height:210px;margin:0;padding-left:20px;overflow:auto;font-size:12.5px;line-height:1.45}.update-list li{margin-bottom:7px;padding-left:2px;overflow-wrap:anywhere}
.update-list code{font-size:11.5px}.update-file-status{display:inline-block;min-width:24px;font-weight:700;color:var(--dashboard-accent)}
.update-warning{margin:10px 0 0;padding:9px 11px;border-radius:7px;background:var(--warn-bg);color:var(--warn);font-size:12.5px;line-height:1.5}
.update-error{margin:10px 0 0;color:var(--bad);font-size:13px}.update-actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:12px}.update-actions .btn{min-height:44px}
@media(max-width:820px){.update-preview-grid{grid-template-columns:1fr}}
.settings-head{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:18px}
.settings-head h2{margin:0 0 4px;font-size:24px}.settings-head p{margin:0;color:var(--muted)}
.settings-save{min-height:44px;flex:none}
.settings-layout{display:grid;grid-template-columns:210px minmax(0,1fr);gap:20px;align-items:start}
.settings-nav{position:sticky;top:16px;display:flex;flex-direction:column;gap:4px;min-width:0}
.settings-tab{display:flex;align-items:center;gap:9px;min-height:44px;padding:10px 12px;border:1px solid transparent;border-radius:8px;color:var(--muted);text-decoration:none;font-weight:600}
.settings-tab:hover{background:var(--idle-bg);color:var(--text)}
.settings-tab[aria-selected=true]{background:var(--card);border-color:var(--line);box-shadow:inset 3px 0 0 var(--primary);color:var(--primary)}
.settings-tab:focus-visible,.settings-panel:focus-visible{outline:3px solid var(--primary);outline-offset:2px}
.settings-content{min-width:0}.settings-panel[hidden]{display:none}
.settings-section-head{margin:0 0 16px}.settings-section-head h2{margin:0 0 4px;font-size:20px}.settings-section-head p{margin:0;color:var(--muted)}
.settings-panel .card:last-child{margin-bottom:0}
.cluster-enable-actions{margin:16px 0 4px}.cluster-enable-actions .btn{min-height:44px}.cluster-enable-actions p{margin:8px 0 0;line-height:1.5}
.cluster-enable-form{margin-top:16px;padding-top:16px;border-top:1px solid var(--line)}.cluster-enable-form .row2{gap:12px}.cluster-enable-form label{margin-top:10px}
.cluster-enable-buttons{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}.cluster-enable-buttons .btn{min-height:44px}
.cluster-enable-status{margin:12px 0 0;padding:10px 12px;border-radius:7px;background:var(--info-bg);color:var(--info);line-height:1.5}.cluster-enable-status.error{background:var(--bad-bg);color:var(--bad)}
td.cl{white-space:normal;min-width:260px}.cli{padding:2px 0;line-height:1.35}.cli.off{opacity:.72}.cli .mv{color:var(--warn)}
details.wasd{margin-top:4px}details.wasd summary{cursor:pointer;color:var(--muted);font-size:12.5px}.cli b{margin:0 4px}
.hid{display:none}.upl{margin-top:10px}.upl .btn{font-size:13px}.diagc{margin:0 0 12px}.diagc td{white-space:normal;vertical-align:top}.dg-ok{color:var(--ok)}.dg-er{color:var(--bad)}
td.evi{width:34px;padding-right:0}td.evi .ic{width:20px;height:20px}
td.evi.bad{color:var(--bad)}td.evi.ok{color:var(--ok)}td.evi.warn{color:var(--warn)}td.evi.muted{color:var(--muted)}
td .sub.dn{white-space:normal;max-width:340px;line-height:1.3}
.spin{animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{50%{opacity:.4}}
@media (prefers-reduced-motion:reduce){.spin,.pill.down .ic{animation:none}}
.clients-head{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin:2px 0 20px}
.clients-head h1{margin:2px 0 0;font-size:30px;line-height:1.15;letter-spacing:-.025em}.clients-head p{margin:7px 0 0;color:var(--muted);font-size:14px;max-width:70ch}
.clients-title{display:flex;align-items:center;gap:12px}.clients-total{display:inline-flex;align-items:center;justify-content:center;min-width:32px;height:28px;padding:0 9px;border-radius:999px;background:var(--idle-bg);color:var(--muted);font-size:13px;font-weight:700;font-variant-numeric:tabular-nums}
.clients-actions{display:flex;gap:10px;flex-wrap:wrap}.clients-actions .btn{min-height:44px}
.client-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:22px;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;box-shadow:var(--shadow)}
.client-metric{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:82px;padding:14px 17px;border:0;border-right:1px solid var(--line);border-radius:0;background:var(--card);text-align:left;color:var(--text);transition:background-color .12s ease}
.client-metric:last-child{border-right:0}.client-metric:hover{background:var(--idle-bg)}.client-metric.on{background:color-mix(in srgb,var(--dashboard-accent) 6%,var(--card));box-shadow:inset 0 -3px 0 var(--dashboard-accent)}
.client-metric:focus-visible,.client-form-panel summary:focus-visible{z-index:1;outline:3px solid var(--dashboard-accent);outline-offset:-3px}.client-metric>span{display:flex;flex-direction:column;gap:3px;min-width:0}.client-metric b{font-weight:700}.client-metric small{font-size:11.5px;white-space:nowrap}.client-metric strong{font-size:28px;line-height:1;font-weight:750;font-variant-numeric:tabular-nums;letter-spacing:-.04em}
.clients-directory{margin-bottom:18px}.clients-list-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:10px}.clients-list-head>div{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}.clients-list-head h2{margin:0;font-size:19px}.clients-list-head #clients-visible{font-size:12.5px}
.client-controls{display:flex;align-items:center;gap:10px;margin-bottom:12px}.client-controls .search-box{max-width:600px}.client-controls .btn{min-height:44px}
.clients-card{box-shadow:none}.clients-card .scroll{overflow:visible}.clients-table{table-layout:auto}.clients-table th{background:var(--card);font-size:10.5px;letter-spacing:.08em}.clients-table th.cs{cursor:pointer;outline:none}.clients-table th.cs:hover{color:var(--text)}.clients-table th.cs:focus-visible{box-shadow:inset 0 0 0 2px var(--dashboard-accent);color:var(--dashboard-accent)}
.clients-table .client-row{transition:background-color .12s ease}.clients-table .client-row:hover{background:var(--idle-bg)}.clients-table td{vertical-align:middle}.clients-table .client-identity{min-width:190px;max-width:310px;white-space:normal}.client-primary{font-weight:700;overflow-wrap:anywhere}.client-comment{margin-top:3px;color:var(--text);font-size:12.5px;line-height:1.45;overflow-wrap:anywhere}.client-source{margin-top:4px;color:var(--muted);font-size:11.5px;overflow-wrap:anywhere}
.clients-table .client-mac,.clients-table .client-ip{white-space:nowrap}.clients-table .client-vendor{min-width:120px;max-width:210px;white-space:normal;color:var(--muted);font-size:12.5px}.clients-table .client-updated{color:var(--muted);font-size:11.5px;white-space:nowrap}.clients-table .client-actions{min-width:158px}.client-actions form{display:inline-flex}.client-actions .ib{width:34px;height:34px}
.client-edit-panel{border-color:var(--dashboard-accent)}.client-edit-panel h3{flex-wrap:wrap}.client-form-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:16px}.client-form-actions .btn,.client-form-actions button{min-height:44px}
.client-form-panel>summary{min-height:44px}.client-form-panel[open]>summary{padding-bottom:8px;color:var(--dashboard-accent)}.client-form-panel form{margin-top:8px}.client-form-panel input[type=file]{min-height:44px;padding:10px}.client-form-panel p{margin:12px 0 0}.client-form-panel small{line-height:1.65}
@media (max-width:960px){.client-metric{padding:13px;min-height:76px}.client-metric small{display:none}.clients-card .scroll{overflow-x:auto}.clients-table{min-width:850px}}
@media (max-width:720px){.clients-head{align-items:flex-start;flex-direction:column;gap:14px}.clients-head h1{font-size:27px}.clients-actions{width:100%}.clients-actions .btn{flex:1;justify-content:center}.client-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.client-metric{min-height:70px;border-bottom:1px solid var(--line)}.client-metric:nth-child(2){border-right:0}.client-metric:nth-child(n+3){border-bottom:0}.client-metric strong{font-size:25px}.clients-list-head{align-items:flex-start;flex-direction:column;gap:4px}.clients-list-head .update-state{text-align:left}.client-controls{flex-wrap:wrap}.client-controls .search-box{max-width:none;flex-basis:100%}.client-controls #clients-reset{margin-left:auto}
.clients-card{background:transparent;border:0;box-shadow:none;overflow:visible}.clients-card .scroll{overflow:visible}.clients-table{min-width:0}.clients-table,.clients-table tbody{display:block}.clients-table thead{display:none}.clients-table tbody{display:grid;gap:12px}.clients-table tbody tr.client-row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px;width:100%;margin:0;padding:15px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow)}
.clients-table .client-row td{display:block;min-width:0;max-width:none;padding:0;border:0;white-space:normal}.clients-table .client-identity{grid-column:1/-1}.clients-table .client-mac{grid-column:1/-1;overflow-wrap:anywhere}.clients-table .client-vendor{text-align:right;font-size:12px}.clients-table .client-updated{grid-column:1/-1}.clients-table .client-actions{grid-column:1/-1;padding-top:10px!important;border-top:1px solid var(--line)!important}.clients-table .client-actions .acts{justify-content:flex-start;gap:8px}.clients-table .client-actions .ib{width:44px;height:44px}.clients-table .client-actions form{display:inline-flex}
.client-row td[data-label]:before{content:attr(data-label);display:block;margin-bottom:3px;color:var(--muted);font:700 10px/1.2 system-ui,-apple-system,"Segoe UI",sans-serif;letter-spacing:.07em;text-transform:uppercase}.clients-table tr:not(.client-row){display:block;background:var(--card);border:1px solid var(--line);border-radius:10px}.clients-table tr:not(.client-row) td{display:block;border:0;white-space:normal}}
@media (max-width:390px){.clients-actions{flex-direction:column}.clients-actions .btn{width:100%}.client-metric{padding:12px}.client-metric b{font-size:12.5px}.client-metric strong{font-size:23px}}
@media (prefers-reduced-motion:reduce){.client-metric,.clients-table .client-row{transition:none}}
@media (max-width:960px){.status-filter{padding:14px;min-height:82px}.metric-hint{display:none}.device-detail-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.devices-card .scroll{overflow-x:auto}}
@media (max-width:720px){.dashboard-head{align-items:flex-start;flex-direction:column;gap:14px}.dashboard-head h1{font-size:27px}.dashboard-actions{width:100%}.dashboard-actions .btn{flex:1;justify-content:center}.status-overview{grid-template-columns:repeat(2,minmax(0,1fr))}.status-filter{min-height:70px;border-bottom:1px solid var(--line)}.status-filter:nth-child(2n){border-right:0}.status-filter:nth-child(n+3){border-bottom:0}.status-filter.daily{grid-column:1/-1;border-right:0;border-bottom:0}.status-filter .n{font-size:25px}.devices-head{align-items:flex-start;flex-direction:column;gap:4px}.update-state{text-align:left}.device-controls{flex-wrap:wrap}.search-box{max-width:none;flex-basis:100%}.auto-refresh{margin-left:0}.device-controls #reset-filters{margin-left:auto}.devices-card{background:transparent;border:0;box-shadow:none;overflow:visible}.devices-card .scroll{overflow:visible}.devices-table,.devices-table tbody{display:block}.devices-table thead{display:none}.devices-table tbody tr.device-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:5px 12px;width:100%;margin:0 0 12px;padding:13px 14px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow)}.devices-table tbody tr.device-row.expanded{margin-bottom:0;border-radius:10px 10px 0 0}.devices-table .devices-table td,.devices-table td{padding:0;border:0;white-space:normal}.devices-table .cell-name{grid-column:1;grid-row:1;min-width:0}.devices-table .cell-ip{grid-column:1;grid-row:2;color:var(--muted);font-size:12.5px}.devices-table .cell-status{grid-column:2;grid-row:1/3;min-width:0;max-width:145px;align-self:start;text-align:right}.devices-table .cell-status .sub,.devices-table .cell-status .chip{display:none}.devices-table .cell-type,.devices-table .cell-check,.devices-table .cell-since{display:none}.devices-table .cell-actions{display:none;grid-column:1/-1;grid-row:3}.devices-table .device-row.expanded .cell-actions{display:block;padding-top:9px;border-top:1px solid var(--line)}.devices-table .cell-actions .acts{justify-content:flex-start;gap:8px}.devices-table .cell-actions .ib{width:44px;height:44px}.devices-table .nm{align-items:flex-start;gap:7px}.devices-table .nm .dev{margin-top:9px}.devices-table .nm .switch-name{min-height:40px;overflow-wrap:anywhere}.devices-table .nm small{display:block;margin:2px 0 0 25px}.devices-table tr.device-detail{display:block;width:100%;height:0;margin:0;visibility:hidden}.devices-table tr.device-detail.open{height:auto;margin-bottom:12px;visibility:visible;background:var(--card);border:1px solid var(--line);border-top:0;border-radius:0 0 10px 10px;box-shadow:var(--shadow)}.devices-table tr.device-detail>td,.devices-table tr.device-detail.open>td{display:block;padding:0 12px;border:0}.device-detail-body{padding:12px;border-left:0;border-top:1px solid var(--line)}.device-detail-grid{grid-template-columns:1fr;gap:11px}.device-detail-grid>div{display:grid;grid-template-columns:minmax(105px,38%) 1fr;gap:8px}.device-detail-grid dt{margin:0}.empty{background:var(--card);border:1px dashed var(--line);border-radius:10px;padding:28px 18px}.addbox{margin-top:12px}}
@media (max-width:560px){.bt,.nav-t{display:none}nav a{padding:8px 10px}.settings-head{align-items:stretch;flex-direction:column;gap:12px}.settings-head h2{font-size:22px}.settings-save{width:100%;justify-content:center}.settings-tab{padding:9px 11px;font-size:13px}}
@media (max-width:820px){.tiles{grid-template-columns:repeat(2,1fr)}.grid2,.row2{grid-template-columns:1fr}.toolbar #q{width:100%;flex:1 1 100%}.settings-layout{grid-template-columns:minmax(0,1fr);gap:12px}.settings-nav{position:sticky;top:0;z-index:5;flex-direction:row;overflow-x:auto;overscroll-behavior-inline:contain;scrollbar-width:thin;padding:4px 0 8px;background:var(--bg)}.settings-tab{flex:none}.settings-tab[aria-selected=true]{box-shadow:inset 0 -3px 0 var(--primary)}}
</style>{% block head %}{% endblock %}</head><body>
{% set ep = request.endpoint or '' %}
<header><div class="wrap"><div class="brand"><span class="logo">{{ icon('switch') }}</span><span class="bt">Switch Monitor</span></div><nav>
<a href="{{ url_for('index') }}" class="{{ 'on' if ep in ('index','edit','ports') }}">{{ icon('switch') }}<span class="nav-t">Свичи</span></a>
<a href="{{ url_for('search') }}" class="{{ 'on' if ep == 'search' }}">{{ icon('search') }}<span class="nav-t">Поиск</span></a>
<a href="{{ url_for('clients_page') }}" class="{{ 'on' if ep == 'clients_page' }}">{{ icon('list') }}<span class="nav-t">Устройства</span></a>
<a href="{{ url_for('loops') }}" class="{{ 'on' if ep == 'loops' }}">{{ icon('repeat') }}<span class="nav-t">Петли</span></a>
<a href="{{ url_for('events') }}" class="{{ 'on' if ep == 'events' }}">{{ icon('scroll') }}<span class="nav-t">Журнал</span></a>
<a href="{{ url_for('settings') }}" class="{{ 'on' if ep.startswith('settings') or ep.startswith('config') }}">{{ icon('sliders') }}<span class="nav-t">Настройки</span></a>
</nav><button id="theme" type="button" title="Светлая / тёмная тема"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 010 18z" fill="currentColor"/></svg></button></div></header>
<main><div class="wrap">{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}
{% if cluster_enabled and not cluster_am_i_primary() %}<div class="flash"><b>Standby, read-only.</b> Показана последняя реплика локальной БД. Изменения и ручной опрос выполняйте через VIP текущего primary.</div>{% endif %}
{% block body %}{% endblock %}</div></main>
<script>
document.getElementById('theme').onclick=function(){var r=document.documentElement;
var cur=r.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
var n=cur==='dark'?'light':'dark';r.setAttribute('data-theme',n);try{localStorage.setItem('sm_theme',n);}catch(e){}};
</script>
</body></html>""",

"index.html": r"""{% extends "base.html" %}{% block body %}
<div class="dashboard-head">
<div><div class="eyebrow">Сетевая инфраструктура</div><div class="dashboard-title"><h1>Свичи</h1>
<span class="live-badge" id="live-state" data-state="live"><span class="live-dot"></span><span id="live-label">Данные загружены</span></span></div>
<p>Доступность устройств, методы проверки и состояние портов.</p></div>
<div class="dashboard-actions">
<button type="button" class="btn" id="refresh">{{ icon('refresh') }} Обновить</button>
<button type="button" class="btn primary" id="checknow" title="Опросить все свичи прямо сейчас">{{ icon('zap') }} Проверить сейчас</button>
</div></div>
<div class="status-overview" role="group" aria-label="Фильтр по состоянию">
<button type="button" class="status-filter on" data-f="all" aria-pressed="true"><span class="metric-copy"><span class="l">Всего</span><span class="metric-hint">все устройства</span></span><span class="n" id="c-all">0</span></button>
<button type="button" class="status-filter up" data-f="up" aria-pressed="false"><span class="metric-copy"><span class="l">Работают</span><span class="metric-hint">доступны сейчас</span></span><span class="n" id="c-up">0</span></button>
<button type="button" class="status-filter down" data-f="down" aria-pressed="false"><span class="metric-copy"><span class="l">Недоступны</span><span class="metric-hint">требуют внимания</span></span><span class="n" id="c-down">0</span></button>
<button type="button" class="status-filter" data-f="paused" aria-pressed="false"><span class="metric-copy"><span class="l">На паузе</span><span class="metric-hint">опрос отключён</span></span><span class="n" id="c-paused">0</span></button>
<button type="button" class="status-filter daily" data-f="down24" aria-pressed="false"><span class="metric-copy"><span class="l">Недоступны за сутки</span><span class="metric-hint">сбои за последние 24 часа</span></span><span class="n" id="c-down24">0</span></button>
</div>
<section class="devices-section" aria-labelledby="devices-title">
<div class="devices-head"><div><h2 id="devices-title">Список устройств</h2><span class="muted" id="visible-count"></span></div>
<span class="update-state" id="upd" role="status" aria-live="polite"></span></div>
<div class="device-controls">
<label class="search-box" for="q">{{ icon('search') }}<input type="search" id="q" placeholder="Название или IP-адрес" autocomplete="off"></label>
<button type="button" class="btn" id="reset-filters" hidden>Сбросить</button>
<label class="auto-refresh"><input type="checkbox" id="auto" checked> Автообновление <span class="muted">10 сек</span></label>
</div>
<div class="card tablecard devices-card" id="devices-card"><div class="scroll"><table class="devices-table">
<thead><tr>
<th class="s" data-k="name" tabindex="0" scope="col" aria-sort="none">Название<span class="arr"></span></th>
<th class="s" data-k="ip" tabindex="0" scope="col" aria-sort="none">Адрес<span class="arr"></span></th>
<th class="s" data-k="type" tabindex="0" scope="col" aria-sort="none">Проверка<span class="arr"></span></th>
<th class="s" data-k="status" tabindex="0" scope="col" aria-sort="none">Статус<span class="arr"></span></th>
<th class="s" data-k="check" tabindex="0" scope="col" aria-sort="none">Проверен<span class="arr"></span></th>
<th class="s" data-k="since" tabindex="0" scope="col" aria-sort="none">Состояние с<span class="arr"></span></th><th scope="col"><span class="sr-only">Действия</span></th></tr></thead>
<tbody id="tb"></tbody></table></div><div class="empty" id="empty" hidden></div></div>
</section>
<details class="card addbox" id="addbox" {% if not data %}open{% endif %}><summary>{{ icon('plus') }} Добавить свичи</summary>
<form method="post" action="{{ url_for('add') }}">
<label style="margin-top:4px">По одному в строке</label>
<textarea name="lines" rows="5" placeholder="Core-SW 10.0.0.1&#10;Корпус 2, этаж 3;10.0.2.13&#10;Web-SW 10.0.0.5 80&#10;Access-1 10.0.1.5 snmp:public"></textarea>
<small>«Название IP» — ping · «Название IP порт» — TCP-порт · «Название IP snmp» или «snmp:community» — SNMP. Можно разделять «;».
Список можно перенести из другой копии программы через Настройки → Перенос конфигурации.</small><br><br>
<button class="primary">Добавить</button></form></details>
<script>
(function(){
var DATA={{ data|tojson }};
var IC={{ icons|tojson }};
function ic(n,c){return '<svg class="ic'+(c?' '+c:'')+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+IC[n]+'</svg>';}
var U={api:{{ url_for('api_switches')|tojson }},check:{{ url_for('api_check_now')|tojson }},edit:{{ url_for('edit', sid=0)|tojson }},
ports:{{ url_for('ports', sid=0)|tojson }},toggle:{{ url_for('toggle', sid=0)|tojson }},remove:{{ url_for('delete', sid=0)|tojson }}};
var SV='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">';
var I={edit:SV+'<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/></svg>',
pause:SV+'<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>',
play:SV+'<polygon points="6 3 20 12 6 21 6 3"/></svg>',
trash:SV+'<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/></svg>',
list:SV+'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
chevron:SV+'<polyline points="6 9 12 15 18 9"/></svg>'};
var S={sort:'status',dir:1,filter:'all',q:''},auto=true,expanded=new Set(),loading=false;
try{var sv=JSON.parse(localStorage.getItem('sm_sort')||'null');if(sv&&sv.k){S.sort=sv.k;S.dir=sv.d===-1?-1:1;}
if(localStorage.getItem('sm_auto')==='0')auto=false;}catch(e){}
function $(i){return document.getElementById(i);}
function u(k,id){return U[k].replace(/0$/,id);}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function eff(s){return s.enabled?s.status:'paused';}
function dur(sec){if(sec===null||sec===undefined)return '—';if(sec<60)return sec+' с';var m=Math.floor(sec/60);if(m<60)return m+' мин';
var h=Math.floor(m/60);if(h<24)return h+' ч '+(m%60)+' мин';var d=Math.floor(h/24);return d+' д '+(h%24)+' ч';}
function rel(sec){if(sec===null||sec===undefined)return '—';return sec<5?'только что':dur(sec)+' назад';}
function nz(v){return v===null||v===undefined?1e12:v;}
function ipKey(ip){var m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);if(!m)return null;
return ((Number(m[1])*256+Number(m[2]))*256+Number(m[3]))*256+Number(m[4]);}
var coll=new Intl.Collator('ru',{numeric:true,sensitivity:'base'});
var ORDER={down:0,unknown:1,up:2,paused:3};
var KEYS={
name:function(a,b){return coll.compare(a.name,b.name);},
ip:function(a,b){var x=ipKey(a.ip),y=ipKey(b.ip);if(x!==null&&y!==null)return x-y;if(x!==null)return -1;if(y!==null)return 1;return coll.compare(a.ip,b.ip);},
type:function(a,b){return coll.compare(a.type,b.type);},
status:function(a,b){return ORDER[eff(a)]-ORDER[eff(b)];},
check:function(a,b){return nz(a.check_ago)-nz(b.check_ago);},
since:function(a,b){return nz(a.since)-nz(b.since);}};
var PILL={up:'Работает',down:'Недоступен',unknown:'Ожидание',paused:'Пауза'};
var PIC={up:'check-circle',down:'x-circle',unknown:'clock',paused:'pause-circle'};
function typeCell(s){if(s.type==='tcp')return '<span class="tag">'+ic('plug')+'TCP :'+s.port+'</span>';
if(s.type==='snmp')return '<span class="tag">'+ic('gauge')+'SNMP</span>'+(s.watch?' <small>· '+s.watch+' порт.</small>':'');
return '<span class="tag">'+ic('activity')+'Ping</span>';}
function statusCell(s){var e=eff(s),h='<span class="pill '+e+'">'+ic(PIC[e])+PILL[e]+'</span>';
if(s.maintenance){h+='<span class="chip" title="Режим обслуживания до '+esc(s.maintenance_until||'')+'">'+ic('bell')+'обслуж.</span>';}
if(s.down_ports&&s.down_ports.length&&e!=='paused'){var n=s.down_ports.slice(0,2).join(', ')+(s.down_ports.length>2?' +'+(s.down_ports.length-2):'');
h+='<span class="chip" title="'+esc(s.down_ports.join(', '))+'">'+ic('arrow-down')+esc(n)+'</span>';}
if(e==='down'&&s.since!==null)h+='<div class="sub">уже '+dur(s.since)+'</div>';
else if(e==='up'&&s.since!==null)h+='<div class="sub">в сети '+dur(s.since)+'</div>';
if(e!=='paused'&&s.snmp_warn)h+='<span class="chip" title="'+esc(s.err||'SNMP не отвечает')+'">'+ic('alert-triangle')+'SNMP</span>';
if(e==='down'&&s.err)h+='<div class="sub dn" title="'+esc(s.err)+'">'+esc(s.err.slice(0,70))+'</div>';
if(s.latency_ms>0&&e==='up')h+='<div class="sub mono">'+s.latency_ms+' мс</div>';
if(s.ubnt&&s.ubnt.rssi!==undefined&&s.ubnt.rssi!==0){
  var u=s.ubnt;
  var cls=u.rssi<-75?'dn':(u.ccq<50?'mv':'');
  h+='<div class="sub mono'+(cls?' '+cls:'')+'">📡 '+u.rssi+' dBm · '+u.ccq+'% · '+u.tx+'/'+u.rx+' Мбит';
  if(u.essid)h+=' · '+esc(u.essid);
  h+='</div>';
}
return h;}
function detailItem(label,value){return '<div><dt>'+label+'</dt><dd>'+(value===null||value===undefined||value===''?'—':value)+'</dd></div>';}
function detailRow(s){
var open=expanded.has(String(s.id)),method=s.type==='tcp'?'TCP-порт '+s.port:(s.type==='snmp'?'SNMP':'Ping');
var details=detailItem('Адрес','<span class="mono">'+esc(s.ip)+'</span>')+detailItem('Метод проверки',esc(method))+
 detailItem('Последняя проверка',esc(s.last_check||''))+detailItem('Состояние изменилось',esc(s.last_change||''))+
 detailItem('Последний сбой за 24 ч',s.down_24h?esc(s.last_down||'текущий сбой'):'Не зафиксирован')+
 detailItem('Родительский свич',esc(s.parent_name||''))+detailItem('Контролируемые порты',s.watch?esc(s.watch)+' порт.':'');
if(s.latency_ms>0)details+=detailItem('Задержка',esc(s.latency_ms)+' мс');
if(s.maintenance)details+=detailItem('Обслуживание до',esc(s.maintenance_until||''));
if(s.ubnt&&s.ubnt.rssi!==undefined&&s.ubnt.rssi!==0){var u=s.ubnt;details+=detailItem('Радиосвязь',esc(u.rssi+' dBm · CCQ '+u.ccq+'% · TX/RX '+u.tx+'/'+u.rx+' Мбит'+(u.essid?' · '+u.essid:'')));}
return '<tr class="device-detail'+(open?' open':'')+'" id="details-'+s.id+'" aria-hidden="'+(open?'false':'true')+'"'+(open?'':' inert')+'><td colspan="7"><div class="device-detail-wrap"><div class="device-detail-inner"><div class="device-detail-body"><dl class="device-detail-grid">'+details+'</dl>'+
(s.err?'<p class="detail-error dn"><b>Подробности:</b> '+esc(s.err)+'</p>':'')+'</div></div></div></td></tr>';}
function actions(s){
var name=esc(s.name),toggle=s.enabled?'Поставить на паузу':'Возобновить';
return '<div class="acts">'+
(s.type==='snmp'?'<a class="ib" href="'+u('ports',s.id)+'" title="Контролируемые порты: '+name+'" aria-label="Контролируемые порты: '+name+'">'+I.list+'</a>':'')+
'<a class="ib" href="'+u('edit',s.id)+'" title="Изменить: '+name+'" aria-label="Изменить: '+name+'">'+I.edit+'</a>'+
'<button type="button" class="ib" data-act="toggle" data-id="'+s.id+'" title="'+toggle+': '+name+'" aria-label="'+toggle+': '+name+'">'+(s.enabled?I.pause:I.play)+'</button>'+
'<button type="button" class="ib danger" data-act="remove" data-id="'+s.id+'" data-name="'+name+'" title="Удалить: '+name+'" aria-label="Удалить: '+name+'">'+I.trash+'</button></div>';}
function render(){
var cnt={all:DATA.length,up:0,down:0,paused:0,down24:0};
DATA.forEach(function(s){var e=eff(s);if(cnt[e]!==undefined)cnt[e]++;if(s.down_24h)cnt.down24++;});
for(var k in cnt)$('c-'+k).textContent=cnt[k];
document.title=(cnt.down?'('+cnt.down+') ':'')+'Switch Monitor';
var qq=S.q.toLowerCase();
var rows=DATA.filter(function(s){
if(S.filter==='down24'){if(!s.down_24h)return false;}
else if(S.filter!=='all'&&eff(s)!==S.filter)return false;
return !qq||s.name.toLowerCase().indexOf(qq)>=0||s.ip.toLowerCase().indexOf(qq)>=0;});
var cmp=KEYS[S.sort]||KEYS.status;
rows.sort(function(a,b){return cmp(a,b)*S.dir||KEYS.ip(a,b)||KEYS.name(a,b);});
$('tb').innerHTML=rows.map(function(s){
var id=String(s.id),open=expanded.has(id);
var nm='<div class="nm">'+ic('switch','dev')+'<button type="button" class="switch-name" data-expand="'+id+'" aria-expanded="'+(open?'true':'false')+'" aria-controls="details-'+id+'" title="Подробности: '+esc(s.name)+'"><span>'+esc(s.name)+'</span>'+I.chevron.replace('<svg ','<svg class="ic expand-chevron" ')+'</button>'+(s.parent_name?'<small class="muted" title="Родитель"> ↑'+esc(s.parent_name)+'</small>':'')+'</div>';
return '<tr class="device-row '+eff(s)+(open?' expanded':'')+'" data-row-id="'+id+'"><td class="cell-name">'+nm+'</td><td class="cell-ip ip">'+esc(s.ip)+'</td><td class="cell-type">'+typeCell(s)+'</td><td class="cell-status">'+statusCell(s)+
'</td><td class="cell-check" title="'+esc(s.last_check||'')+'">'+rel(s.check_ago)+'</td><td class="cell-since" title="'+esc(s.last_change||'')+'">'+(s.since===null?'—':dur(s.since))+'</td><td class="cell-actions">'+actions(s)+'</td></tr>'+detailRow(s);}).join('');
var em=$('empty');em.hidden=rows.length>0;
if(!rows.length)em.innerHTML=DATA.length?ic('search','empty-icon')+'<h3>Ничего не найдено</h3><p>Измените запрос или сбросьте выбранный фильтр.</p><button type="button" class="btn" data-clear-filters>Сбросить фильтры</button>':ic('switch','empty-icon')+'<h3>Свичей пока нет</h3><p>Добавьте первое устройство вручную или импортируйте конфигурацию.</p><a class="btn primary" href="#addbox" data-open-add>Добавить свич</a>';
$('visible-count').textContent='Показано '+rows.length+' из '+DATA.length;
$('reset-filters').hidden=S.filter==='all'&&!S.q;
document.querySelectorAll('th.s').forEach(function(th){var active=th.getAttribute('data-k')===S.sort;th.querySelector('.arr').textContent=active?(S.dir>0?'▲':'▼'):'';th.setAttribute('aria-sort',active?(S.dir>0?'ascending':'descending'):'none');});
document.querySelectorAll('.status-filter').forEach(function(t){var on=t.getAttribute('data-f')===S.filter;t.classList.toggle('on',on);t.setAttribute('aria-pressed',on?'true':'false');});}
function setExpanded(id,on){
id=String(id);if(on)expanded.add(id);else expanded.delete(id);
var b=$('tb').querySelector('[data-expand="'+id+'"]'),d=$('details-'+id);if(!b||!d)return;
b.setAttribute('aria-expanded',on?'true':'false');b.closest('tr.device-row').classList.toggle('expanded',on);
d.classList.toggle('open',on);d.setAttribute('aria-hidden',on?'false':'true');if(on)d.removeAttribute('inert');else d.setAttribute('inert','');}
function clearFilters(){S.filter='all';S.q='';$('q').value='';render();$('q').focus();}
function live(state,text){$('live-state').setAttribute('data-state',state);$('live-label').textContent=text;}
function stamp(){var d=new Date(),p=function(n){return (n<10?'0':'')+n;};$('upd').classList.remove('error');$('upd').textContent='Обновлено в '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());}
function load(){
if(loading)return Promise.resolve();loading=true;$('refresh').disabled=true;$('devices-card').setAttribute('aria-busy','true');
return fetch(U.api,{credentials:'same-origin',cache:'no-store'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
.then(function(d){DATA=d.switches;render();stamp();if(d.stale){$('upd').textContent+=' · монитор не выполняет проверки';live('down','Опрос завис');}else if(d.monitor&&!d.monitor.primary){live('paused','Standby · пауза');}else live('live','Опрос работает');})
.catch(function(){$('upd').textContent='Нет связи с сервером';$('upd').classList.add('error');live('down','Нет связи');})
.then(function(){loading=false;$('refresh').disabled=false;$('devices-card').setAttribute('aria-busy','false');});}
function post(url){return fetch(url,{method:'POST',credentials:'same-origin',redirect:'manual'});}
function saveSort(){try{localStorage.setItem('sm_sort',JSON.stringify({k:S.sort,d:S.dir}));}catch(e){}}
function sortBy(th){var k=th.getAttribute('data-k');if(S.sort===k)S.dir=-S.dir;else{S.sort=k;S.dir=1;}saveSort();render();}
document.querySelectorAll('th.s').forEach(function(th){th.addEventListener('click',function(){sortBy(th);});th.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();sortBy(th);}});});
document.querySelectorAll('.status-filter').forEach(function(t){t.addEventListener('click',function(){var f=t.getAttribute('data-f');
S.filter=(S.filter===f)?'all':f;render();});});
$('q').addEventListener('input',function(){S.q=this.value.trim();render();});
$('reset-filters').onclick=clearFilters;
$('empty').addEventListener('click',function(e){if(e.target.closest('[data-clear-filters]'))clearFilters();});
document.addEventListener('click',function(e){var a=e.target.closest('[data-open-add]');if(a){$('addbox').open=true;$('addbox').querySelector('textarea').focus();}});
$('tb').addEventListener('click',function(e){
var x=e.target.closest('[data-expand]');if(x){var id=x.getAttribute('data-expand');setExpanded(id,!expanded.has(id));return;}
var row=e.target.closest('tr.device-row');if(row&&!e.target.closest('a,button,input,select,textarea,label')){var rid=row.getAttribute('data-row-id');setExpanded(rid,!expanded.has(rid));return;}
var b=e.target.closest('button[data-act]');if(!b)return;var id=b.getAttribute('data-id');
if(b.getAttribute('data-act')==='remove'){if(!confirm('Удалить «'+b.getAttribute('data-name')+'»?'))return;post(u('remove',id)).then(load);}
else post(u('toggle',id)).then(load);});
$('refresh').onclick=load;
$('auto').checked=auto;
$('auto').onchange=function(){auto=this.checked;try{localStorage.setItem('sm_auto',auto?'1':'0');}catch(e){}if(auto)load();};
$('checknow').onclick=function(){var b=this;b.disabled=true;b.setAttribute('aria-busy','true');b.innerHTML=ic('refresh','spin')+' Проверяю…';
fetch(U.check,{method:'POST',credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
.then(function(d){DATA=d.switches;render();stamp();live('live',d.busy?'Опрос уже выполняется':'Опрос выполнен');}).catch(function(){$('upd').textContent='Ошибка проверки';$('upd').classList.add('error');live('down','Ошибка опроса');})
.then(function(){b.disabled=false;b.setAttribute('aria-busy','false');b.innerHTML=ic('zap')+' Проверить сейчас';});};
setInterval(function(){if(auto&&!document.hidden)load();},10000);
document.addEventListener('visibilitychange',function(){if(!document.hidden&&auto)load();});
render();stamp();
})();
</script>
{% endblock %}""",

"settings.html": r"""{% extends "base.html" %}{% block body %}
<div class="settings-head"><div><h2>Настройки</h2><p>Параметры сгруппированы по задачам. Изменения во всех разделах сохраняются одной кнопкой.</p></div>
<button type="submit" form="settings-form" class="primary settings-save">{{ icon('save') }} Сохранить настройки</button></div>
<div class="settings-layout">
<div class="settings-nav" role="tablist" aria-label="Разделы настроек">
<a class="settings-tab" id="tab-monitoring" href="#panel-monitoring" role="tab" aria-controls="panel-monitoring" aria-selected="true" data-settings-tab="monitoring">{{ icon('activity') }}Мониторинг</a>
<a class="settings-tab" id="tab-notifications" href="#panel-notifications" role="tab" aria-controls="panel-notifications" aria-selected="false" data-settings-tab="notifications">{{ icon('bell') }}Уведомления</a>
<a class="settings-tab" id="tab-integrations" href="#panel-integrations" role="tab" aria-controls="panel-integrations" aria-selected="false" data-settings-tab="integrations">{{ icon('plug') }}Интеграции</a>
<a class="settings-tab" id="tab-cluster" href="#panel-cluster" role="tab" aria-controls="panel-cluster" aria-selected="false" data-settings-tab="cluster">{{ icon('router') }}Кластер</a>
<a class="settings-tab" id="tab-system" href="#panel-system" role="tab" aria-controls="panel-system" aria-selected="false" data-settings-tab="system">{{ icon('sliders') }}Система</a>
</div>
<div class="settings-content">
<form method="post" id="settings-form">
<section class="settings-panel" id="panel-monitoring" role="tabpanel" aria-labelledby="tab-monitoring" tabindex="0" data-settings-panel="monitoring">
<div class="settings-section-head"><h2>Мониторинг</h2><p>Опрос свичей, события, зависимости и метрики портов.</p></div>
<div class="grid2"><div class="card"><h3 class="h">{{ icon('activity') }}Мониторинг</h3>
<label>Интервал проверки, сек (не меньше 5)</label><input type="number" name="interval" value="{{ s.interval }}">
<label>Порог: неудачных проверок подряд до «упал»</label><input type="number" name="threshold" value="{{ s.threshold }}">
<small>Одиночная потеря пакета не вызывает тревогу. Тот же порог подтверждает падение и подъём портов.</small>
<label class="chk"><input type="checkbox" name="notify_up" {% if s.notify_up == '1' %}checked{% endif %}> Сообщать о восстановлении</label>
<label class="chk"><input type="checkbox" name="snmp_strict" {% if s.snmp_strict == '1' %}checked{% endif %}> Если SNMP не отвечает — считать свич недоступным (даже при ping)</label>
<small>Выключено: свич с ответом на ping, но без SNMP остаётся «Работает» с пометкой «⚠ SNMP».</small>
<label class="chk"><input type="checkbox" name="mac_history" {% if s.mac_history == '1' %}checked{% endif %}> Помнить, какие клиенты были на портах (история MAC)</label>
<label>Читать таблицу MAC со свичей каждые, сек (не меньше 30)</label><input type="number" name="mac_refresh" value="{{ s.mac_refresh }}">
<small>Отключённый клиент остаётся в истории порта 90 дней — видно, кто и когда пропал. Порты с большим числом MAC (аплинки) не запоминаются.</small>
<hr style="border:0;border-top:1px solid var(--line);margin:14px 0">
<p style="margin:0"><b>Контроль опроса:</b>
{% if not monitor.primary and cluster_enabled %}<span class="pill unknown">пауза на standby</span>
{% elif monitor.stale %}<span class="pill down">завис</span>
{% elif monitor.running %}<span class="pill up">выполняется</span>
{% else %}<span class="pill up">работает</span>{% endif %}</p>
<small>Порог: {{ monitor.limit_sec }} с{% if monitor.last_cycle %} · последний успешный цикл: {{ monitor.last_cycle }}{% endif %}{% if monitor.running %} · текущий: {{ monitor.current_cycle_age_sec }} с{% endif %}. На primary зависший опрос делает readiness-check неуспешным для keepalived.</small>
{% if monitor.last_error %}<p class="dn"><b>Последняя ошибка цикла:</b> {{ monitor.last_error }}</p>{% endif %}
</div>
<div class="card"><h3 class="h">{{ icon('activity') }}Зависимости и история</h3>
<label class="chk"><input type="checkbox" name="parent_suppress" {% if s.parent_suppress == '1' %}checked{% endif %}> Подавлять тревоги о детях, когда упал родитель</label>
<small>Если родительский свич в статусе «down», падения его дочерних не алертятся — пишутся в журнал с пометкой «родитель недоступен». Дерево зависимостей задаётся в карточке свича (поле «Родительский свич»).</small>
<label class="chk"><input type="checkbox" name="uptime_track" {% if s.uptime_track == '1' %}checked{% endif %}> Писать историю доступности для графиков</label>
<label>Разрешение истории, минут (не чаще)</label><input type="number" name="uptime_resolution" value="{{ s.uptime_resolution }}" min="1">
<small>Хранится 35 дней. На странице «Изменить свич» — SVG-график доступности и задержки ping за 30 дней.</small>
</div></div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('activity') }}Новые устройства и петли</h3>
<p class="muted" style="margin-top:0">Тревоги в Telegram о несанкционированных подключениях и проблемах в сети.</p>
<div class="grid2"><div>
<label class="chk"><input type="checkbox" name="notify_new_device" {% if s.notify_new_device == '1' %}checked{% endif %}> Уведомлять о новых MAC на портах</label>
<label class="chk"><input type="checkbox" name="notify_moved_device" {% if s.notify_moved_device == '1' %}checked{% endif %}> Уведомлять о переездах MAC между портами</label>
<label>MAC считается «новый», если не появлялся последние, часов</label><input type="number" name="new_device_quiet_h" value="{{ s.new_device_quiet_h }}">
<label>Не чаще раза в N минут на свич (от переездов)</label><input type="number" name="moved_device_quiet_m" value="{{ s.moved_device_quiet_m }}">
</div><div>
<label class="chk"><input type="checkbox" name="loop_detect" {% if s.loop_detect == '1' %}checked{% endif %}> Искать петли по «прыгающим» MAC</label>
<label>Окно детекции, минут (не меньше 5)</label><input type="number" name="loop_window_min" value="{{ s.loop_window_min }}">
<label>Переключений между портами за окно = подозрение</label><input type="number" name="loop_jumps" value="{{ s.loop_jumps }}">
<label>Не чаще раза в N часов на свич (от петель)</label><input type="number" name="loop_quiet_h" value="{{ s.loop_quiet_h }}">
</div></div>
<small>Все события попадают в <a href="{{ url_for('events') }}">журнал</a> и на отдельную <a href="{{ url_for('loops') }}">страницу петель</a>.</small>
</div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('gauge') }}Трафик и ошибки на портах</h3>
<p class="muted" style="margin-top:0">Счётчики ifInOctets/ifOutOctets, ifInErrors/ifOutErrors, ifInDiscards/ifOutDiscards. Для SNMP v2c используются 64-битные HC-счётчики.</p>
<div class="grid2"><div>
<label class="chk"><input type="checkbox" name="port_counters" {% if s.port_counters == '1' %}checked{% endif %}> Собирать счётчики на контролируемых портах</label>
<label>Тревога, если новых ошибок за цикл больше</label><input type="number" name="port_err_threshold" value="{{ s.port_err_threshold }}">
</div><div>
<label>Предупреждение при загрузке от N% от ifSpeed</label><input type="number" name="port_speed_alert" value="{{ s.port_speed_alert }}" min="50" max="99">
<small>Только для поднятых портов из списка «Следить».</small>
</div></div>
</div>
</section>
<section class="settings-panel" id="panel-notifications" role="tabpanel" aria-labelledby="tab-notifications" tabindex="0" data-settings-panel="notifications">
<div class="settings-section-head"><h2>Уведомления</h2><p>Telegram, команды бота, ежедневные отчёты и проверка доставки.</p></div>
<div class="grid2"><div class="card"><h3 class="h">{{ icon('send') }}Telegram</h3>
<label>Токен бота</label><input name="tg_token" value="{{ tg_mask }}" placeholder="123456:ABC-DEF..." autocomplete="off">
<label>Chat ID</label><input name="tg_chat" value="{{ s.tg_chat }}" placeholder="123456789 или -1001234567890">
<label>Прокси для отправки в Telegram</label>
<input name="tg_proxy" value="{{ s.tg_proxy }}" placeholder="socks5://user:pass@host:1080" autocomplete="off">
<small>Форматы: <code>http://host:port</code>, <code>https://host:port</code>, <code>socks5://user:pass@host:port</code>. Пусто — без прокси.</small>
</div>

<div class="card"><h3 class="h">{{ icon('bell') }}Проверка Telegram</h3>
<p class="muted" style="margin-top:0">Сначала сохраните настройки.</p>
<button type="submit" form="settings-test-form" class="btn">{{ icon('send') }} Отправить тестовое сообщение</button>
<button type="submit" form="settings-chats-form" class="btn">{{ icon('search') }} Найти Chat ID</button>
<p><small>Чтобы найти Chat ID, сначала напишите боту сообщение (в группе — добавьте бота и напишите там).</small></p>
{% if pending %}<p>В очереди на отправку: <b>{{ pending }}</b> (уйдут, когда Telegram станет доступен)</p>{% endif %}
{% if last_error %}<p class="dn">Последняя ошибка отправки: {{ last_error }}</p>{% endif %}</div>
</div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('bell') }}Telegram-бот и ежедневный отчёт</h3>
<label class="chk"><input type="checkbox" name="tg_bot_enabled" {% if s.tg_bot_enabled == '1' %}checked{% endif %}> Принимать команды бота в Telegram</label>
<small>Команды: <code>/status</code> — сводка, <code>/down</code> — упавшие, <code>/find MAC</code> — поиск, <code>/help</code> — подсказка.</small>
<label>Частота polling getUpdates, сек</label><input type="number" name="tg_bot_poll" value="{{ s.tg_bot_poll }}" min="2">
<label>Разрешённые chat_id (через запятую, пусто = как tg_chat)</label><input name="tg_bot_allowed" value="{{ s.tg_bot_allowed }}" placeholder="123456,-1009876543">
<label class="chk"><input type="checkbox" name="daily_report" {% if s.daily_report == '1' %}checked{% endif %}> Ежедневный отчёт в Telegram</label>
<label>Час отправки (0-23)</label><input type="number" name="daily_report_hour" value="{{ s.daily_report_hour }}" min="0" max="23">
<small>Сводка: что падало, нестабильные порты, новые устройства, доступность &lt; 99%. <a href="{{ url_for('daily_preview') }}" target="_blank">Предпросмотр сейчас</a>.</small>
</div>
</section>
<section class="settings-panel" id="panel-integrations" role="tabpanel" aria-labelledby="tab-integrations" tabindex="0" data-settings-panel="integrations">
<div class="settings-section-head"><h2>Интеграции</h2><p>Данные MikroTik и мгновенные SNMP Traps от оборудования.</p></div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('router') }}MikroTik — IP и имена клиентов</h3>
<p class="muted" style="margin-top:0">Свич знает MAC-адреса на портах, а MikroTik (ARP + DHCP) подсказывает, какому IP и имени принадлежит каждый MAC.
Они показываются на странице «Порты».</p>
<label class="chk" style="margin:0 0 6px"><input type="checkbox" name="mt_enabled" {% if s.mt_enabled == '1' %}checked{% endif %}> Включить интеграцию</label>
<div class="grid2"><div>
<label>Адрес MikroTik</label><input name="mt_host" value="{{ s.mt_host }}" placeholder="192.168.1.1" autocomplete="off">
<label>Порт API</label><input type="number" name="mt_port" value="{{ s.mt_port }}">
<label class="chk"><input type="checkbox" name="mt_tls" {% if s.mt_tls == '1' %}checked{% endif %}> TLS (api-ssl, обычно порт 8729)</label>
</div><div>
<label>Пользователь</label><input name="mt_user" value="{{ s.mt_user }}" placeholder="monitor" autocomplete="off">
<label>Пароль</label><input type="password" name="mt_pass" value="{{ mt_mask }}" autocomplete="new-password">
<label>Обновлять данные, сек (не меньше 15)</label><input type="number" name="mt_refresh" value="{{ s.mt_refresh }}">
<label>Кодировка русского текста на роутере</label>
<select name="mt_encoding">{% for v, t in mt_encs %}<option value="{{ v }}" {% if s.mt_encoding == v %}selected{% endif %}>{{ t }}</option>{% endfor %}</select>
</div></div>
<p><button class="btn" formaction="{{ url_for('settings_mt_test') }}">{{ icon('activity') }} Сохранить MikroTik и проверить подключение</button></p>
<small>Рекомендуем отдельного пользователя только на чтение: <code>/user add name=monitor group=read password=...</code>.
Включите API: <code>/ip service enable api</code> и ограничьте доступ адресом этого сервера (<code>/ip service set api address=…</code>). Нужен RouterOS 6.x или 7.x.</small>
{% if mt_last %}<p style="margin-bottom:0">Последнее обновление: <b>{{ mt_last }}</b></p>{% endif %}
{% if mt_err %}<p class="dn" style="margin-bottom:0">Ошибка: {{ mt_err }}</p>{% endif %}</div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('bell') }}SNMP Traps (мгновенные уведомления от свичей)</h3>
<p class="muted" style="margin-top:0">Свичи сами присылают trap при падении/поднятии порта, перезагрузке, ошибке SNMP-аутентификации.
Приложение слушает UDP/{{ trap_port }} и сразу алертит в Telegram — не дожидаясь следующего цикла опроса (по умолчанию 30 с).</p>
<div class="grid2"><div>
<p style="margin-top:0"><b>Статус приёмника:</b>
{% if trap_stats.started %}<span class="pill up">слушает UDP/{{ trap_port }} с {{ trap_stats.started }}</span>
{% else %}<span class="pill unknown">не запущен (ждёт привязки порта)</span>{% endif %}</p>
<p><b>Получено traps:</b> {{ trap_stats.count }}{% if trap_stats.last_ts %}<br>Последний: {{ trap_stats.last_ts }} от {{ trap_stats.last_src }} ({{ trap_stats.last_kind }}){% endif %}</p>
</div><div>
<small><b>Что включить на свиче (пример для D-Link DGS-1100):</b></small>
<ul style="margin:6px 0 0 18px;padding:0;font-size:13px">
<li>SNMP → Global State: <b>Enabled</b></li>
<li>Trap → Global State: <b>Enabled</b></li>
<li>Trap Destination IP: <b>{{ request.host.split(':')[0] if request.host else 'IP этого сервера' }}</b>, community = как у свича (обычно <code>public</code>)</li>
<li>Отметить: <b>Port Link Up</b>, <b>Port Link Down</b>, <b>Coldstart</b>, <b>Warmstart</b>, <b>SNMP Authentication Trap</b></li>
</ul>
<small>На Linux-сервере: в systemd-unit должна быть capability <code>CAP_NET_BIND_SERVICE</code> (порт 162 &lt; 1024). install.sh добавляет её автоматически. Если порт занят snmpd — используйте <code>SNMP_TRAP_PORT=1162</code> + iptables redirect.</small>
</div></div>
</div>
</section>
<section class="settings-panel" id="panel-cluster" role="tabpanel" aria-labelledby="tab-cluster" tabindex="0" data-settings-panel="cluster">
<div class="settings-section-head"><h2>Кластер</h2><p>Роль текущего узла, состояние репликации и контролируемый switchover.</p></div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('router') }}Кластер (active-passive HA)</h3>
<p class="muted" style="margin-top:0">У каждого узла своя локальная SQLite-БД. keepalived назначает primary вместе с VIP, а standby получает согласованные снимки БД по HTTP(S). NFS и sshfs не нужны.</p>
<div class="grid2"><div>
<p style="margin-top:0"><b>Этот узел:</b> <code>{{ cluster_node_id }}</code>
{% if not cluster_enabled %}<span class="pill unknown">SINGLE</span>
{% elif cluster_am_primary %}<span class="pill up">PRIMARY</span>
{% else %}<span class="pill unknown">STANDBY / READ-ONLY</span>{% endif %}</p>
{% if not cluster_enabled %}
<div class="cluster-enable-actions">
<button type="button" class="btn primary" id="cluster-enable-open" aria-expanded="false" aria-controls="cluster-enable-form">{{ icon('router') }} Перейти в режим кластера</button>
<p><small class="muted">Текущий сервер станет primary. Потребуется свободный VIP; после настройки можно подключить standby.</small></p>
</div>
<div class="cluster-enable-form" id="cluster-enable-form"{% if cluster_enable.state not in ('queued','running') %} hidden{% endif %}>
<div class="row2"><div><label for="cluster-vip">VIP кластера *</label><input id="cluster-vip" inputmode="decimal" placeholder="192.168.10.100" autocomplete="off"></div>
<div><label for="cluster-prefix">Маска, бит</label><input id="cluster-prefix" type="number" min="1" max="32" value="24"></div></div>
<div class="row2"><div><label for="cluster-interface">Сетевой интерфейс</label><input id="cluster-interface" placeholder="автоматически" autocomplete="off"></div>
<div><label for="cluster-peer">IP standby-узла</label><input id="cluster-peer" inputmode="decimal" placeholder="можно указать позже" autocomplete="off"></div></div>
<input id="cluster-vrid" type="hidden" value="51">
<small class="muted">Секреты будут созданы или взяты из <code>/etc/switch-monitor.env</code> и не появятся в браузере. Служба перезапустится автоматически.</small>
<div class="cluster-enable-buttons"><button type="button" class="btn primary" id="cluster-enable-submit"{% if not cluster_enable.available %} disabled{% endif %}>{{ icon('save') }} Включить primary</button>
<button type="button" class="btn" id="cluster-enable-cancel">Отмена</button></div>
<p class="cluster-enable-status" id="cluster-enable-status" role="status" aria-live="polite" hidden></p>
{% if not cluster_enable.available %}<p class="dn"><small>Для активации кнопки один раз обновите установку новым <code>install.sh</code>: он установит защищённый системный помощник.</small></p>{% endif %}
</div>
<script>
(function(){
var openBtn=document.getElementById('cluster-enable-open'),panel=document.getElementById('cluster-enable-form');
var submit=document.getElementById('cluster-enable-submit'),cancel=document.getElementById('cluster-enable-cancel');
var statusEl=document.getElementById('cluster-enable-status'),available={{ cluster_enable.available|tojson }},busy=false;
var enableUrl={{ url_for('api_cluster_enable')|tojson }},statusUrl={{ url_for('api_cluster_enable_status')|tojson }};
function showStatus(text,error){statusEl.textContent=text;statusEl.hidden=!text;statusEl.classList.toggle('error',!!error);}
function setBusy(on){busy=on;submit.disabled=on||!available;openBtn.disabled=on;cancel.disabled=on;panel.querySelectorAll('input').forEach(function(el){el.disabled=on;});}
function poll(attempt){
 if(attempt>150){showStatus('Операция выполняется слишком долго. Проверьте состояние служб и повторите запрос.',true);setBusy(false);return;}
 fetch(statusUrl,{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.json();}).then(function(d){
  showStatus(d.message||'Настройка продолжается…',d.state==='error');
  if(d.state==='error'){setBusy(false);return;}
  if(d.state==='success'){showStatus((d.message||'Кластер включён.')+' Страница обновится автоматически.');setTimeout(function(){location.reload();},8000);return;}
  setTimeout(function(){poll(attempt+1);},2000);
 }).catch(function(){showStatus('Служба перезапускается. Жду восстановления соединения…');setTimeout(function(){poll(attempt+1);},2000);});
}
openBtn.addEventListener('click',function(){panel.hidden=false;openBtn.setAttribute('aria-expanded','true');document.getElementById('cluster-vip').focus();});
cancel.addEventListener('click',function(){if(busy)return;panel.hidden=true;openBtn.setAttribute('aria-expanded','false');openBtn.focus();});
submit.addEventListener('click',function(){
 var payload={vip:document.getElementById('cluster-vip').value,prefix:document.getElementById('cluster-prefix').value,
  interface:document.getElementById('cluster-interface').value,peer_ip:document.getElementById('cluster-peer').value,
  router_id:document.getElementById('cluster-vrid').value};
 setBusy(true);showStatus('Передаю параметры системной службе…');
 fetch(enableUrl,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
 .then(function(r){return r.json();}).then(function(d){if(!d.ok)throw new Error(d.err||'запрос отклонён');showStatus(d.message);poll(0);})
 .catch(function(e){showStatus(e.message||String(e),true);setBusy(false);});
});
{% if cluster_enable.state in ('queued','running') %}panel.hidden=false;openBtn.setAttribute('aria-expanded','true');setBusy(true);showStatus({{ cluster_enable.message|tojson }});poll(0);{% endif %}
})();
</script>
{% endif %}
{% if cluster_enabled %}<p><b>Узлов в кластере:</b> {{ cluster_nodes|length }}</p>{% endif %}
{% if cluster_enabled and cluster_am_primary %}
<div style="margin-top:8px"><button type="button" class="btn" id="switchover-btn">{{ icon('repeat') }} Переключить primary и VIP</button></div>
<script>
document.getElementById('switchover-btn').onclick=function(){
 if(!confirm('Переключить primary и VIP на резервный узел?\\n\\nСначала будет проверен живой VRRP BACKUP и принудительно отправлен свежий снимок БД. При ошибке переключение отменяется.\\nЭтот узел временно перейдёт в FAULT. Автоматического возврата не будет (nopreempt).\\n\\nПродолжить?'))return;
 var btn=this;btn.disabled=true;btn.textContent='переключаю…';
 fetch('{{ url_for("api_cluster_switchover") }}',{method:'POST',credentials:'same-origin'})
  .then(function(r){return r.json();})
  .then(function(d){alert(d.ok?d.message:'Ошибка: '+(d.err||'неизвестно'));location.reload();})
  .catch(function(e){alert('Ошибка: '+e);btn.disabled=false;btn.textContent='Переключить primary и VIP';});
};
</script>
{% elif cluster_enabled %}
<small class="muted">Standby доступен только для чтения. При получении роли VRRP MASTER он начнёт опрос с последней реплики.</small>
{% endif %}
</div><div>
<small><b>Как настроить кластер:</b></small>
<ul style="margin:6px 0 0 18px;padding:0;font-size:13px">
<li>На первом сервере используйте кнопку «Перейти в режим кластера» или выполните <code>sudo bash install.sh master</code>; на резервном: <code>sudo bash install.sh slave IP_МАСТЕРА</code></li>
<li>На обоих узлах должны совпадать <code>CLUSTER_SECRET</code>, логин и пароль веб-интерфейса; секреты primary хранятся в <code>/etc/switch-monitor.env</code> с доступом только для root</li>
<li>Откройте между узлами TCP-порт приложения и VRRP (IP protocol 112), для доступа и traps используйте VIP</li>
<li>Репликация — каждые {{ cluster_replication_interval }} сек; копия считается устаревшей после {{ cluster_replication_stale_after }} сек</li>
<li>Плановый switchover отменяется без живого BACKUP, читаемой БД и свежей реплики; непосредственно перед ним выполняется принудительная синхронизация</li>
<li>Аварийный failover возможен с последней доступной репликой; зависший опрос primary также уводит его в FAULT через readiness-check</li>
</ul>
</div></div>
{% if cluster_enabled %}{% if cluster_am_primary %}<p><b>Репликация:</b> <span class="pill up">этот узел отдаёт снимки</span></p>
{% elif cluster_replication.healthy %}<p><b>Репликация:</b> <span class="pill up">свежая</span> возраст {{ cluster_replication.age_sec }} с из {{ cluster_replication.max_age_sec }} с</p>
{% else %}<p><b>Репликация:</b> <span class="pill down">устарела или отсутствует</span> плановый switchover на этот узел заблокирован</p>{% endif %}{% endif %}
{% if cluster_replication.last_success %}<p><b>Последняя реплика:</b> {{ cluster_replication.last_success }}; {{ cluster_replication.bytes }} байт; применено снимков: {{ cluster_replication.snapshots }}</p>{% endif %}
{% if cluster_replication.last_error %}<p class="dn"><b>Ошибка репликации:</b> {{ cluster_replication.last_error }}</p>{% endif %}
{% if cluster_enabled and cluster_nodes %}
<div class="scroll" style="margin-top:12px"><table><thead><tr><th>Узел</th><th>Хост</th><th>IP</th><th>Роль</th><th>БД</th><th>Реплика</th><th>Последний ответ</th><th>Возраст</th><th>Запущен</th></tr></thead><tbody>
{% for n in cluster_nodes %}
<tr{% if n.is_me %} style="font-weight:600"{% endif %}>
<td><code>{{ n.node_id }}</code>{% if n.is_me %} <small class="muted">(этот)</small>{% endif %}</td>
<td>{{ n.hostname }}</td>
<td class="mono">{{ n.ip }}</td>
<td>{% if n.is_primary and n.alive %}<span class="pill up">PRIMARY</span>{% elif n.alive and n.vrrp_role == 'BACKUP' %}<span class="pill unknown">standby</span>{% elif n.alive %}<span class="pill down">{{ n.vrrp_role }}</span>{% else %}<span class="pill down">недоступен</span>{% endif %}</td>
<td>{% if n.db_ready %}<span class="pill up">готова</span>{% else %}<span class="pill down">ошибка</span>{% endif %}</td>
<td>{% if n.is_primary %}<span class="muted">—</span>{% elif n.replication.healthy %}<span class="pill up">свежая</span>{% else %}<span class="pill down">устарела</span>{% endif %}</td>
<td class="mono">{{ n.last_heartbeat or '—' }}</td>
<td class="mono">{% if n.age_sec >= 0 %}{{ n.age_sec }} с{% else %}—{% endif %}</td>
<td class="mono">{{ n.started_at or '—' }}</td>
</tr>
{% if n.error %}<tr><td colspan="9" class="dn">{{ n.error }}</td></tr>{% endif %}
{% endfor %}</tbody></table></div>
<small>Роль primary определяется только keepalived, а не записью в БД. При недоступности primary standby сохраняет последнюю локальную реплику и может принять VIP.</small>
{% elif not cluster_enabled %}
<p class="muted">Кластер выключен. Для одиночного узла репликация и VRRP не требуются.</p>
{% endif %}
</div>
</section>
</form>
<section class="settings-panel" id="panel-system" role="tabpanel" aria-labelledby="tab-system" tabindex="0" data-settings-panel="system">
<div class="settings-section-head"><h2>Система</h2><p>Обновления, обслуживание SQLite, резервные копии и перенос конфигурации.</p></div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('refresh') }}Обновление через Git</h3>
<div class="grid2"><div>
<label class="chk"><input type="checkbox" name="auto_update" form="settings-form" {% if s.auto_update == '1' %}checked{% endif %}> Автоматически проверять и применять обновления</label>
<label>Интервал проверки, часов (не меньше 1)</label><input type="number" name="update_check_interval_h" form="settings-form" value="{{ s.update_check_interval_h }}" min="1">
<small>Primary последовательно обновляет все standby, проверяет их перезапуск и коммит, затем обновляет себя. Перед изменением кода каждый узел создаёт копию БД. После обновления доступен откат всего кластера.<br>Для публичного HTTPS-репозитория токен не нужен. Перед применением показываются коммиты и изменённые файлы.</small>
</div><div id="gitinfo">
<small class="muted">Загрузка информации о репозитории…</small>
</div></div></div>
<div class="card" style="margin-top:16px"><h3 class="h">{{ icon('activity') }}Обслуживание SQLite</h3>
<div class="grid2"><div>
{% if db.ok %}
<p style="margin-top:0"><b>База:</b> {{ db.db_human }} · <b>WAL:</b> {{ db.wal_human }} · <b>вместе:</b> {{ db.total_human }}</p>
<p><b>Страниц:</b> {{ db.page_count }} · <b>свободных:</b> {{ db.freelist_count }} ({{ db.free_human }})</p>
{% else %}<p class="dn">Не удалось прочитать состояние БД: {{ db.error }}</p>{% endif %}
{% if db.last_success %}<p><b>Последнее успешное обслуживание:</b> {{ db.last_success }} ({{ db.last_duration_sec }} с)</p>{% endif %}
{% if db.last_vacuum %}<p><b>Последний VACUUM:</b> {{ db.last_vacuum }}</p>{% endif %}
{% if db.last_error %}<p class="dn"><b>Ошибка обслуживания:</b> {{ db.last_error }}</p>{% endif %}
<p id="db-maintenance-status" class="dn" style="margin-bottom:0"></p>
</div><div>
<small>Автоматически на primary раз в {{ db_maintenance_interval // 3600 }} ч: проверка целостности, очистка устаревших событий, <code>PRAGMA optimize</code> и усечение WAL. Автоматический <code>VACUUM</code> не выполняется.</small>
{% if cluster_am_primary %}
<div class="toolbar2" style="margin-top:12px">
<button type="button" class="btn db-maintenance-btn" data-vacuum="0">{{ icon('refresh') }} Оптимизировать сейчас</button>
<button type="button" class="btn danger db-maintenance-btn" data-vacuum="1">{{ icon('activity') }} Выполнить VACUUM</button>
</div>
<small>Перед <code>VACUUM</code> автоматически создаётся ручная копия <code>pre-vacuum</code>. Операция может временно блокировать запись в БД.</small>
{% else %}<p><small>Standby показывает локальную БД только для чтения. Обслуживание запускается на primary.</small></p>{% endif %}
</div></div></div>
<script>
(function(){
 var buttons=document.querySelectorAll('.db-maintenance-btn');
 buttons.forEach(function(btn){btn.onclick=function(){
  var vacuum=this.getAttribute('data-vacuum')==='1';
  if(vacuum&&!confirm('Выполнить VACUUM локальной базы?\\n\\nСначала будет создана резервная копия pre-vacuum. Во время операции запись в БД может быть временно заблокирована.'))return;
  buttons.forEach(function(b){b.disabled=true;});
  var status=document.getElementById('db-maintenance-status');status.textContent='';
  this.textContent=vacuum?'выполняю VACUUM…':'оптимизирую…';
  fetch('{{ url_for("api_db_maintenance") }}',{method:'POST',credentials:'same-origin',
   headers:{'Content-Type':'application/json'},body:JSON.stringify({vacuum:vacuum})})
   .then(function(r){return r.json();})
   .then(function(d){
    if(d.ok){alert(d.message);location.reload();return;}
    status.textContent=d.err||'Неизвестная ошибка';alert(status.textContent);
    buttons.forEach(function(b){b.disabled=false;});btn.textContent=vacuum?'Выполнить VACUUM':'Оптимизировать сейчас';
   }).catch(function(e){status.textContent='Ошибка запроса: '+e;alert(status.textContent);
    buttons.forEach(function(b){b.disabled=false;});btn.textContent=vacuum?'Выполнить VACUUM':'Оптимизировать сейчас';});
 };});
})();
</script>

<div class="grid2" style="margin-top:16px"><div class="card"><h3 class="h">{{ icon('repeat') }}Перенос конфигурации</h3>
<p class="muted" style="margin-top:0">Список свичей и настройки можно перенести на другой сервер.</p>
<form method="get" action="{{ url_for('config_export') }}">
<label class="chk" style="margin-top:0"><input type="checkbox" name="settings" value="1"> Включить токен бота, Chat ID, прокси и пароль MikroTik</label>
<button class="btn">{{ icon('download') }} Скачать конфигурацию</button> <small>Файл содержит токен — храните его в безопасном месте.</small></form>
<hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
<form method="post" action="{{ url_for('config_import') }}" enctype="multipart/form-data"
 onsubmit="return this.mode.value!=='replace'||confirm('Все текущие свичи будут удалены и заменены данными из файла. Продолжить?')">
<input type="file" name="file" accept=".json,application/json" required>
<label class="chk"><input type="radio" name="mode" value="merge" checked> Добавить к существующим (повторы по адресу пропускаются)</label>
<label class="chk" style="margin-top:0"><input type="radio" name="mode" value="replace"> Заменить все свичи данными из файла</label>
<label class="chk" style="margin-top:0"><input type="checkbox" name="with_settings" value="1"> Загрузить также настройки Telegram и мониторинга</label>
<button class="btn primary">{{ icon('upload') }} Загрузить конфигурацию</button></form></div>
<div class="card"><h3 class="h">{{ icon('save') }}Резервные копии и восстановление</h3>
<p class="muted" style="margin-top:0">Автоматические и ручные снимки всей БД, скачивание архивов и восстановление с обязательной спасательной копией.</p>
<a class="btn primary" href="{{ url_for('backups_page') }}">{{ icon('save') }} Открыть резервные копии</a>
</div>
</div>
</section>
</div></div>
<form method="post" action="{{ url_for('settings_test') }}" id="settings-test-form"></form>
<form method="post" action="{{ url_for('settings_chats') }}" id="settings-chats-form"></form>
<script>
(function(){
 var tabs=Array.from(document.querySelectorAll('[data-settings-tab]'));
 var panels=Array.from(document.querySelectorAll('[data-settings-panel]'));
 if(!tabs.length)return;
 var current='monitoring';
 function activate(key,updateHash){
  if(!panels.some(function(p){return p.getAttribute('data-settings-panel')===key;}))key='monitoring';
  current=key;
  tabs.forEach(function(t){var on=t.getAttribute('data-settings-tab')===key;t.setAttribute('aria-selected',on?'true':'false');t.tabIndex=on?0:-1;});
  panels.forEach(function(p){p.hidden=p.getAttribute('data-settings-panel')!==key;});
  try{localStorage.setItem('sm_settings_section',key);}catch(e){}
  if(updateHash)history.replaceState(null,'','#panel-'+key);
 }
 tabs.forEach(function(tab,index){
  tab.addEventListener('click',function(e){e.preventDefault();activate(tab.getAttribute('data-settings-tab'),true);});
  tab.addEventListener('keydown',function(e){
   var next=null;
   if(e.key==='ArrowRight'||e.key==='ArrowDown')next=(index+1)%tabs.length;
   else if(e.key==='ArrowLeft'||e.key==='ArrowUp')next=(index+tabs.length-1)%tabs.length;
   else if(e.key==='Home')next=0;else if(e.key==='End')next=tabs.length-1;else return;
   e.preventDefault();var key=tabs[next].getAttribute('data-settings-tab');activate(key,true);tabs[next].focus();
  });
 });
 var hash=location.hash.replace('#panel-',''),saved='';
 try{saved=localStorage.getItem('sm_settings_section')||'';}catch(e){}
 activate(hash||saved||'monitoring',false);
 window.addEventListener('hashchange',function(){activate(location.hash.replace('#panel-',''),false);});
 var form=document.getElementById('settings-form');
 form.addEventListener('invalid',function(e){
  var panel=e.target.closest('[data-settings-panel]');
  if(panel)activate(panel.getAttribute('data-settings-panel'),true);
 },true);
 form.addEventListener('submit',function(){try{localStorage.setItem('sm_settings_section',current);}catch(e){}});
})();
</script>
<script>
// Git-обновление: неинтерактивная проверка и предпросмотр точного коммита
(function(){
 var box=document.getElementById('gitinfo');
 if(!box)return;
 function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
 function bindCheck(){var b=document.getElementById('checkupdate');if(b)b.onclick=load;}
 function load(){
  box.innerHTML='<small class="muted">Проверяю репозиторий и готовлю предпросмотр…</small>';
  fetch('{{ url_for("api_update") }}',{credentials:'same-origin',cache:'no-store'})
   .then(function(r){return r.json();}).then(render)
   .catch(function(e){box.innerHTML='<p class="update-error">Не удалось получить информацию: '+esc(e)+'</p>'
    +'<button type="button" class="btn" id="checkupdate">Повторить</button>';bindCheck();});
 }
 function render(d){
  var r=d.repo||{};
  if(!r.is_repo){box.innerHTML='<small class="muted">Не git-репозиторий. Запустите установщик и укажите публичный HTTPS URL — токен не потребуется.</small>';return;}
  var h='<small><b>Ветка:</b> '+esc(r.branch)+'<br><b>Текущий коммит:</b> <code>'+esc(r.commit)+'</code>';
  if(r.remote)h+='<br><b>Репозиторий:</b> '+esc(r.remote);
  h+='<br><span class="muted">Проверка не изменяет файлы и не запрашивает токен.</span>';
  if(r.dirty)h+='<br><span class="dn">⚠ Локальные изменения: '+r.dirty_files.length+' файлов. Обновление заблокировано.</span>';
  h+='</small>';
  if(d.available){
   var commits=d.commit_details||[],files=d.files||[];
   h+='<div class="update-preview"><h4>Доступно обновление: '+esc(d.local)+' → '+esc(d.remote)+'</h4>'
    +'<p style="margin:0 0 10px"><b>Новых коммитов:</b> '+d.commits_behind+' · <b>изменится файлов:</b> '+d.files_count+'</p>';
   if(d.diffstat)h+='<p class="muted" style="margin:0 0 10px">'+esc(d.diffstat)+'</p>';
   h+='<div class="update-preview-grid"><div><b>Что нового</b><ul class="update-list">';
   commits.forEach(function(c){h+='<li><code>'+esc(c.short)+'</code> '+esc(c.subject)
    +(c.date?'<br><small class="muted">'+esc(c.date.slice(0,10))+'</small>':'')+'</li>';});
   h+='</ul>';
   if(d.commits_truncated)h+='<small class="muted">Ещё коммитов: '+d.commits_truncated+'</small>';
   h+='</div><div><b>Изменённые файлы</b><ul class="update-list">';
   files.forEach(function(f){var label=f.old_path?esc(f.old_path)+' → '+esc(f.path):esc(f.path);
    h+='<li><span class="update-file-status">'+esc(f.status)+'</span><code>'+label+'</code></li>';});
   h+='</ul>';
   if(d.files_truncated)h+='<small class="muted">Ещё файлов: '+d.files_truncated+'</small>';
   h+='</div></div>';
   if(d.requirements_changed)h+='<p class="update-warning">Изменится requirements.txt — перед перезапуском будут обновлены зависимости.</p>';
   if(d.installer_files&&d.installer_files.length)h+='<p class="update-warning">Изменятся системные файлы: '+esc(d.installer_files.join(', '))
    +'. После обновления повторно запустите install.sh, чтобы применить настройки systemd и root-помощника.</p>';
   h+='<div class="update-actions"><button type="button" class="btn primary" id="applyupdate"'
    +(r.dirty?' disabled title="Сначала разберите локальные изменения"':'')+'>Обновить до '+esc(d.remote)+'</button>'
    +'<button type="button" class="btn" id="checkupdate">Проверить снова</button></div></div>';
  }else if(d.up_to_date){
   h+='<p style="margin:8px 0"><span class="pill up">актуально</span> коммит '+esc(d.commit)+'</p>'
    +'<button type="button" class="btn" id="checkupdate">Проверить снова</button>';
  }else if(d.err){
   h+='<p class="update-error">'+esc(d.err)+'</p>';
   if(/terminal prompts disabled|authentication|could not read|access denied/i.test(d.err))h+='<small class="muted">Для публичного GitHub проверьте HTTPS URL и доступ к сети. Приложение не запрашивает и не сохраняет токен.</small>';
   h+='<div class="update-actions"><button type="button" class="btn" id="checkupdate">Повторить</button></div>';
  }
  if(r.rollback&&r.rollback.available)h+='<p style="margin:10px 0 0"><button type="button" class="btn danger" id="rollbackupdate">Откатить все узлы к '+esc(r.rollback.previous_short)+'</button></p>';
  box.innerHTML=h;
  var applyBtn=document.getElementById('applyupdate');
  if(applyBtn)applyBtn.onclick=function(){
   if(!confirm('Применить показанный коммит '+d.remote+' ко всем узлам?\\n\\nИзменится файлов: '+d.files_count
    +'. Сначала обновятся standby, затем primary. Каждый узел создаст резервную копию БД.'))return;
   applyBtn.disabled=true;applyBtn.textContent='обновляю…';
   fetch('{{ url_for("api_update_apply") }}',{method:'POST',credentials:'same-origin',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({commit:d.remote_full})})
    .then(function(r){return r.json();}).then(function(result){
     if(result.ok){alert(result.message+'\\n\\nСтраница перезагрузится через 10 сек.');setTimeout(function(){location.reload();},10000);return;}
     alert('Ошибка: '+(result.err||'неизвестно'));
     if(result.preview_changed){load();return;}
     applyBtn.disabled=false;applyBtn.textContent='Обновить до '+d.remote;
    }).catch(function(e){alert('Ошибка: '+e);applyBtn.disabled=false;applyBtn.textContent='Обновить до '+d.remote;});
  };
  var rollbackBtn=document.getElementById('rollbackupdate');
  if(rollbackBtn)rollbackBtn.onclick=function(){
   if(!confirm('Откатить код всех узлов к предыдущему коммиту '+this.textContent.split(' ').pop()+'?\\n\\nКаждый узел создаст резервную копию БД. Сначала откатятся standby, затем primary.'))return;
   rollbackBtn.disabled=true;rollbackBtn.textContent='откатываю…';
   fetch('{{ url_for("api_update_rollback") }}',{method:'POST',credentials:'same-origin'})
    .then(function(r){return r.json();})
    .then(function(result){alert(result.ok?result.message:'Ошибка: '+(result.err||'неизвестно'));if(result.ok)setTimeout(function(){location.reload();},10000);else{rollbackBtn.disabled=false;rollbackBtn.textContent='Повторить откат';}})
    .catch(function(e){alert('Ошибка: '+e);rollbackBtn.disabled=false;rollbackBtn.textContent='Повторить откат';});
  };
  bindCheck();
 }
 load();
})();
</script>
{% endblock %}""",

"backups.html": r"""{% extends "base.html" %}{% block body %}
<div class="card"><h3 class="h">{{ icon('save') }}Резервные копии</h3>
<p class="muted" style="margin-top:0">Согласованные снимки SQLite в формате <code>.db.gz</code>. Копии хранятся локально на этом узле, отдельно от рабочей БД.</p>
<div class="toolbar2">
{% if can_write %}<form method="post" action="{{ url_for('backup_create') }}" style="margin:0" onsubmit="this.querySelector('button').disabled=true">
<button type="submit" class="btn primary">{{ icon('plus') }} Создать копию сейчас</button></form>{% endif %}
<a class="btn" href="{{ url_for('settings') }}">{{ icon('sliders') }} Настройки</a>
</div>
<small>Автоматическая копия — каждые {{ interval }} ч, если узел primary. Хранятся: авто — {{ retention.daily }}, еженедельные — {{ retention.weekly }}, ручные и служебные — {{ retention.manual }}. Перед Git-обновлением и восстановлением создаются дополнительные служебные копии.</small>
</div>
<div class="card tablecard"><div class="scroll"><table><thead><tr><th>Создана</th><th>Тип</th><th>Файл</th><th>Размер</th><th></th></tr></thead><tbody>
{% for b in backups %}<tr>
<td class="mono" style="white-space:nowrap">{{ b.created }}</td>
<td><span class="tag">{{ category_labels[b.category] }}</span></td>
<td class="mono" style="white-space:normal;min-width:280px;word-break:break-all">{{ b.name }}</td>
<td style="white-space:nowrap">{{ b.size_human }}</td>
<td><div class="acts">
<a class="ib" href="{{ url_for('backup_download', category=b.category, name=b.name) }}" title="Скачать копию" aria-label="Скачать копию">{{ icon('download') }}</a>
{% if can_write %}<form method="post" action="{{ url_for('backup_restore', category=b.category, name=b.name) }}" style="margin:0"
 onsubmit="if(!confirm('Восстановить базу данных из {{ b.name }}?\n\nТекущие данные будут заменены. Перед этим автоматически будет создана спасательная копия.'))return false;this.querySelector('button').disabled=true;return true">
<button type="submit" class="ib danger" title="Восстановить из этой копии" aria-label="Восстановить из этой копии">{{ icon('upload') }}</button></form>{% endif %}
</div></td></tr>
{% else %}<tr><td colspan="5" class="empty">Резервных копий пока нет{% if can_write %} — создайте первую вручную или дождитесь автоматического запуска{% endif %}.</td></tr>{% endfor %}
</tbody></table></div></div>
<small>Восстановление заменяет содержимое локальной БД. В кластере эти действия доступны только на primary; standby показывает свои локальные файлы копий.</small>
{% endblock %}""",

"events.html": r"""{% extends "base.html" %}{% block body %}
<div class="card tablecard"><div class="scroll"><table><thead><tr><th></th><th>Время</th><th>Событие</th></tr></thead><tbody>
{% for e in events %}{% set v = event_view(e.text) %}<tr><td class="evi {{ v[1] }}">{{ icon(v[0]) }}</td><td class="mono">{{ e.ts }}</td><td style="white-space:pre-line">{{ v[2] }}</td></tr>
{% else %}<tr><td colspan="3" class="empty">Событий пока нет</td></tr>{% endfor %}</tbody></table></div></div>
<small>Показаны последние 200 событий.</small>
{% endblock %}""",

"search.html": r"""{% extends "base.html" %}{% block body %}
<div class="card"><h3 class="h">{{ icon('search') }}Поиск устройства</h3>
<form method="get" autocomplete="off">
<div class="toolbar2"><input name="q" value="{{ q }}" placeholder="MAC, IP или имя — по всем свичам сразу" autofocus>
<button type="submit" class="btn primary">{{ icon('search') }} Найти</button></div>
<small>MAC можно вводить в любом формате: <code>AA:BB:CC:DD:EE:FF</code>, <code>aabbccddeeff</code>, <code>AA-BB-CC-DD-EE-FF</code>. IP и имя — поиск по подстроке (без учёта регистра).</small>
</form></div>
{% if err %}<p class="dn">Ошибка: {{ err }}</p>{% endif %}
{% if q and not err %}
<div class="card tablecard search-results"><h3 class="h">Результаты ({{ results|length }})</h3>
{% if results %}
<div class="scroll"><table><thead><tr><th>Свич</th><th>Порт</th><th>MAC</th><th>Производитель</th><th>Клиент (IP · имя · комментарий)</th><th>VLAN</th><th>Сейчас</th><th>История</th></tr></thead><tbody>
{% for r in results %}
<tr>
<td><a href="{{ url_for('edit', sid=r.switch_id) }}">{{ r.sw_name or '—' }}</a><div class="sub mono">{{ r.sw_ip }}</div></td>
<td class="mono">{{ r.if_index }}</td>
<td class="mono">{{ r.mac }}</td>
<td>{% if r.oui %}<b>{{ r.oui }}</b>{% else %}<span class="muted">—</span>{% endif %}</td>
<td>{% if r.ip or r.name or r.comment %}<b>{{ r.ip or '' }}</b>{% if r.name %} <span>{{ r.name }}</span>{% endif %}{% if r.comment %} <small class="muted">{{ r.comment }}</small>{% endif %}{% else %}<span class="muted">—</span>{% endif %}</td>
<td class="mono">{{ r.vlan or '—' }}</td>
<td class="mono">{{ r.last_seen }}{% if r.first_seen and r.first_seen != r.last_seen %}<div class="sub muted">с {{ r.first_seen[:10] }}</div>{% endif %}</td>
<td>{% if r.hist_cnt and r.hist_cnt > 1 %}<small class="muted">{{ r.hist_cnt }} записей<br>на {{ r.hist_sw }} свичах</small>{% else %}<span class="muted">—</span>{% endif %}</td>
</tr>
{% endfor %}</tbody></table></div>
<small class="search-note">Показано только АКТУАЛЬНОЕ местоположение каждого устройства. Колонка «История» — сколько записей в прошлом. Для полной истории используйте страницу «Устройства».</small>
{% else %}
<div class="empty">Ничего не найдено. Проверьте написание или убедитесь, что история MAC включена в настройках.</div>
{% endif %}
</div>
{% endif %}
{% endblock %}""",

"loops.html": r"""{% extends "base.html" %}{% block body %}
<div class="card"><h3 class="h">{{ icon('repeat') }}Подозрение на петли</h3>
<p class="muted" style="margin-top:0">Показаны MAC, которые за последние {{ window_min }} минут мелькали на 2 и более портах одного свича.
Это почти всегда признак петли в сети (дублирующий кабель, выключенный STP, кривой патч).</p>
{% if rows %}
<div class="scroll"><table><thead><tr><th>Свич</th><th>MAC / Клиент</th><th>Портов</th><th>Перемещений</th><th>Порты</th><th>Первый раз</th><th>Последний</th></tr></thead><tbody>
{% for r in rows %}
<tr>
<td><a href="{{ url_for('edit', sid=r.switch_id) }}">{{ r.sw_name }}</a><div class="sub mono">{{ r.sw_ip }}</div></td>
<td class="mono">{{ r.mac }}{% if r.client_ip or r.client_name or r.client_comment %}<div class="sub"><b>{{ r.client_ip or '' }}</b>{% if r.client_name %} {{ r.client_name }}{% endif %}{% if r.client_comment %} <small class="muted">{{ r.client_comment }}</small>{% endif %}</div>{% endif %}</td>
<td><b>{{ r.ports_cnt }}</b></td>
<td><b>{{ r.moves }}</b></td>
<td class="mono">{{ r.ifxs }}</td>
<td class="mono">{{ r.first_ts }}</td>
<td class="mono">{{ r.last_ts }}</td>
</tr>
{% endfor %}</tbody></table></div>
<small>Тревоги в Telegram приходят при ≥ {{ jumps }} перемещений за окно, не чаще раза в 6 часов на свич.</small>
{% else %}
<div class="empty">Петель за последние {{ window_min }} минут не обнаружено.</div>
{% endif %}
</div>
{% endblock %}""",

"clients.html": r"""{% extends "base.html" %}{% block body %}
<div class="clients-head">
<div><div class="eyebrow">Адресная книга сети</div><div class="clients-title"><h1>Устройства</h1><span class="clients-total">{{ total }}</span></div>
<p>MAC-адреса, IP, имена и комментарии клиентов. Данные MikroTik можно дополнять вручную.</p></div>
<div class="clients-actions">
<a class="btn" href="#import" data-client-panel="import">{{ icon('upload') }} Импорт CSV</a>
<a class="btn primary" href="#addform" data-client-panel="addform">{{ icon('plus') }} Добавить устройство</a>
</div></div>
<div class="client-metrics" role="group" aria-label="Фильтр устройств">
<button type="button" class="client-metric on" data-client-filter="all" aria-pressed="true"><span><b>Всего</b><small>вся адресная книга</small></span><strong>{{ stats.all }}</strong></button>
<button type="button" class="client-metric" data-client-filter="with_ip" aria-pressed="false"><span><b>С IP-адресом</b><small>можно искать по IP</small></span><strong>{{ stats.with_ip }}</strong></button>
<button type="button" class="client-metric" data-client-filter="named" aria-pressed="false"><span><b>С именем</b><small>заполнено название</small></span><strong>{{ stats.named }}</strong></button>
<button type="button" class="client-metric" data-client-filter="unnamed" aria-pressed="false"><span><b>Без имени</b><small>требуют описания</small></span><strong>{{ stats.unnamed }}</strong></button>
</div>
<section class="clients-directory" aria-labelledby="clients-list-title">
<div class="clients-list-head"><div><h2 id="clients-list-title">Каталог устройств</h2><span class="muted" id="clients-visible"></span></div>
<span class="update-state" id="client-feedback" role="status" aria-live="polite">Нажмите на заголовок столбца для сортировки</span></div>
<div class="client-controls">
<label class="search-box" for="cq">{{ icon('search') }}<input type="search" id="cq" placeholder="Имя, MAC, IP, производитель или комментарий" autocomplete="off"></label>
<button type="button" class="btn" id="clients-reset" hidden>Сбросить</button>
</div>
<div class="card tablecard clients-card" id="clients-card"><div class="scroll"><table id="ctab" class="clients-table">
<thead><tr>
<th class="cs" data-client-sort="name" tabindex="0" scope="col" aria-sort="ascending">Устройство<span class="arr"></span></th>
<th class="cs" data-client-sort="mac" tabindex="0" scope="col" aria-sort="none">MAC-адрес<span class="arr"></span></th>
<th class="cs" data-client-sort="vendor" tabindex="0" scope="col" aria-sort="none">Производитель<span class="arr"></span></th>
<th class="cs" data-client-sort="ip" tabindex="0" scope="col" aria-sort="none">IP-адрес<span class="arr"></span></th>
<th class="cs" data-client-sort="updated" tabindex="0" scope="col" aria-sort="none">Обновлено<span class="arr"></span></th>
<th scope="col"><span class="sr-only">Действия</span></th></tr></thead>
<tbody id="clients-body">
{% for c in clients %}{% set vendor = oui_lookup(c.mac) %}
<tr class="client-row" data-name="{{ c.name or '' }}" data-mac="{{ c.mac }}" data-ip="{{ c.ip or '' }}" data-vendor="{{ vendor or '' }}" data-updated="{{ c.updated or '' }}"
 data-search="{{ c.mac }} {{ c.ip or '' }} {{ c.name or '' }} {{ c.comment or '' }} {{ vendor or '' }} {{ c.iface or '' }} {{ c.mt_port or '' }}">
<td class="client-identity"><div class="client-primary">{{ c.name or 'Без имени' }}</div>
{% if c.comment %}<div class="client-comment">{{ c.comment }}</div>{% endif %}
{% if c.iface or c.mt_port %}<div class="client-source">MikroTik{% if c.iface %} · {{ c.iface }}{% endif %}{% if c.mt_port %} · порт {{ c.mt_port }}{% endif %}</div>{% endif %}</td>
<td class="client-mac mono" data-label="MAC">{{ c.mac }}</td>
<td class="client-vendor" data-label="Производитель">{{ vendor or '—' }}</td>
<td class="client-ip mono" data-label="IP">{{ c.ip or '—' }}</td>
<td class="client-updated" data-label="Обновлено"><span class="mono">{{ c.updated or '—' }}</span></td>
<td class="client-actions"><div class="acts">
<a class="ib" href="{{ url_for('search', q=c.mac) }}" title="Найти на свичах: {{ c.mac }}" aria-label="Найти {{ c.mac }} на свичах">{{ icon('search') }}</a>
<button type="button" class="ib" data-copy-mac="{{ c.mac }}" title="Копировать MAC: {{ c.mac }}" aria-label="Копировать MAC {{ c.mac }}">{{ icon('copy') }}</button>
<button type="button" class="ib" data-edit-client data-mac="{{ c.mac }}" data-ip="{{ c.ip or '' }}" data-name="{{ c.name or '' }}" data-comment="{{ c.comment or '' }}" title="Изменить: {{ c.name or c.mac }}" aria-label="Изменить устройство {{ c.name or c.mac }}">{{ icon('edit') }}</button>
<form method="post" action="{{ url_for('clients_delete', mac=c.mac) }}" onsubmit="return confirm('Удалить {{ c.mac }}?')">
<button type="submit" class="ib danger" title="Удалить: {{ c.mac }}" aria-label="Удалить устройство {{ c.mac }}">{{ icon('trash') }}</button>
</form>
</div></td></tr>
{% endfor %}
{% if not clients %}<tr data-clients-empty><td colspan="6" class="empty">{{ icon('list','empty-icon') }}<h3>Устройств пока нет</h3><p>Добавьте запись вручную, импортируйте CSV или включите интеграцию MikroTik.</p><a class="btn primary" href="#addform" data-client-panel="addform">Добавить устройство</a></td></tr>{% endif %}
<tr id="clients-no-results" hidden><td colspan="6" class="empty">{{ icon('search','empty-icon') }}<h3>Ничего не найдено</h3><p>Измените запрос или сбросьте выбранный фильтр.</p><button type="button" class="btn" data-client-reset>Сбросить фильтры</button></td></tr>
</tbody></table></div></div>
</section>

<div class="card client-edit-panel" id="editform" hidden role="region" aria-labelledby="edit-client-title">
<h3 class="h" id="edit-client-title">{{ icon('edit') }} Изменить <span class="mono" id="edit-client-mac"></span></h3>
<form method="post" id="client-edit-form" data-action-template="{{ url_for('clients_edit', mac='PLACEHOLDER') }}">
<div class="row2"><div><label for="edit-ip">IP</label><input id="edit-ip" name="ip" placeholder="192.168.1.50"></div>
<div><label for="edit-name">Имя</label><input id="edit-name" name="name" placeholder="printer-3floor"></div></div>
<label for="edit-comment">Комментарий</label><input id="edit-comment" name="comment" placeholder="HP LaserJet Pro">
<div class="client-form-actions"><button class="primary">{{ icon('save') }} Сохранить изменения</button><button type="button" class="btn" id="client-edit-cancel">Отмена</button></div>
</form></div>

<details class="card client-form-panel" id="addform" {% if not clients %}open{% endif %}><summary>{{ icon('plus') }} <span>Добавить устройство вручную</span></summary>
<form method="post" action="{{ url_for('clients_add') }}">
<div class="row2"><div><label for="add-mac">MAC *</label><input id="add-mac" name="mac" placeholder="AA:BB:CC:DD:EE:FF" autocomplete="off" required></div>
<div><label for="add-ip">IP</label><input id="add-ip" name="ip" placeholder="192.168.1.50" autocomplete="off"></div></div>
<div class="row2"><div><label for="add-name">Имя</label><input id="add-name" name="name" placeholder="printer-3floor" autocomplete="off"></div>
<div><label for="add-comment">Комментарий</label><input id="add-comment" name="comment" placeholder="HP LaserJet Pro" autocomplete="off"></div></div>
<div class="client-form-actions"><button class="primary">{{ icon('save') }} Сохранить устройство</button></div>
</form></details>

<details class="card client-form-panel" id="import"><summary>{{ icon('upload') }} <span>Импорт устройств из CSV</span></summary>
<form method="post" action="{{ url_for('clients_import') }}" enctype="multipart/form-data">
<label for="client-csv">CSV-файл</label><input id="client-csv" type="file" name="file" accept=".csv,.txt,text/csv,text/plain" required>
<p><small>Формат: <code>MAC,IP,Имя,Комментарий</code>. Заголовок пропускается. Разделитель — запятая, точка с запятой или табуляция.<br>
MAC в любом формате: <code>AA:BB:CC:DD:EE:FF</code>, <code>aabbccddeeff</code>, <code>AA-BB-CC-DD-EE-FF</code>. Пустые поля не перезаписывают существующие.</small></p>
<div class="client-form-actions"><button class="primary">{{ icon('upload') }} Загрузить CSV</button></div>
</form></details>

<script>
(function(){
var body=document.getElementById('clients-body'),rows=Array.from(body.querySelectorAll('tr.client-row'));
var headers=Array.from(document.querySelectorAll('[data-client-sort]'));
var filters=Array.from(document.querySelectorAll('[data-client-filter]'));
var search=document.getElementById('cq'),reset=document.getElementById('clients-reset');
var feedback=document.getElementById('client-feedback'),coll=new Intl.Collator('ru',{numeric:true,sensitivity:'base'});
var state={q:'',filter:'all',sort:'name',dir:1},editOrigin=null;
try{var saved=JSON.parse(localStorage.getItem('sm_clients_sort')||'null');if(saved&&headers.some(function(h){return h.getAttribute('data-client-sort')===saved.k;})){state.sort=saved.k;state.dir=saved.d===-1?-1:1;}}catch(e){}
function ipKey(ip){var m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);if(!m)return null;return ((Number(m[1])*256+Number(m[2]))*256+Number(m[3]))*256+Number(m[4]);}
function compare(a,b){var k=state.sort,x=a.getAttribute('data-'+k)||'',y=b.getAttribute('data-'+k)||'';if(k==='ip'){var xi=ipKey(x),yi=ipKey(y);if(xi!==null&&yi!==null)return xi-yi;if(xi!==null)return -1;if(yi!==null)return 1;}
if(k==='name'&&!x&&!y)return coll.compare(a.getAttribute('data-mac'),b.getAttribute('data-mac'));if(k==='name'&&!x)return 1;if(k==='name'&&!y)return -1;return coll.compare(x,y);}
function matches(row){var f=state.filter;if(f==='with_ip'&&!row.getAttribute('data-ip'))return false;if(f==='named'&&!row.getAttribute('data-name'))return false;if(f==='unnamed'&&row.getAttribute('data-name'))return false;
var q=state.q.toLowerCase();if(!q)return true;if((row.getAttribute('data-search')||'').toLowerCase().indexOf(q)>=0)return true;var compact=q.replace(/[^a-z0-9]/g,'');return compact.length>=2&&(row.getAttribute('data-mac')||'').toLowerCase().replace(/[^a-z0-9]/g,'').indexOf(compact)>=0;}
function render(){var visible=0;rows.forEach(function(row){var show=matches(row);row.hidden=!show;if(show)visible++;});
rows.sort(function(a,b){return compare(a,b)*state.dir||coll.compare(a.getAttribute('data-mac'),b.getAttribute('data-mac'));}).forEach(function(row){body.appendChild(row);});
document.getElementById('clients-visible').textContent='Показано '+visible+' из '+rows.length;reset.hidden=state.filter==='all'&&!state.q;
filters.forEach(function(btn){var on=btn.getAttribute('data-client-filter')===state.filter;btn.classList.toggle('on',on);btn.setAttribute('aria-pressed',on?'true':'false');});
headers.forEach(function(th){var on=th.getAttribute('data-client-sort')===state.sort;th.setAttribute('aria-sort',on?(state.dir>0?'ascending':'descending'):'none');th.querySelector('.arr').textContent=on?(state.dir>0?'▲':'▼'):'';});
var initial=document.querySelector('[data-clients-empty]'),noResults=document.getElementById('clients-no-results');if(initial)initial.hidden=!(rows.length===0&&state.filter==='all'&&!state.q);noResults.hidden=visible!==0||(rows.length===0&&state.filter==='all'&&!state.q);}
function clearFilters(){state.q='';state.filter='all';search.value='';render();search.focus();}
function sortBy(th){var key=th.getAttribute('data-client-sort');if(state.sort===key)state.dir=-state.dir;else{state.sort=key;state.dir=1;}try{localStorage.setItem('sm_clients_sort',JSON.stringify({k:state.sort,d:state.dir}));}catch(e){}render();}
function openPanel(id){var panel=document.getElementById(id);if(!panel)return;if(panel.tagName==='DETAILS')panel.open=true;panel.scrollIntoView({block:'start'});var field=panel.querySelector('input');if(field)field.focus({preventScroll:true});}
document.querySelectorAll('[data-client-panel]').forEach(function(a){a.addEventListener('click',function(e){e.preventDefault();openPanel(a.getAttribute('data-client-panel'));});});
filters.forEach(function(btn){btn.addEventListener('click',function(){var f=btn.getAttribute('data-client-filter');state.filter=state.filter===f?'all':f;render();});});
headers.forEach(function(th){th.addEventListener('click',function(){sortBy(th);});th.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();sortBy(th);}});});
search.addEventListener('input',function(){state.q=this.value.trim();render();});reset.addEventListener('click',clearFilters);
body.addEventListener('click',function(e){if(e.target.closest('[data-client-reset]')){clearFilters();return;}var copy=e.target.closest('[data-copy-mac]');if(copy){copyText(copy.getAttribute('data-copy-mac'));return;}var edit=e.target.closest('[data-edit-client]');if(edit)openEdit(edit);});
function announce(text){feedback.textContent=text;}
function copyText(mac){var done=navigator.clipboard&&window.isSecureContext?navigator.clipboard.writeText(mac):new Promise(function(resolve,reject){var area=document.createElement('textarea');area.value=mac;area.setAttribute('readonly','');area.style.position='fixed';area.style.opacity='0';document.body.appendChild(area);area.select();var ok=document.execCommand('copy');area.remove();if(ok)resolve();else reject(new Error('copy'));});Promise.resolve(done).then(function(){announce('MAC '+mac+' скопирован');}).catch(function(){announce('Не удалось скопировать MAC. Выделите его в строке устройства.');});}
var editPanel=document.getElementById('editform'),editForm=document.getElementById('client-edit-form');
function openEdit(btn){editOrigin=btn;editForm.action=editForm.getAttribute('data-action-template').replace('PLACEHOLDER',encodeURIComponent(btn.getAttribute('data-mac')));document.getElementById('edit-client-mac').textContent=btn.getAttribute('data-mac');
document.getElementById('edit-ip').value=btn.getAttribute('data-ip')||'';document.getElementById('edit-name').value=btn.getAttribute('data-name')||'';document.getElementById('edit-comment').value=btn.getAttribute('data-comment')||'';editPanel.hidden=false;editPanel.scrollIntoView({block:'start'});document.getElementById('edit-ip').focus({preventScroll:true});announce('Редактирование '+btn.getAttribute('data-mac'));}
function closeEdit(){editPanel.hidden=true;if(editOrigin)editOrigin.focus();}
document.getElementById('client-edit-cancel').addEventListener('click',closeEdit);
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!editPanel.hidden){e.preventDefault();closeEdit();}});
if(location.hash==='#import'||location.hash==='#addform')openPanel(location.hash.slice(1));
render();
})();
</script>
{% endblock %}""",

"edit.html": r"""{% extends "base.html" %}{% block body %}
<div class="card narrow"><h3>Редактирование свича</h3>
<form method="post">
<label>Название</label><input name="name" value="{{ sw.name }}" required>
<label>IP-адрес или имя хоста</label><input name="ip" value="{{ sw.ip }}" required>
<label>Тип проверки</label>
<select name="check_type" id="ct" onchange="upd()">
<option value="ping" {% if sw.check_type == 'ping' or not sw.check_type %}selected{% endif %}>Ping (ICMP)</option>
<option value="tcp" {% if sw.check_type == 'tcp' %}selected{% endif %}>TCP-порт</option>
<option value="snmp" {% if sw.check_type == 'snmp' %}selected{% endif %}>SNMP (доступность, перезагрузка, состояние портов)</option></select>
<div id="pw"><label id="pl">Порт</label><input type="number" name="port" min="1" max="65535" value="{{ sw.port or '' }}"></div>
<div id="sn"><div class="row2"><div><label>SNMP community</label><input name="snmp_community" value="{{ sw.snmp_community or 'public' }}"></div>
<div><label>Версия SNMP</label><select name="snmp_version">
<option value="1" {% if sw.snmp_version != 0 %}selected{% endif %}>v2c</option>
<option value="0" {% if sw.snmp_version == 0 %}selected{% endif %}>v1</option></select></div></div>
<small>На свиче должен быть включён SNMP и разрешён доступ с адреса этого сервера. Порты для контроля выбираются кнопкой «Порты» в таблице.</small>
<label>Порт MikroTik, куда включён свич <span class="muted">(необязательно)</span></label>
<input name="mt_uplink" list="mtports" value="{{ sw.mt_uplink or '' }}" placeholder="например ether3">
<datalist id="mtports">{% for p in mt_ports %}<option value="{{ p.port }}" label="{{ p.port }} — устройств: {{ p.count }}{% if p.sample %} ({{ p.sample }}){% endif %}">{% endfor %}</datalist>
<small>Нужно для свичей, которые не отдают таблицу MAC по SNMP (например D-Link DGS-1100): программа покажет клиентов, которых MikroTik видит на этом порту. Если оставить пустым, порт ищется автоматически.</small></div>
<div class="row2"><div>
<label>Родительский свич <span class="muted">(зависимости)</span></label>
<select name="parent_id"><option value="">— нет (корень) —</option>
{% for c in parent_candidates %}<option value="{{ c.id }}" {% if parent_id == c.id %}selected{% endif %}>{{ c.name }} ({{ c.ip }})</option>{% endfor %}</select>
<small>Если родитель упал, тревоги о падении этого свича подавляются (в журнал пишутся с пометкой «родитель недоступен»).</small>
</div><div>
<label>Задержка последнего ping</label>
<input type="text" value="{{ sw.last_latency_ms or 0 }} мс" disabled>
<small>См. график ниже за 30 дней.</small>
</div></div>
<label class="chk"><input type="checkbox" name="enabled" {% if sw.enabled %}checked{% endif %}> Мониторинг включён</label>
<small>Если изменить адрес, тип проверки, родителя или включение, статус сбросится и будет определён заново.</small><br><br>
<button class="primary">Сохранить</button> <a class="btn" href="{{ url_for('index') }}">Отмена</a></form></div>

<div class="card"><h3 class="h">{{ icon('gauge') }}Доступность и задержка за 30 дней</h3>
{% if uptime_pct is not none %}
<p style="margin-top:0">Доступность: <b>{{ uptime_pct }}%</b> за {{ total_pts }} замеров. Средняя задержка: <b>{{ avg_lat }} мс</b>.</p>
<div id="ugraph" style="overflow:auto"></div>
<small>Зелёный = доступен, красный = упал. Высота линии задержки (масштаб логарифмический по высоте до 200 мс).</small>
{% else %}
<p class="muted" style="margin-top:0">Истории пока нет — первые точки появятся через несколько циклов. Включите «Писать историю доступности» в настройках.</p>
{% endif %}</div>

<div class="card"><h3 class="h">{{ icon('bell') }}Режим обслуживания</h3>
{% if sw.maintenance_until %}
{% set is_active = sw.maintenance_until and sw.maintenance_until >= '' %}
<p>Активен до <b>{{ sw.maintenance_until }}</b>. Тревоги о падении и восстановлении этого свича подавляются (события в журнале остаются).</p>
<form method="post" action="{{ url_for('maintenance', sid=sw.id) }}?off=1" style="display:inline">
<button class="btn danger">Выключить обслуживание</button></form>
{% else %}
<p class="muted" style="margin-top:0">На время плановых работ: тревоги подавляются, чтобы не мешали.</p>
<form method="post" action="{{ url_for('maintenance', sid=sw.id) }}" style="display:inline">
<label>Часов:</label><input type="number" name="hours" value="2" min="1" max="168" style="width:80px;display:inline-block">
<button class="btn primary">Включить</button></form>
{% endif %}</div>

<script>
function upd(){var t=document.getElementById('ct').value;
document.getElementById('pw').style.display=(t=='ping')?'none':'block';
document.getElementById('pl').textContent=(t=='tcp')?'TCP-порт':'UDP-порт SNMP (пусто = 161)';
document.getElementById('sn').style.display=(t=='snmp')?'block':'none';}
upd();
{% if uptime_pts %}
(function(){
var pts=[{% for p in uptime_pts %}{ts:"{{p.ts}}",ok:{{p.ok}},lat:{{p.latency_ms or 0}}}{% if not loop.last %},{% endif %}{% endfor %}];
if(!pts.length)return;
var W=Math.min(900,Math.max(400,pts.length*3)),H=140,px=30,py=20;
var minT=Date.parse(pts[0].ts.replace(' ','T')),maxT=Date.parse(pts[pts.length-1].ts.replace(' ','T'));
var span=maxT-minT||1;
var maxLat=Math.max(10,...pts.map(function(p){return p.lat;}));
maxLat=Math.min(maxLat,200);
var xOf=function(t){return px+(t-minT)/span*(W-px-10);};
var yOf=function(lat){return H-py-Math.min(lat,maxLat)/maxLat*(H-py-15);};
var svg='<svg width="'+W+'" height="'+H+'" style="font:11px monospace">';
svg+='<rect x="'+px+'" y="0" width="'+(W-px-10)+'" height="'+(H-py)+'" fill="none" stroke="#cbd5e1"/>';
for(var i=0;i<pts.length;i++){var x=xOf(Date.parse(pts[i].ts.replace(' ','T')));
var col=pts[i].ok?'#22c55e':'#ef4444';
svg+='<rect x="'+x.toFixed(1)+'" y="'+(H-py-2)+'" width="2" height="2" fill="'+col+'"/>';
if(pts[i].lat>0&&pts[i].ok)svg+='<circle cx="'+x.toFixed(1)+'" cy="'+yOf(pts[i].lat).toFixed(1)+'" r="1.5" fill="#3b82f6"/>';
}
svg+='<text x="'+px+'" y="12" fill="#94a3b8">'+pts[0].ts.slice(5,16)+'</text>';
svg+='<text x="'+(W-10)+'" y="12" fill="#94a3b8" text-anchor="end">'+pts[pts.length-1].ts.slice(5,16)+'</text>';
svg+='<text x="2" y="'+(H-py)+'" fill="#94a3b8">0</text>';
svg+='<text x="2" y="14" fill="#94a3b8">'+maxLat+'</text>';
svg+='</svg>';
document.getElementById('ugraph').innerHTML=svg;
})();
{% endif %}
</script>
{% endblock %}""",

"ports.html": r"""{% extends "base.html" %}{% block body %}
<div class="card ports-card"><h3>Порты: {{ sw.name }} <span class="muted mono">({{ sw.ip }})</span></h3>
<p><small class="muted">Своя подпись сохраняется в Switch Monitor и не зависит от таблицы MAC. Она заменяет описание SNMP в интерфейсе и уведомлениях; пустое поле удаляет подпись. Сохраняются подписи и контролируемые порты общей кнопкой внизу.</small></p>
{% if err %}<p class="dn">Не удалось получить список интерфейсов: {{ err }}</p>{% endif %}
<form method="post">
<p><button type="button" class="btn" onclick="sel(function(c){return true})">Отметить все</button>
<button type="button" class="btn" onclick="sel(function(c){return c.dataset.up==='1'})">Только поднятые (up)</button>
<button type="button" class="btn" onclick="sel(function(c){return false})">Снять все</button></p>
<div class="toolbar2"><input id="pq" placeholder="Поиск: MAC, IP, имя клиента, порт…" onkeydown="if(event.key==='Enter')return false" oninput="filt(this.value)">
<button type="button" class="btn" id="macbtn" onclick="loadMacs(true)">{{ icon('refresh') }} Обновить MAC</button>
<button type="button" class="btn" onclick="diag()">{{ icon('activity') }} Диагностика</button>
<span class="muted" id="mtinfo"></span></div>
<div id="diag"></div>
<div class="scroll"><table id="ptab"><thead><tr><th>Следить</th><th>№ (ifIndex)</th><th>Интерфейс</th><th>Своя подпись</th><th>Сейчас</th><th>Трафик / ошибки</th><th>Клиенты: MAC · IP · имя</th></tr></thead><tbody>
<tr id="behindrow" class="hid"><td></td><td class="mono">—</td><td><b>Весь свич</b><div class="muted"><small>данные MikroTik</small></div></td><td></td><td></td><td></td><td class="cl" data-if="0"><span class="muted">…</span></td></tr>
{% for idx, r in rows %}<tr>
<td><input type="checkbox" name="p" value="{{ idx }}" data-up="{{ 1 if r.status == 1 else 0 }}" {% if idx in watched %}checked{% endif %}></td>
<td class="mono">{{ idx }}</td><td><b class="port-title">{{ labels.get(idx) or r.descr }}</b>{% if labels.get(idx) %}<div class="muted"><small>SNMP: {{ r.descr }}</small></div>{% endif %}</td>
<td><input type="text" name="label_{{ idx }}" value="{{ labels.get(idx, '') }}" maxlength="{{ label_max }}" placeholder="Например, кабинет 12" aria-label="Подпись порта {{ idx }}" style="min-width:180px"></td>
<td>{% if r.status == 1 %}<span class="pill up">{{ icon('check-circle') }}up</span>{% else %}<span class="pill down">{{ icon('x-circle') }}down</span>{% endif %}</td>
<td class="ct" data-if="{{ idx }}"><span class="muted">—</span></td>
<td class="cl" data-if="{{ idx }}"><span class="muted">…</span></td></tr>
{% else %}<tr><td colspan="7" class="empty">Интерфейсы не получены</td></tr>{% endfor %}</tbody></table></div>
<p><small>Отметьте порты (аплинки, важные устройства): при их падении или подъёме придёт уведомление в Telegram. Не больше 64. Подпись может быть задана даже при пустой MAC-таблице.</small></p>
<button class="primary">Сохранить</button> <a class="btn" href="{{ url_for('index') }}">Отмена</a></form></div>
<script>function sel(f){document.querySelectorAll('input[name=p]').forEach(function(c){c.checked=f(c);});}
var MURL='{{ url_for("ports_macs", sid=sw.id) }}';
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function cli(c){var n=c.comment||c.name;
return '<div class="cli"><span class="mono">'+esc(c.mac)+'</span>'+(c.ip?' <b>'+esc(c.ip)+'</b>':'')+(n?' <span>'+esc(n)+'</span>':'')+(c.name&&c.comment?' <small class="muted">('+esc(c.name)+')</small>':'')+(c.vlan?' <small class="muted">VLAN '+c.vlan+'</small>':'')+'</div>';}
function fdt(t){return t?t.slice(8,10)+'.'+t.slice(5,7)+' '+t.slice(11,16):'';}
function pd(i){var td=document.querySelector('td.cl[data-if="'+i+'"]'),t=td&&td.parentNode.cells[2].querySelector('.port-title');return t?t.textContent.trim():'#'+i;}
function wcli(c){var n=c.comment||c.name;
return '<div class="cli off"><span class="mono">'+esc(c.mac)+'</span>'+(c.ip?' <b>'+esc(c.ip)+'</b>':'')+(n?' <span>'+esc(n)+'</span>':'')+' <small>· '+fdt(c.first)+' → '+fdt(c.last)+(c.moved_to?' · <span class="mv">сейчас на порту '+esc(pd(c.moved_to))+'</span>':'')+'</small></div>';}
function diag(){var box=document.getElementById('diag');box.innerHTML='<p class="muted">проверяю свич…</p>';
fetch(MURL.replace('/macs','/diag'),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
var h='<div class="card diagc"><b>Диагностика SNMP</b><table><tbody>';
d.probes.forEach(function(p){h+='<tr><td class="'+(p.st==='ok'?'dg-ok':p.st==='err'?'dg-er':'muted')+'">'+(p.st==='ok'?'✓':p.st==='err'?'✕':'–')+'</td><td>'+esc(p.name)+'<div class="mono muted">'+esc(p.oid)+'</div></td><td>'+esc(p.detail)+'</td></tr>';});
h+='</tbody></table><p>'+esc(d.verdict)+'</p><button type="button" class="btn" onclick="document.getElementById(\'diag\').innerHTML=\'\'">Закрыть</button></div>';
box.innerHTML=h;}).catch(function(){box.innerHTML='<p class="dn">не удалось выполнить диагностику</p>';});}
function setUp(p){fetch(MURL.replace('/macs','/uplink'),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'mt_uplink='+encodeURIComponent(p)}).then(function(){location.reload();});}
function filt(v){v=v.toLowerCase();document.querySelectorAll('#ptab tbody tr').forEach(function(tr){tr.style.display=(!v||tr.textContent.toLowerCase().indexOf(v)>-1)?'':'none';});}
function loadMacs(force){var info=document.getElementById('mtinfo'),btn=document.getElementById('macbtn');
btn.disabled=true;info.textContent='читаю таблицу MAC со свича…';
fetch(MURL+(force?'?refresh=1':''),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
btn.disabled=false;
if(!d.ok){info.innerHTML='<span class="dn">'+esc(d.err||'ошибка')+'</span>'+(d.hint?' <small class="muted">'+esc(d.hint)+'</small>':'')+' <a href="#" onclick="diag();return false">Диагностика</a>';
if(d.mt_ports&&d.mt_ports.length){var u=MURL.replace('/macs','/uplink'),b='<div class="upl"><div class="muted">Выберите порт MikroTik, в который включён этот свич (клиентов на порту / примеры):</div>';
d.mt_ports.forEach(function(p){b+='<button type="button" class="btn" style="margin:4px 6px 0 0" data-p="'+esc(p.port)+'" title="'+esc(p.sample)+'" onclick="setUp(this.dataset.p)">'+esc(p.port)+' · '+p.count+(p.sample?' <small class="muted">'+esc(p.sample)+'</small>':'')+'</button>';});
info.innerHTML+=b+'</div>';}
document.querySelectorAll('td.cl').forEach(function(td){td.innerHTML='<span class="muted">—</span>';});return;}
if(d.mode==='mikrotik')document.getElementById('behindrow').classList.remove('hid');
document.querySelectorAll('td.cl').forEach(function(td){var k=td.dataset['if'],l=d.ports[k]||[],w=(d.was||{})[k]||[];
var cb=td.parentNode.querySelector('input[name=p]'),down=cb&&cb.dataset.up==='0';
var h=l.length>6?'<details><summary>'+l.length+' устройств'+(l.length>=20?' (похоже на аплинк)':'')+'</summary>'+l.map(cli).join('')+'</details>':l.map(cli).join('');
if(!l.length&&!w.length)h='<span class="muted">—</span>';
else if(!l.length)h='<div class="muted">сейчас никого</div>';
if(w.length)h+='<details class="wasd"'+(down||!l.length?' open':'')+'><summary>были подключены ('+w.length+')</summary>'+w.map(wcli).join('')+'</details>';
td.innerHTML=h;});
var t='MAC найдено: '+d.total+(d.partial?' (список обрезан)':'')+(d.history?'':' · история выключена (Настройки)');
if(d.mt==='ok')t+=' · MikroTik: '+esc(d.mt_last);
else if(d.mt==='error')t+=' · <span class="dn">MikroTik: '+esc(d.mt_err)+'</span>';
else t+=' · MikroTik не подключён (Настройки) — тогда видны только MAC';
if(d.note)t+=' · <span class="mv">'+esc(d.note)+'</span>';info.innerHTML=t;}).catch(function(){btn.disabled=false;info.innerHTML='<span class="dn">нет связи с сервером</span>';});}
function fmtRate(bps){if(!bps||bps<0)return '0';var u=[[1e9,'Г'],[1e6,'М'],[1e3,'К']];for(var i=0;i<u.length;i++){if(bps>=u[i][0])return (bps/u[i][0]).toFixed(1)+' '+u[i][1]+'бит/с';}return Math.round(bps)+' бит/с';}
function loadCounters(){var cells=document.querySelectorAll('td.ct[data-if]');if(!cells.length)return;
fetch(MURL.replace('/macs','/counters'),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(!d.ok){cells.forEach(function(td){td.innerHTML='<span class="muted">'+esc(d.err||'')+'</span>';});return;}
cells.forEach(function(td){var k=td.dataset['if'],p=d.ports[k];if(!p){td.innerHTML='<span class="muted">—</span>';return;}
var h='<div class="mono"><small><b>'+fmtRate(p.in_bps)+'</b> ↓ / <b>'+fmtRate(p.out_bps)+'</b> ↑</small>';
if(p.d_in_err+p.d_out_err+p.d_in_disc+p.d_out_disc>0){h+=' <span class="chip">ошибки +'+(p.d_in_err+p.d_out_err+p.d_in_disc+p.d_out_disc)+'</span>';}
if(p.speed){var pct=Math.max(p.in_bps,p.out_bps)*100/p.speed;if(pct>=50)h+=' <span class="chip">'+Math.round(pct)+'%</span>';}
h+='</div>';td.innerHTML=h;});}).catch(function(){cells.forEach(function(td){td.innerHTML='<span class="muted">—</span>';});});}
loadMacs(false);
loadCounters();</script>
{% endblock %}""",
}

app.jinja_loader = DictLoader(TEMPLATES)

# ───────────────────────── Иконки ─────────────────────────
ICONS = {
    "switch": '<rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 11v2M10 11v2M14 11v2M18 11v2"/>',
    "scroll": '<path d="M8 21h12a2 2 0 002-2v-2H10v2a2 2 0 11-4 0V5a2 2 0 10-4 0v3h4"/><path d="M19 17V5a2 2 0 00-2-2H4M15 8h-5M15 12h-5"/>',
    "sliders": '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
    "check-circle": '<circle cx="12" cy="12" r="10"/><path d="M9 12l2 2 4-4"/>',
    "x-circle": '<circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    "pause-circle": '<circle cx="12" cy="12" r="10"/><path d="M10 15V9M14 15V9"/>',
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "plug": '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 01-4 4h-4a4 4 0 01-4-4V8z"/>',
    "gauge": '<path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1117.32 0"/>',
    "refresh": '<path d="M21 12a9 9 0 11-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    "send": '<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/>',
    "download": '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
    "upload": '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
    "alert-triangle": '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0zM12 9v4M12 17h.01"/>',
    "arrow-down": '<path d="M12 5v14M19 12l-7 7-7-7"/>',
    "bell": '<path d="M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 01-3.46 0"/>',
    "repeat": '<path d="M17 1l4 4-4 4"/><path d="M3 11V9a4 4 0 014-4h14M7 23l-4-4 4-4"/><path d="M21 13v2a4 4 0 01-4 4H3"/>',
    "save": '<path d="M19 21H5a2 2 0 01-2-2V5a2 2 0 012-2h11l5 5v11a2 2 0 01-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
    "router": '<rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 18h.01M10 18h.01M15 10v4M17.84 7.17a4 4 0 00-5.66 0M20.66 4.34a8 8 0 00-11.31 0"/>',
    "list": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    "edit": '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/>',
    "copy": '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>',
    "trash": '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/>',
}
_SVG = ('<svg class="ic{c}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{p}</svg>')


def icon(name, cls=""):
    return Markup(_SVG.format(c=(" " + cls) if cls else "", p=ICONS[name]))


_EVENT_KINDS = (("🔴", "x-circle", "bad"), ("✅", "check-circle", "ok"), ("🔄", "refresh", "warn"),
                ("🔌", "plug", "warn"), ("⚠", "alert-triangle", "warn"),
                ("🆕", "plus", "info"), ("🔀", "repeat", "info"), ("♻️", "repeat", "warn"),
                ("📈", "activity", "info"))


def event_view(text):
    """(иконка, цвет, текст без ведущего эмодзи) — для журнала; в Telegram эмодзи остаются."""
    for emo, ic, cls in _EVENT_KINDS:
        if text.startswith(emo):
            return ic, cls, text[len(emo):].lstrip("\ufe0f").strip()
    return "info", "muted", text


_FAV = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><defs><linearGradient id='g' x1='0' y1='0' "
        "x2='1' y2='1'><stop offset='0' stop-color='#3b82f6'/><stop offset='1' stop-color='#1d4ed8'/></linearGradient>"
        "</defs><rect width='32' height='32' rx='8' fill='url(#g)'/><g transform='translate(4 4)' fill='none' "
        "stroke='white' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'>"
        "<rect x='2' y='7' width='20' height='10' rx='2'/><path d='M6 11v2M10 11v2M14 11v2M18 11v2'/></g></svg>")
app.jinja_env.globals.update(icon=icon, event_view=event_view,
                             oui_lookup=oui_lookup,
                             cluster_enabled=CLUSTER_ENABLED,
                             cluster_am_i_primary=cluster_am_i_primary,
                             favicon="data:image/svg+xml," + quote(_FAV))


_background_start_lock = threading.Lock()
_background_started = False


def start_background_threads():
    """Единая инициализация для `python app.py` и Gunicorn post_worker_init."""
    global _background_started
    with _background_start_lock:
        if _background_started:
            return
        init_db()
        _background_started = True
        am_p = cluster_am_i_primary()
        print(f"cluster: узел {CLUSTER_NODE_ID} — {'PRIMARY' if am_p else 'STANDBY/READ-ONLY'}; "
              f"режим={'local-sqlite-http-replica' if CLUSTER_ENABLED else 'single'}")
        if CLUSTER_ENABLED:
            if not CLUSTER_PEERS or not CLUSTER_SECRET:
                print("⚠ Кластер включён, но CLUSTER_PEERS или CLUSTER_SECRET не заданы")
            threading.Thread(target=cluster_loop, daemon=True).start()
        threading.Thread(target=monitor_loop, daemon=True).start()
        threading.Thread(target=clients_loop, daemon=True).start()
        threading.Thread(target=fdb_loop, daemon=True).start()
        threading.Thread(target=tg_bot_loop, daemon=True).start()
        threading.Thread(target=daily_report_loop, daemon=True).start()
        threading.Thread(target=trap_loop, daemon=True).start()
        threading.Thread(target=backup_loop, daemon=True).start()
        threading.Thread(target=update_loop, daemon=True).start()


if __name__ == "__main__":
    if WEB_PASS in ("admin", ""):
        print("⚠ ВНИМАНИЕ: пароль по умолчанию (admin). Задайте WEB_PASS или используйте install.sh.")
    start_background_threads()
    print(f"Switch Monitor: http://0.0.0.0:{PORT}  (логин {WEB_USER})")
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)
