"""SQLite-схема, подключения, настройки и общие операции с БД."""
from datetime import datetime
from datetime import timedelta
import sqlite3
from .config import DB_PATH, DEFAULTS, TS_FMT
from .snmp import traffic_rates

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


_TOPOLOGY_LINK_COLUMNS = ("id, a_switch_id, a_if_index, a_port, b_switch_id, b_if_index, b_port, source, "
                          "status, confidence, evidence, dedup_key, first_seen, last_seen, confirmed_by, confirmed_at")


def _migrate_topology_links_source(c):
    """Добавляет источник 'uplink' в CHECK таблицы topology_links у БД, созданных старыми версиями.
    SQLite не умеет менять CHECK через ALTER, поэтому таблица пересоздаётся одной транзакцией."""
    row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='topology_links'").fetchone()
    if not row or "'uplink'" in (row[0] or ""):
        return
    try:
        c.execute("BEGIN")
        c.execute("DROP TABLE IF EXISTS topology_links_new")
        c.execute("""
            CREATE TABLE topology_links_new(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                a_switch_id INTEGER NOT NULL,
                a_if_index INTEGER NOT NULL DEFAULT 0,
                a_port TEXT NOT NULL DEFAULT '',
                b_switch_id INTEGER NOT NULL,
                b_if_index INTEGER NOT NULL DEFAULT 0,
                b_port TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL CHECK(source IN ('manual','lldp','cdp','mac','uplink')),
                status TEXT NOT NULL DEFAULT 'candidate' CHECK(status IN ('candidate','confirmed')),
                confidence INTEGER NOT NULL DEFAULT 0,
                evidence TEXT NOT NULL DEFAULT '',
                dedup_key TEXT NOT NULL UNIQUE,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                confirmed_by TEXT NOT NULL DEFAULT '',
                confirmed_at TEXT,
                CHECK(a_switch_id < b_switch_id)
            )""")
        c.execute(f"INSERT INTO topology_links_new({_TOPOLOGY_LINK_COLUMNS}) "
                  f"SELECT {_TOPOLOGY_LINK_COLUMNS} FROM topology_links")
        c.execute("DROP TABLE topology_links")
        c.execute("ALTER TABLE topology_links_new RENAME TO topology_links")
        c.execute("CREATE INDEX IF NOT EXISTS topology_links_pair "
                  "ON topology_links(a_switch_id, b_switch_id, status)")
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK")
        raise


def init_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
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
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('admin','operator','viewer')),
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_login TEXT
    );
    CREATE TABLE IF NOT EXISTS sessions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_hash TEXT NOT NULL UNIQUE,
        user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        absolute_expires_at TEXT NOT NULL,
        ip TEXT,
        user_agent TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id, expires_at);
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS login_attempts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        ip TEXT NOT NULL,
        ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS login_attempts_lookup ON login_attempts(username, ip, ts);
    CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        user_id INTEGER,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        details TEXT,
        ip TEXT
    );
    CREATE INDEX IF NOT EXISTS audit_log_time ON audit_log(ts, id);
    CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(username, ts);
    CREATE TABLE IF NOT EXISTS backup_checks(
        backup_id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        name TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        ok INTEGER NOT NULL,
        error TEXT NOT NULL DEFAULT '',
        sha256 TEXT NOT NULL DEFAULT '',
        uncompressed_bytes INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS backup_checks_time ON backup_checks(checked_at);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, text TEXT
    );
    CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
    CREATE TABLE IF NOT EXISTS syslog_messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at TEXT NOT NULL,
        device_ts TEXT,
        source_ip TEXT NOT NULL,
        switch_id INTEGER,
        hostname TEXT,
        format TEXT NOT NULL CHECK(format IN ('rfc3164','rfc5424')),
        facility INTEGER NOT NULL CHECK(facility BETWEEN 0 AND 23),
        severity INTEGER NOT NULL CHECK(severity BETWEEN 0 AND 7),
        app_name TEXT,
        procid TEXT,
        msgid TEXT,
        structured_data TEXT,
        message TEXT NOT NULL,
        raw TEXT NOT NULL,
        protocol TEXT NOT NULL CHECK(protocol IN ('udp','tcp')),
        truncated INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS syslog_received ON syslog_messages(received_at, id);
    CREATE INDEX IF NOT EXISTS syslog_switch ON syslog_messages(switch_id, received_at, id);
    CREATE INDEX IF NOT EXISTS syslog_severity ON syslog_messages(severity, received_at, id);
    CREATE INDEX IF NOT EXISTS syslog_source ON syslog_messages(source_ip, received_at, id);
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
        in_packets INTEGER, out_packets INTEGER,
        speed_bps INTEGER,
        in_octets_bits INTEGER NOT NULL DEFAULT 32,
        out_octets_bits INTEGER NOT NULL DEFAULT 32,
        PRIMARY KEY(switch_id, if_index, ts)
    );
    CREATE INDEX IF NOT EXISTS port_counters_sw ON port_counters(switch_id, if_index, ts);
    CREATE TABLE IF NOT EXISTS port_diag(
        switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL, ts TEXT NOT NULL,
        in_mcast INTEGER, in_bcast INTEGER, in_unknown INTEGER,
        PRIMARY KEY(switch_id, if_index, ts)
    );
    CREATE TABLE IF NOT EXISTS port_hourly(
        switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL, hour TEXT NOT NULL,
        samples INTEGER NOT NULL DEFAULT 0,
        in_bps_sum REAL NOT NULL DEFAULT 0, out_bps_sum REAL NOT NULL DEFAULT 0,
        in_bps_max REAL NOT NULL DEFAULT 0, out_bps_max REAL NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0, discards INTEGER NOT NULL DEFAULT 0,
        speed_bps INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(switch_id, if_index, hour)
    );
    CREATE INDEX IF NOT EXISTS port_hourly_time ON port_hourly(hour, switch_id, if_index);
    CREATE TABLE IF NOT EXISTS port_link_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL, ts TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('up', 'down')),
        speed_bps INTEGER NOT NULL DEFAULT 0,
        event TEXT NOT NULL CHECK(event IN ('initial', 'link', 'speed')),
        descr TEXT
    );
    CREATE INDEX IF NOT EXISTS port_link_history_port ON port_link_history(switch_id, if_index, ts);
    CREATE INDEX IF NOT EXISTS port_link_history_time ON port_link_history(ts);
    CREATE TABLE IF NOT EXISTS port_counter_state(
        switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
        error_streak INTEGER NOT NULL DEFAULT 0,
        discard_streak INTEGER NOT NULL DEFAULT 0,
        combined_streak INTEGER NOT NULL DEFAULT 0,
        error_notified INTEGER NOT NULL DEFAULT 0,
        discard_notified INTEGER NOT NULL DEFAULT 0,
        combined_notified INTEGER NOT NULL DEFAULT 0,
        updated TEXT,
        PRIMARY KEY(switch_id, if_index)
    );
    CREATE TABLE IF NOT EXISTS port_incidents(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER NOT NULL, switch_name TEXT NOT NULL, switch_ip TEXT NOT NULL,
        if_index INTEGER NOT NULL, port_descr TEXT NOT NULL, port_label TEXT,
        kind TEXT NOT NULL CHECK(kind IN ('port_errors', 'port_discards', 'port_combined')),
        status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'acknowledged', 'resolved')),
        opened_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_seen TEXT NOT NULL,
        resolved_at TEXT, resolve_reason TEXT,
        acknowledged_at TEXT, acknowledged_by TEXT,
        recurrence INTEGER NOT NULL DEFAULT 1,
        bad_cycles INTEGER NOT NULL DEFAULT 0,
        last_errors INTEGER NOT NULL DEFAULT 0,
        last_discards INTEGER NOT NULL DEFAULT 0,
        last_load_pct REAL,
        last_details TEXT
    );
    CREATE INDEX IF NOT EXISTS port_incidents_status ON port_incidents(status, updated_at);
    CREATE INDEX IF NOT EXISTS port_incidents_port ON port_incidents(switch_id, if_index, kind, opened_at);
    CREATE UNIQUE INDEX IF NOT EXISTS port_incidents_open
        ON port_incidents(switch_id, if_index, kind) WHERE status <> 'resolved';
    CREATE TABLE IF NOT EXISTS mac_moves(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, switch_id INTEGER, mac TEXT, if_index INTEGER, vlan INTEGER
    );
    CREATE INDEX IF NOT EXISTS mac_moves_sm ON mac_moves(switch_id, mac, ts);
    CREATE TABLE IF NOT EXISTS topology_links(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        a_switch_id INTEGER NOT NULL,
        a_if_index INTEGER NOT NULL DEFAULT 0,
        a_port TEXT NOT NULL DEFAULT '',
        b_switch_id INTEGER NOT NULL,
        b_if_index INTEGER NOT NULL DEFAULT 0,
        b_port TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL CHECK(source IN ('manual','lldp','cdp','mac','uplink')),
        status TEXT NOT NULL DEFAULT 'candidate' CHECK(status IN ('candidate','confirmed')),
        confidence INTEGER NOT NULL DEFAULT 0,
        evidence TEXT NOT NULL DEFAULT '',
        dedup_key TEXT NOT NULL UNIQUE,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        confirmed_by TEXT NOT NULL DEFAULT '',
        confirmed_at TEXT,
        CHECK(a_switch_id < b_switch_id)
    );
    CREATE INDEX IF NOT EXISTS topology_links_pair
        ON topology_links(a_switch_id, b_switch_id, status);
    CREATE TABLE IF NOT EXISTS topology_ignored(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        dedup_key TEXT NOT NULL UNIQUE,
        a_switch_id INTEGER NOT NULL,
        a_if_index INTEGER NOT NULL DEFAULT 0,
        a_port TEXT NOT NULL DEFAULT '',
        b_switch_id INTEGER NOT NULL,
        b_if_index INTEGER NOT NULL DEFAULT 0,
        b_port TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL,
        evidence TEXT NOT NULL DEFAULT '',
        ignored_by TEXT NOT NULL DEFAULT '',
        ignored_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS switch_uplinks(
        switch_id INTEGER NOT NULL,
        if_index INTEGER NOT NULL,
        parent_id INTEGER NOT NULL,
        parent_if_index INTEGER NOT NULL DEFAULT 0,
        parent_port TEXT NOT NULL DEFAULT '',
        PRIMARY KEY(switch_id, if_index)
    );
    CREATE TABLE IF NOT EXISTS topology_neighbors(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER NOT NULL,
        if_index INTEGER NOT NULL DEFAULT 0,
        local_port TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL CHECK(source IN ('lldp','cdp')),
        remote_id TEXT NOT NULL DEFAULT '',
        remote_name TEXT NOT NULL DEFAULT '',
        remote_port TEXT NOT NULL DEFAULT '',
        remote_platform TEXT NOT NULL DEFAULT '',
        remote_switch_id INTEGER,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE(switch_id, if_index, source, remote_id, remote_port)
    );
    CREATE INDEX IF NOT EXISTS topology_neighbors_remote
        ON topology_neighbors(remote_switch_id, last_seen);
    CREATE TABLE IF NOT EXISTS topology_positions(
        switch_id INTEGER PRIMARY KEY,
        x REAL NOT NULL,
        y REAL NOT NULL,
        updated TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS uptime_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER, ts TEXT, ok INTEGER, latency_ms INTEGER
    );
    CREATE INDEX IF NOT EXISTS uptime_log_sw ON uptime_log(switch_id, ts);
    """)
    _migrate_topology_links_source(c)
    cols = {r[1] for r in c.execute("PRAGMA table_info(switches)")}
    for col, ddl in (("snmp_community", "TEXT"), ("snmp_version", "INTEGER DEFAULT 1"),
                     ("snmp_v3_user", "TEXT DEFAULT ''"),
                     ("snmp_v3_level", "TEXT DEFAULT 'noAuthNoPriv'"),
                     ("snmp_v3_auth_protocol", "TEXT DEFAULT 'SHA'"),
                     ("snmp_v3_auth_key", "TEXT DEFAULT ''"),
                     ("snmp_v3_priv_protocol", "TEXT DEFAULT 'AES128'"),
                     ("snmp_v3_priv_key", "TEXT DEFAULT ''"),
                     ("snmp_v3_context", "TEXT DEFAULT ''"),
                     ("watch_ports", "TEXT"), ("port_state", "TEXT"), ("last_uptime", "INTEGER"),
                     ("last_error", "TEXT"), ("snmp_warn", "INTEGER DEFAULT 0"),
                     ("snmp_fail", "INTEGER DEFAULT 0"), ("mt_uplink", "TEXT"),
                     # ручные аплинки/транки: ifIndex через запятую, MAC за ними не считаются клиентами
                     ("uplink_ports", "TEXT"),
                     # v3: зависимости и обслуживание
                     ("parent_id", "INTEGER"), ("maintenance_until", "TEXT"),
                     ("last_latency_ms", "INTEGER"),
                     # v6: Ubiquiti wireless stats (JSON)
                     ("ubnt_state", "TEXT")):
        if col not in cols:
            c.execute(f"ALTER TABLE switches ADD COLUMN {col} {ddl}")
    # Пакетные счётчики нужны для процента discards; старая история сохраняется с NULL.
    # Разрядность октетных счётчиков не даёт сравнить старый Counter32 с новым HC Counter64.
    pcols = {r[1] for r in c.execute("PRAGMA table_info(port_counters)")}
    for col, ddl in (("in_packets", "INTEGER"), ("out_packets", "INTEGER"),
                     ("in_octets_bits", "INTEGER NOT NULL DEFAULT 32"),
                     ("out_octets_bits", "INTEGER NOT NULL DEFAULT 32")):
        if col not in pcols:
            c.execute(f"ALTER TABLE port_counters ADD COLUMN {col} {ddl}")
    # Значения выше 2^32 могли быть записаны только HC-счётчиком, в том числе
    # промежуточной версией, которая ещё не сохраняла разрядность явно.
    c.execute("UPDATE port_counters SET in_octets_bits=64 WHERE in_octets>=4294967296")
    c.execute("UPDATE port_counters SET out_octets_bits=64 WHERE out_octets>=4294967296")
    scols = {r[1] for r in c.execute("PRAGMA table_info(port_counter_state)")}
    for col in ("error_notified", "discard_notified", "combined_notified"):
        if col not in scols:
            c.execute(f"ALTER TABLE port_counter_state ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
    # Переводим уже накопленные сырые счётчики в часовые агрегаты. INSERT OR IGNORE
    # делает миграцию повторяемой и не дублирует данные при следующих запусках.
    cutoff30 = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    raw_rows = c.execute("""
        SELECT * FROM port_counters WHERE ts>=?
        ORDER BY switch_id, if_index, ts
    """, (cutoff30,)).fetchall()
    hourly, previous = {}, None
    for row in raw_rows:
        port = (row["switch_id"], row["if_index"])
        if previous is not None and port == (previous["switch_id"], previous["if_index"]):
            dt = (datetime.strptime(row["ts"], TS_FMT) -
                  datetime.strptime(previous["ts"], TS_FMT)).total_seconds()
            if dt > 0:
                speed = row["speed_bps"] or previous["speed_bps"] or 0
                rates = traffic_rates(
                    row["in_octets"], previous["in_octets"],
                    row["out_octets"], previous["out_octets"], dt, speed,
                    row["in_octets_bits"], row["out_octets_bits"],
                    previous["in_octets_bits"], previous["out_octets_bits"])
                in_bps, out_bps = rates if rates is not None else (0.0, 0.0)
                errors = (max(0, (row["in_errors"] or 0) - (previous["in_errors"] or 0)) +
                          max(0, (row["out_errors"] or 0) - (previous["out_errors"] or 0)))
                discards = (max(0, (row["in_discards"] or 0) - (previous["in_discards"] or 0)) +
                            max(0, (row["out_discards"] or 0) - (previous["out_discards"] or 0)))
                hour = datetime.strptime(row["ts"], TS_FMT).replace(
                    minute=0, second=0).strftime(TS_FMT)
                key = (*port, hour)
                bucket = hourly.setdefault(key, {
                    "samples": 0, "in_sum": 0.0, "out_sum": 0.0,
                    "in_max": 0.0, "out_max": 0.0,
                    "errors": 0, "discards": 0, "speed": 0,
                })
                bucket["samples"] += 1
                bucket["in_sum"] += in_bps
                bucket["out_sum"] += out_bps
                bucket["in_max"] = max(bucket["in_max"], in_bps)
                bucket["out_max"] = max(bucket["out_max"], out_bps)
                bucket["errors"] += errors
                bucket["discards"] += discards
                bucket["speed"] = max(bucket["speed"], int(speed or 0))
        previous = row
    for (switch_id, if_index, hour), bucket in hourly.items():
        c.execute("""
            INSERT OR IGNORE INTO port_hourly(
                switch_id, if_index, hour, samples, in_bps_sum, out_bps_sum,
                in_bps_max, out_bps_max, errors, discards, speed_bps)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
        """, (switch_id, if_index, hour, bucket["samples"], bucket["in_sum"],
              bucket["out_sum"], bucket["in_max"], bucket["out_max"],
              bucket["errors"], bucket["discards"], bucket["speed"]))
    # Удаляем уже накопленные невозможные пики, оставляя ошибки и discards за час.
    c.execute("""
        UPDATE port_hourly SET in_bps_sum=0, out_bps_sum=0, in_bps_max=0, out_bps_max=0
        WHERE speed_bps>0 AND (in_bps_max>speed_bps*1.10 OR out_bps_max>speed_bps*1.10)
    """)
    c.execute("UPDATE clients SET name='' WHERE name LIKE '%' || char(65533) || '%'")
    c.execute("UPDATE clients SET comment='' WHERE comment LIKE '%' || char(65533) || '%'")
    ccols = {r[1] for r in c.execute("PRAGMA table_info(clients)")}
    for col in ("mt_port", "host_ts"):
        if col not in ccols:
            c.execute(f"ALTER TABLE clients ADD COLUMN {col} TEXT")
    # Чистим mac_moves старше 7 дней — для детекции петель хватит недели
    c.execute("DELETE FROM mac_moves WHERE ts < ?",
              ((datetime.now() - timedelta(days=7)).strftime(TS_FMT),))
    # Детальные замеры нужны для 24 часов; длинную историю хранят компактные часовые строки.
    c.execute("DELETE FROM port_counters WHERE ts < ?",
              ((datetime.now() - timedelta(days=2)).strftime(TS_FMT),))
    c.execute("DELETE FROM port_hourly WHERE hour < ?", (cutoff30,))
    c.execute("DELETE FROM port_link_history WHERE ts < ?", (cutoff30,))
    # Чистим uptime_log старше 35 дней (за пределами 30-дневного графика)
    c.execute("DELETE FROM uptime_log WHERE ts < ?",
              ((datetime.now() - timedelta(days=35)).strftime(TS_FMT),))
    c.commit()
    c.close()
    # Импорт после фиксации схемы: сервис пользователей использует обычные q()-подключения.
    from .users import bootstrap_admin, cleanup_auth_tables
    encrypt_stored_secrets()
    bootstrap_admin()
    cleanup_auth_tables()


# Секреты в таблице settings хранятся зашифрованными (Fernet, ключ из SNMPV3_KEY/SECRET_KEY через HKDF).
# Утечка БД, бэкапа или снимка репликации не раскрывает пароль MikroTik и токен Telegram-бота.
SECRET_SETTINGS = ("mt_pass", "tg_token")
_SETTING_PREFIX = "smset1."
_decrypt_warned = set()


def _settings_fernet():
    import base64
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from .snmpv3 import _root_key
    material = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"switch-monitor/settings/secret-encryption/v1").derive(_root_key())
    return Fernet(base64.urlsafe_b64encode(material))


def encrypt_setting(key, value):
    """Шифрует секретную настройку; без постоянного ключа сохраняет прежнее поведение (plaintext)."""
    from .snmpv3 import SnmpCredentialError
    if key not in SECRET_SETTINGS or not value or str(value).startswith(_SETTING_PREFIX):
        return value
    try:
        token = _settings_fernet().encrypt(str(value).encode("utf-8")).decode("ascii")
    except SnmpCredentialError:
        return value
    return _SETTING_PREFIX + token


def decrypt_setting(key, value):
    if key not in SECRET_SETTINGS or not value or not str(value).startswith(_SETTING_PREFIX):
        return value
    from cryptography.fernet import InvalidToken
    from .snmpv3 import SnmpCredentialError
    try:
        return _settings_fernet().decrypt(str(value)[len(_SETTING_PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, SnmpCredentialError, ValueError):
        if key not in _decrypt_warned:
            _decrypt_warned.add(key)
            print(f"[settings] не удалось расшифровать «{key}»: проверьте SNMPV3_KEY/SECRET_KEY "
                  "(в HA ключ должен совпадать на обоих узлах)", flush=True)
        return ""


def encrypt_stored_secrets():
    """Одноразово шифрует секреты, сохранённые старыми версиями открытым текстом."""
    for key in SECRET_SETTINGS:
        row = q("SELECT value FROM settings WHERE key=?", (key,), one=True)
        if row and row["value"] and not str(row["value"]).startswith(_SETTING_PREFIX):
            encrypted = encrypt_setting(key, row["value"])
            if encrypted != row["value"]:
                q("UPDATE settings SET value=? WHERE key=?", (encrypted, key))


def get_settings():
    s = dict(DEFAULTS)
    for r in q("SELECT key, value FROM settings"):
        s[r["key"]] = decrypt_setting(r["key"], r["value"])
    return s


def set_setting(key, value):
    q("INSERT INTO settings(key, value) VALUES(?, ?) "
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, encrypt_setting(key, value)))


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
