"""SQLite-схема, подключения, настройки и общие операции с БД."""
from datetime import datetime
from datetime import timedelta
import sqlite3
from .config import DB_PATH, DEFAULTS, TS_FMT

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
        PRIMARY KEY(switch_id, if_index, ts)
    );
    CREATE INDEX IF NOT EXISTS port_counters_sw ON port_counters(switch_id, if_index, ts);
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
    CREATE TABLE IF NOT EXISTS uptime_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        switch_id INTEGER, ts TEXT, ok INTEGER, latency_ms INTEGER
    );
    CREATE INDEX IF NOT EXISTS uptime_log_sw ON uptime_log(switch_id, ts);
    """)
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
                     # v3: зависимости и обслуживание
                     ("parent_id", "INTEGER"), ("maintenance_until", "TEXT"),
                     ("last_latency_ms", "INTEGER"),
                     # v6: Ubiquiti wireless stats (JSON)
                     ("ubnt_state", "TEXT")):
        if col not in cols:
            c.execute(f"ALTER TABLE switches ADD COLUMN {col} {ddl}")
    # Пакетные счётчики нужны для процента discards; старая история сохраняется с NULL.
    pcols = {r[1] for r in c.execute("PRAGMA table_info(port_counters)")}
    for col in ("in_packets", "out_packets"):
        if col not in pcols:
            c.execute(f"ALTER TABLE port_counters ADD COLUMN {col} INTEGER")
    scols = {r[1] for r in c.execute("PRAGMA table_info(port_counter_state)")}
    for col in ("error_notified", "discard_notified", "combined_notified"):
        if col not in scols:
            c.execute(f"ALTER TABLE port_counter_state ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
    # Переводим уже накопленные сырые счётчики в часовые агрегаты. INSERT OR IGNORE
    # делает миграцию повторяемой и не дублирует данные при следующих запусках.
    cutoff30 = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    c.execute("""
        WITH raw AS (
            SELECT switch_id, if_index, ts, in_octets, out_octets, in_errors, out_errors,
                   in_discards, out_discards, speed_bps,
                   LAG(ts) OVER w prev_ts,
                   LAG(in_octets) OVER w prev_in_octets,
                   LAG(out_octets) OVER w prev_out_octets,
                   LAG(in_errors) OVER w prev_in_errors,
                   LAG(out_errors) OVER w prev_out_errors,
                   LAG(in_discards) OVER w prev_in_discards,
                   LAG(out_discards) OVER w prev_out_discards
            FROM port_counters
            WHERE ts >= ?
            WINDOW w AS (PARTITION BY switch_id, if_index ORDER BY ts)
        ), deltas AS (
            SELECT *, (julianday(ts) - julianday(prev_ts)) * 86400.0 dt FROM raw
            WHERE prev_ts IS NOT NULL
        )
        INSERT OR IGNORE INTO port_hourly(
            switch_id, if_index, hour, samples, in_bps_sum, out_bps_sum,
            in_bps_max, out_bps_max, errors, discards, speed_bps)
        SELECT switch_id, if_index, strftime('%Y-%m-%d %H:00:00', ts), COUNT(*),
               SUM(MAX(0, in_octets - prev_in_octets) * 8.0 / dt),
               SUM(MAX(0, out_octets - prev_out_octets) * 8.0 / dt),
               MAX(MAX(0, in_octets - prev_in_octets) * 8.0 / dt),
               MAX(MAX(0, out_octets - prev_out_octets) * 8.0 / dt),
               SUM(MAX(0, in_errors - prev_in_errors) + MAX(0, out_errors - prev_out_errors)),
               SUM(MAX(0, in_discards - prev_in_discards) + MAX(0, out_discards - prev_out_discards)),
               MAX(speed_bps)
        FROM deltas WHERE dt > 0
        GROUP BY switch_id, if_index, strftime('%Y-%m-%d %H:00:00', ts)
    """, (cutoff30,))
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
    bootstrap_admin()
    cleanup_auth_tables()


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
