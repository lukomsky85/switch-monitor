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
