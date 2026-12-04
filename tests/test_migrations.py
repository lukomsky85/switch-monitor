"""Миграции старой SQLite-схемы и идемпотентный backfill агрегатов."""
from datetime import datetime, timedelta
import sqlite3

import pytest

from switch_monitor.config import TS_FMT
from switch_monitor.db import init_db, q


def _legacy_schema(path):
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE switches(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, ip TEXT NOT NULL,
            check_type TEXT NOT NULL DEFAULT 'ping', port INTEGER,
            enabled INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'unknown',
            fail_count INTEGER NOT NULL DEFAULT 0, last_check TEXT, last_change TEXT
        );
        CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, text TEXT);
        CREATE TABLE outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, text TEXT);
        CREATE TABLE port_clients(
            switch_id INTEGER, if_index INTEGER, mac TEXT, vlan INTEGER,
            first_seen TEXT, last_seen TEXT, PRIMARY KEY(switch_id, if_index, mac)
        );
        CREATE TABLE port_labels(
            switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
            label TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(switch_id, if_index)
        );
        CREATE TABLE clients(mac TEXT PRIMARY KEY, ip TEXT, name TEXT, comment TEXT, iface TEXT, updated TEXT);
        CREATE TABLE port_counters(
            switch_id INTEGER, if_index INTEGER, ts TEXT,
            in_octets INTEGER, out_octets INTEGER, in_errors INTEGER, out_errors INTEGER,
            in_discards INTEGER, out_discards INTEGER, speed_bps INTEGER,
            PRIMARY KEY(switch_id, if_index, ts)
        );
        CREATE TABLE port_counter_state(
            switch_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
            error_streak INTEGER NOT NULL DEFAULT 0,
            discard_streak INTEGER NOT NULL DEFAULT 0,
            combined_streak INTEGER NOT NULL DEFAULT 0,
            updated TEXT, PRIMARY KEY(switch_id, if_index)
        );
        CREATE TABLE mac_moves(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
            switch_id INTEGER, mac TEXT, if_index INTEGER, vlan INTEGER
        );
        CREATE TABLE uptime_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, switch_id INTEGER,
            ts TEXT, ok INTEGER, latency_ms INTEGER
        );
    """)
    c.close()


def test_fresh_schema_is_idempotent(isolated_db):
    init_db()
    required = {
        "switches", "port_counters", "port_counter_state", "port_incidents",
        "port_hourly", "port_link_history", "uptime_log",
        "users", "sessions", "login_attempts", "audit_log", "backup_checks",
        "topology_links", "topology_neighbors", "topology_positions",
    }
    tables = {
        r["name"] for r in q("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert required <= tables
    assert q("PRAGMA integrity_check", one=True)[0] == "ok"


def test_legacy_schema_is_upgraded_and_backfill_does_not_duplicate(isolated_db):
    isolated_db.unlink()
    _legacy_schema(isolated_db)
    base = datetime.now().replace(minute=10, second=0, microsecond=0) - timedelta(hours=2)
    first = base.strftime(TS_FMT)
    second = (base + timedelta(seconds=60)).strftime(TS_FMT)
    c = sqlite3.connect(isolated_db)
    c.execute("INSERT INTO switches(name,ip,check_type) VALUES('Legacy','192.0.2.11','snmp')")
    c.executemany(
        "INSERT INTO port_counters(switch_id,if_index,ts,in_octets,out_octets,"
        "in_errors,out_errors,in_discards,out_discards,speed_bps) VALUES(1,8,?,?,?,?,?,?,?,?)",
        [
            (first, 1_000_000, 2_000_000, 10, 20, 30, 40, 1_000_000_000),
            (second, 1_003_000, 2_001_500, 11, 21, 31, 42, 1_000_000_000),
        ],
    )
    c.commit()
    c.close()

    init_db()
    init_db()

    counter_columns = {r[1] for r in q("PRAGMA table_info(port_counters)")}
    state_columns = {r[1] for r in q("PRAGMA table_info(port_counter_state)")}
    assert {"in_packets", "out_packets", "in_octets_bits", "out_octets_bits"} <= counter_columns
    assert {"error_notified", "discard_notified", "combined_notified"} <= state_columns
    switch_columns = {r[1] for r in q("PRAGMA table_info(switches)")}
    assert {
        "snmp_v3_user", "snmp_v3_level", "snmp_v3_auth_protocol", "snmp_v3_auth_key",
        "snmp_v3_priv_protocol", "snmp_v3_priv_key", "snmp_v3_context",
    } <= switch_columns
    legacy = q("SELECT * FROM switches WHERE id=1", one=True)
    assert legacy["snmp_version"] == 1
    assert legacy["snmp_v3_level"] == "noAuthNoPriv"
    assert legacy["snmp_v3_auth_protocol"] == "SHA"
    assert legacy["snmp_v3_priv_protocol"] == "AES128"
    assert legacy["snmp_v3_auth_key"] == legacy["snmp_v3_priv_key"] == ""
    hourly = q("SELECT * FROM port_hourly WHERE switch_id=1 AND if_index=8")
    assert len(hourly) == 1
    row = hourly[0]
    assert row["samples"] == 1
    assert row["in_bps_sum"] == pytest.approx(400)
    assert row["out_bps_sum"] == pytest.approx(200)
    assert row["in_bps_max"] == pytest.approx(400)
    assert row["errors"] == 2
    assert row["discards"] == 3
    assert row["speed_bps"] == 1_000_000_000


def test_migration_repairs_impossible_peaks_and_hc_transition(isolated_db):
    init_db()
    first = datetime.now().replace(microsecond=0) - timedelta(minutes=2)
    second = first + timedelta(minutes=1)
    q("INSERT INTO port_counters(switch_id,if_index,ts,in_octets,out_octets,"
      "in_errors,out_errors,in_discards,out_discards,speed_bps,in_octets_bits,out_octets_bits) "
      "VALUES(1,8,?,?,?,0,0,0,0,1000000000,32,32)",
      (first.strftime(TS_FMT), 1_000_000, 2_000_000))
    q("INSERT INTO port_counters(switch_id,if_index,ts,in_octets,out_octets,"
      "in_errors,out_errors,in_discards,out_discards,speed_bps,in_octets_bits,out_octets_bits) "
      "VALUES(1,8,?,?,?,0,0,0,0,1000000000,64,64)",
      (second.strftime(TS_FMT), 9_000_000_000_000, 8_000_000_000_000))
    q("INSERT INTO port_hourly(switch_id,if_index,hour,samples,in_bps_sum,out_bps_sum,"
      "in_bps_max,out_bps_max,errors,discards,speed_bps) VALUES(1,9,?,1,?,?,?,?,7,3,1000000000)",
      (second.strftime(TS_FMT), 972_000_000_000.0, 0.0, 972_000_000_000.0, 0.0))

    init_db()

    transition = q("SELECT * FROM port_hourly WHERE switch_id=1 AND if_index=8", one=True)
    assert transition["samples"] == 1
    assert transition["in_bps_sum"] == transition["out_bps_sum"] == 0
    repaired = q("SELECT * FROM port_hourly WHERE switch_id=1 AND if_index=9", one=True)
    assert repaired["in_bps_sum"] == repaired["in_bps_max"] == 0
    assert repaired["errors"] == 7 and repaired["discards"] == 3
