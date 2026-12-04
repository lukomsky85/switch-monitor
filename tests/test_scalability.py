"""Регрессии масштабируемости без хрупких утверждений о времени выполнения."""
from datetime import datetime, timedelta
import sqlite3

import pytest

from switch_monitor import analytics, incidents, monitoring
from switch_monitor.db import q, set_setting


def _seed_ranking(db_path, device_count, point_count=48):
    """Создаёт воспроизводимый набор uptime-точек одной транзакцией."""
    end = datetime(2026, 1, 2, 0, 0, 0)
    start = end - timedelta(days=1)
    c = sqlite3.connect(str(db_path))
    try:
        c.execute("DELETE FROM uptime_log")
        c.execute("DELETE FROM switches")
        c.executemany(
            "INSERT INTO switches(name, ip, status) VALUES(?,?,?)",
            [(f"Switch {i:03d}", f"192.0.2.{i % 250}",
              "down" if i % 5 == 0 else "up") for i in range(1, device_count + 1)],
        )
        ids = [r[0] for r in c.execute("SELECT id FROM switches ORDER BY id")]
        rows = []
        for i, sid in enumerate(ids, 1):
            # У каждого одиннадцатого устройства нет простоя; оно не должно попасть в рейтинг.
            all_up = i % 11 == 0
            before_ts = start - timedelta(days=1) if i == 2 else start - timedelta(minutes=5)
            rows.append((sid, before_ts.strftime(analytics.TS_FMT), int(all_up or i % 4 != 0), None))
            if i == device_count:
                # Устройство только с точкой до периода прежний алгоритм пропускал.
                continue
            for point in range(1, point_count + 1):
                ts = start + timedelta(minutes=30) * point
                ok = all_up or (point + i) % 17 not in (0, 1, 2)
                rows.append((sid, ts.strftime(analytics.TS_FMT), int(ok), point % 30))
        c.executemany(
            "INSERT INTO uptime_log(switch_id, ts, ok, latency_ms) VALUES(?,?,?,?)", rows)
        c.commit()
    finally:
        c.close()
    return end


def _reference_downtime_ranking(end, limit=10):
    """Прежний алгоритм 1+2N запросов — эталон для проверки эквивалентности."""
    _, start, end = analytics.period_range("24h", end)
    resolution = max(1, int(analytics.get_settings().get("uptime_resolution", "5") or 5))
    coverage_cap = timedelta(minutes=resolution * 2)
    result = []
    for sw in analytics.q("SELECT id, name, ip, status FROM switches ORDER BY name"):
        before = analytics.q(
            "SELECT ts, ok FROM uptime_log WHERE switch_id=? AND ts<=? "
            "ORDER BY ts DESC LIMIT 1", (sw["id"], analytics._ts(start)), one=True)
        rows = analytics.q(
            "SELECT ts, ok FROM uptime_log WHERE switch_id=? AND ts>? AND ts<=? ORDER BY ts",
            (sw["id"], analytics._ts(start), analytics._ts(end)))
        if not rows:
            continue
        if before and start - analytics._dt(before["ts"]) > coverage_cap:
            before = None
        points = ([before] if before else []) + list(rows)
        observed = downtime = 0.0
        outages = 0
        for idx, point in enumerate(points):
            point_ts = max(start, analytics._dt(point["ts"]))
            next_ts = analytics._dt(points[idx + 1]["ts"]) if idx + 1 < len(points) else end
            segment_end = min(end, next_ts)
            duration = max(timedelta(0), segment_end - point_ts)
            covered = min(duration, coverage_cap)
            observed += covered.total_seconds()
            if not point["ok"]:
                downtime += covered.total_seconds()
            if not point["ok"] and (not idx or points[idx - 1]["ok"]):
                outages += 1
        if downtime <= 0:
            continue
        result.append({
            "switch_id": sw["id"], "switch_name": sw["name"], "switch_ip": sw["ip"],
            "status": sw["status"], "downtime_sec": int(downtime),
            "downtime_text": analytics.duration_text(downtime), "observed_sec": int(observed),
            "downtime_pct": downtime * 100 / observed if observed else 0,
            "outages": outages,
        })
    result.sort(key=lambda x: (-x["downtime_sec"], x["switch_name"]))
    return result[:max(1, min(50, int(limit)))]


def test_downtime_ranking_matches_reference_before_state_coverage_outages_and_limit(
        isolated_db):
    end = _seed_ranking(isolated_db, device_count=12)
    for limit in (3, 50):
        expected = _reference_downtime_ranking(end, limit)
        actual = analytics.downtime_ranking("24h", end=end, limit=limit)
        assert actual == expected
    assert any(row["outages"] > 1 for row in analytics.downtime_ranking("24h", end=end, limit=50))


def test_downtime_ranking_query_count_does_not_grow_with_devices(
        isolated_db, monkeypatch):
    statements = []
    original_q = analytics.q

    def counted_q(sql, args=(), one=False):
        statements.append(" ".join(sql.split()))
        return original_q(sql, args, one=one)

    monkeypatch.setattr(analytics, "q", counted_q)
    for device_count in (10, 120):
        end = _seed_ranking(isolated_db, device_count=device_count)
        statements.clear()
        rows = analytics.downtime_ranking("24h", end=end, limit=50)
        assert len(statements) == 3
        assert "FROM switches ORDER BY name" in statements[0]
        assert "ROW_NUMBER()" in statements[1]
        assert "ORDER BY switch_id, ts" in statements[2]
        ranked_devices = device_count - 1 - device_count // 11 + int(device_count % 11 == 0)
        assert len(rows) == min(50, ranked_devices)


def _counter(ifx, cycle):
    return {
        "descr": f"Port {ifx}", "label": "",
        "in_oct": 1_000_000 + cycle * 1_000_000 + ifx,
        "out_oct": 2_000_000 + cycle * 2_000_000 + ifx,
        "in_oct_bits": 64, "out_oct_bits": 64,
        "in_err": 100, "out_err": 100,
        "in_disc": 200, "out_disc": 200,
        "in_packets": 10_000 + cycle * 1000,
        "out_packets": 20_000 + cycle * 2000,
        "speed": 1_000_000_000,
    }


def _configure_normal_port_cycle():
    set_setting("port_err_threshold", "10")
    set_setting("port_discard_threshold", "10")
    set_setting("port_alert_cycles", "2")
    set_setting("port_speed_alert", "90")


def test_64_normal_ports_use_one_batch_transaction_without_incident_connections(
        isolated_db, switch_factory, monkeypatch):
    _configure_normal_port_cycle()
    sw = switch_factory()
    counters = {ifx: _counter(ifx, 0) for ifx in range(1, 65)}
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, counters, 3)

    incident_calls = []
    alerts = []
    monkeypatch.setattr(
        monitoring, "sync_port_incident",
        lambda *args, **kwargs: incident_calls.append((args, kwargs)))
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))

    def no_incident_connection():
        raise AssertionError("Нормальные порты не должны открывать incident connection")

    monkeypatch.setattr(incidents, "_connect", no_incident_connection)
    trace = []
    real_connect = sqlite3.connect

    def traced_connect(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connection.set_trace_callback(trace.append)
        return connection

    monkeypatch.setattr(sqlite3, "connect", traced_connect)
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    monitoring.apply_port_counters(
        sw, {ifx: _counter(ifx, 1) for ifx in range(1, 65)}, 3)

    assert incident_calls == []
    assert alerts == []
    assert trace.count("BEGIN IMMEDIATE") == 1
    assert q("SELECT COUNT(*) n FROM port_counters", one=True)["n"] == 128
    assert q("SELECT COUNT(*) n FROM port_counter_state", one=True)["n"] == 64
    hourly = q("SELECT COUNT(*) n, SUM(samples) samples FROM port_hourly", one=True)
    assert hourly["n"] == 64
    assert hourly["samples"] == 64
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 0


def test_port_batch_failure_rolls_back_counters_state_hourly_and_defers_notifications(
        isolated_db, switch_factory, monkeypatch):
    _configure_normal_port_cycle()
    sw = switch_factory()
    counters = {ifx: _counter(ifx, 0) for ifx in range(1, 17)}
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, counters, 3)

    alerts = []
    incident_calls = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(
        monitoring, "sync_port_incident",
        lambda *args, **kwargs: incident_calls.append((args, kwargs)))

    def fail_hourly(samples, connection):
        raise RuntimeError("synthetic hourly failure")

    monkeypatch.setattr(monitoring, "record_port_samples", fail_hourly)
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    with pytest.raises(RuntimeError, match="synthetic hourly failure"):
        monitoring.apply_port_counters(
            sw, {ifx: _counter(ifx, 1) for ifx in range(1, 17)}, 3)

    assert q("SELECT COUNT(*) n FROM port_counters", one=True)["n"] == 16
    assert q("SELECT COUNT(*) n FROM port_counter_state", one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM port_hourly", one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 0
    assert alerts == []
    assert incident_calls == []
