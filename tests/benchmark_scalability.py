#!/usr/bin/env python3
"""Воспроизводимый синтетический benchmark SQLite/аналитики без SNMP и сети.

Пример из корня проекта:
    python3 tests/benchmark_scalability.py --devices 100 --uptime-points 48 --ports 64

Результат — JSON в stdout. Нагрузка не моделирует SNMP/UDP и не является оценкой
числа поддерживаемых физических коммутаторов.
"""
import argparse
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("WEB_USER", "benchmark")
os.environ.setdefault("WEB_PASS", "benchmark-only-password")
os.environ.setdefault("CLUSTER_ENABLED", "0")
os.environ.setdefault("SECRET_KEY", "benchmark-only-secret-key")

from switch_monitor import analytics, config, db, incidents, monitoring  # noqa: E402


def _seed_uptime(connection, devices, points):
    end = datetime(2026, 1, 2, 0, 0, 0)
    start = end - timedelta(days=1)
    connection.executemany(
        "INSERT INTO switches(name, ip, status) VALUES(?,?,?)",
        [(f"Benchmark {i:04d}", f"192.0.2.{i % 250}",
          "down" if i % 5 == 0 else "up") for i in range(1, devices + 1)],
    )
    ids = [r[0] for r in connection.execute("SELECT id FROM switches ORDER BY id")]
    rows = []
    for i, sid in enumerate(ids, 1):
        rows.append((sid, (start - timedelta(minutes=5)).strftime(config.TS_FMT),
                     int(i % 4 != 0), None))
        for point in range(1, points):
            ts = start + timedelta(days=1) * point / (points - 1)
            ok = (point + i) % 17 not in (0, 1, 2)
            rows.append((sid, ts.strftime(config.TS_FMT), int(ok), point % 30))
    connection.executemany(
        "INSERT INTO uptime_log(switch_id, ts, ok, latency_ms) VALUES(?,?,?,?)", rows)
    connection.commit()
    return end, len(rows)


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


def run_benchmark(devices, points, ports, repeat):
    if devices < 1 or points < 2 or ports < 1 or repeat < 1:
        raise ValueError("devices>=1, uptime-points>=2, ports>=1, repeat>=1")
    with tempfile.TemporaryDirectory(prefix="switch-monitor-benchmark-") as directory:
        db_path = str(Path(directory) / "benchmark.db")
        for module in (config, db, incidents, monitoring):
            module.DB_PATH = db_path
        db.init_db()
        connection = sqlite3.connect(db_path)
        end, uptime_rows = _seed_uptime(connection, devices, points)
        connection.close()

        original_analytics_q = analytics.q
        query_counts = []
        elapsed = []
        ranking = []
        for _ in range(repeat):
            count = [0]

            def counted_q(sql, args=(), one=False):
                count[0] += 1
                return original_analytics_q(sql, args, one=one)

            analytics.q = counted_q
            started = time.perf_counter()
            ranking = analytics.downtime_ranking("24h", end=end, limit=50)
            elapsed.append(time.perf_counter() - started)
            query_counts.append(count[0])
        analytics.q = original_analytics_q

        db.q("INSERT INTO switches(name, ip, status) VALUES('Port benchmark', '198.51.100.10', 'up')")
        sw = dict(db.q("SELECT * FROM switches WHERE name='Port benchmark'", one=True))
        monitoring.notify = lambda text, send=True: None
        monitoring.now = lambda: "2026-01-01 10:00:00"
        monitoring.apply_port_counters(
            sw, {ifx: _counter(ifx, 0) for ifx in range(1, ports + 1)}, 3)

        monitoring_queries = [0]
        incident_connections = [0]
        original_monitoring_q = monitoring.q
        original_incident_connect = incidents._connect

        def counted_monitoring_q(sql, args=(), one=False):
            monitoring_queries[0] += 1
            return original_monitoring_q(sql, args, one=one)

        def counted_incident_connect():
            incident_connections[0] += 1
            return original_incident_connect()

        monitoring.q = counted_monitoring_q
        incidents._connect = counted_incident_connect
        monitoring.now = lambda: "2026-01-01 10:01:00"
        started = time.perf_counter()
        monitoring.apply_port_counters(
            sw, {ifx: _counter(ifx, 1) for ifx in range(1, ports + 1)}, 3)
        port_elapsed = time.perf_counter() - started
        monitoring.q = original_monitoring_q
        incidents._connect = original_incident_connect

        return {
            "benchmark": "switch-monitor stage4 synthetic SQLite workload",
            "scope": "analytics and counter persistence only; no SNMP, UDP or physical devices",
            "dataset": {
                "ranking_devices": devices,
                "uptime_points_per_device_including_before": points,
                "uptime_rows": uptime_rows,
                "ports": ports,
                "port_cycles": 2,
            },
            "environment": {
                "python": platform.python_version(),
                "sqlite": sqlite3.sqlite_version,
                "platform": platform.platform(),
            },
            "downtime_ranking": {
                "repeat": repeat,
                "elapsed_seconds": elapsed,
                "median_seconds": statistics.median(elapsed),
                "min_seconds": min(elapsed),
                "analytics_queries_per_run": query_counts,
                "ranked_rows": len(ranking),
            },
            "normal_port_second_cycle": {
                "elapsed_seconds": port_elapsed,
                "milliseconds_per_port": port_elapsed * 1000 / ports,
                "monitoring_read_queries": monitoring_queries[0],
                "incident_connections": incident_connections[0],
                "raw_counter_rows": db.q(
                    "SELECT COUNT(*) n FROM port_counters WHERE switch_id=?",
                    (sw["id"],), one=True)["n"],
                "hourly_rows": db.q(
                    "SELECT COUNT(*) n FROM port_hourly WHERE switch_id=?",
                    (sw["id"],), one=True)["n"],
            },
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--devices", type=int, default=100)
    parser.add_argument("--uptime-points", type=int, default=48)
    parser.add_argument("--ports", type=int, default=64)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path, help="Дополнительно сохранить JSON в файл")
    args = parser.parse_args()
    result = run_benchmark(args.devices, args.uptime_points, args.ports, args.repeat)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    print(text)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
