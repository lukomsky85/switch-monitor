#!/usr/bin/env python3
"""Синтетический benchmark parser + batch SQLite для Syslog, без сети и Telegram.

Пример:
    python3 tests/benchmark_syslog.py --messages 10000 --batch 200 --repeat 3

Это не измерение реальной UDP/TCP-пропускной способности сети и не тест железа.
"""
import argparse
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

from switch_monitor import config, db  # noqa: E402
from switch_monitor import syslog as service  # noqa: E402


def run_benchmark(messages, batch, repeat):
    if messages < 1 or batch < 1 or repeat < 1:
        raise ValueError("messages>=1, batch>=1, repeat>=1")
    with tempfile.TemporaryDirectory(prefix="switch-monitor-syslog-benchmark-") as directory:
        path = str(Path(directory) / "benchmark.db")
        for module in (config, db, service):
            module.DB_PATH = path
        db.init_db()
        db.q("INSERT INTO switches(name,ip,status) VALUES('Syslog benchmark','192.0.2.1','up')")
        started = time.perf_counter()
        records = []
        for index in range(messages):
            payload = (f"<11>1 2026-12-04T10:00:00Z syslog-benchmark app {index % 100} "
                       f"ID{index % 50} [bench id=\"{index}\"] Synthetic message {index}").encode()
            records.append(service.parse_syslog(payload, "192.0.2.1"))
        parse_elapsed = time.perf_counter() - started
        persist_elapsed = []
        stored_counts = []
        for _ in range(repeat):
            db.q("DELETE FROM syslog_messages")
            # Каждый ingest повторяет production-путь: mapping, один commit, notify rules.
            batch_records = [dict(record) for record in records]
            started = time.perf_counter()
            for offset in range(0, messages, batch):
                service.ingest_messages(batch_records[offset:offset + batch])
            persist_elapsed.append(time.perf_counter() - started)
            stored_counts.append(db.q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"])
        filters = service.normalize_filters({"period": "all", "severity": "3", "q": "Synthetic"})
        started = time.perf_counter()
        rows, total, _ = service.query_messages(filters)
        query_elapsed = time.perf_counter() - started
        median = statistics.median(persist_elapsed)
        return {
            "benchmark": "switch-monitor stage5 synthetic Syslog parser and SQLite workload",
            "scope": "in-process parse, mapping, batch persistence and query; no sockets, network or Telegram",
            "dataset": {"messages": messages, "batch": batch, "repeat": repeat},
            "environment": {
                "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                "platform": platform.platform(),
            },
            "parse": {
                "elapsed_seconds": parse_elapsed,
                "messages_per_second": messages / parse_elapsed,
            },
            "persistence": {
                "elapsed_seconds": persist_elapsed,
                "median_seconds": median,
                "median_messages_per_second": messages / median,
                "batches_per_run": (messages + batch - 1) // batch,
                "stored_counts": stored_counts,
            },
            "filtered_query": {
                "elapsed_seconds": query_elapsed, "matched_total": total,
                "returned_page_rows": len(rows),
            },
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--messages", type=int, default=10000)
    parser.add_argument("--batch", type=int, default=200)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run_benchmark(args.messages, args.batch, args.repeat)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    print(text)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
