"""Эксплуатационная сводка и неинтерактивная диагностика без внешних запросов."""
from datetime import datetime
import sqlite3
import threading
import time

from .backups import backup_status
from .cluster import (
    cluster_am_i_primary, cluster_replication_status, cluster_status,
)
from .config import (
    CLUSTER_ENABLED, CLUSTER_NODE_ID, CLUSTER_PEERS, CLUSTER_SECRET,
    DB_PATH, TS_FMT,
)
from .monitoring import db_stats, monitor_health
from .runtime import runtime_status
from .syslog import syslog_status
from .updates import git_status_info

_DATABASE_CHECK_LOCK = threading.Lock()
_LAST_DATABASE_CHECK = None


def database_integrity_check():
    """Полный read-only integrity_check по явному запросу, а не при каждом poll."""
    global _LAST_DATABASE_CHECK
    if not _DATABASE_CHECK_LOCK.acquire(blocking=False):
        return {"ok": False, "busy": True, "error": "Проверка БД уже выполняется"}
    started = time.monotonic()
    result = {
        "ok": False, "busy": False, "checked_at": datetime.now().strftime(TS_FMT),
        "integrity": [], "foreign_keys": [], "error": "", "duration_sec": 0.0,
    }
    c = None
    try:
        c = sqlite3.connect(DB_PATH, timeout=30)
        c.execute("PRAGMA query_only=ON")
        result["integrity"] = [r[0] for r in c.execute("PRAGMA integrity_check")]
        fk_rows = c.execute("PRAGMA foreign_key_check").fetchmany(21)
        result["foreign_keys"] = [
            {"table": r[0], "rowid": r[1], "parent": r[2], "fkid": r[3]}
            for r in fk_rows[:20]
        ]
        result["foreign_keys_truncated"] = len(fk_rows) > 20
        result["ok"] = result["integrity"] == ["ok"] and not fk_rows
        if not result["ok"] and not result["error"]:
            result["error"] = "Обнаружены ошибки целостности или внешних ключей"
    except Exception as exc:  # noqa: BLE001 — диагностика должна вернуть понятный результат
        result["error"] = str(exc)[:500]
    finally:
        if c is not None:
            c.close()
        result["duration_sec"] = round(time.monotonic() - started, 2)
        _LAST_DATABASE_CHECK = dict(result)
        _DATABASE_CHECK_LOCK.release()
    return result


def _check(check_id, title, status, summary, **details):
    return {
        "id": check_id, "title": title, "status": status, "summary": summary,
        **details,
    }


def operational_status():
    """Быстрый локальный снимок: без Git fetch, Telegram и SNMP-запросов."""
    database = db_stats()
    database.pop("path", None)
    monitor = monitor_health()
    backups = backup_status()
    runtime = runtime_status()
    primary = cluster_am_i_primary()
    checks = []

    checks.append(_check(
        "database", "SQLite", "ok" if database["ok"] else "critical",
        (f"БД и WAL: {database['total_human']}; страниц: {database['page_count']}"
         if database["ok"] else "Не удалось прочитать локальную БД"),
        error=database["error"],
    ))

    if not primary and CLUSTER_ENABLED:
        monitor_state, monitor_summary = "ok", "Опрос приостановлен на standby"
    elif monitor["stale"]:
        monitor_state = "critical"
        monitor_summary = f"Цикл не завершён в пределах {monitor['limit_sec']} с"
    elif monitor["last_error"]:
        monitor_state = "warning"
        monitor_summary = "Последний цикл завершился с ошибкой"
    elif monitor["running"]:
        monitor_state, monitor_summary = "ok", "Цикл опроса выполняется"
    else:
        monitor_state, monitor_summary = "ok", "Фоновой опрос работает"
    checks.append(_check(
        "monitor", "Опрос устройств", monitor_state, monitor_summary,
        last_cycle=monitor["last_cycle"], error=monitor["last_error"],
    ))

    syslog = syslog_status()
    if syslog["state"] == "disabled":
        syslog_state, syslog_summary = "ok", "Выключен; сетевой порт закрыт"
    elif syslog["state"] == "standby":
        syslog_state, syslog_summary = "ok", "Приём приостановлен на standby"
    elif syslog["state"] == "listening":
        syslog_state = "warning" if syslog["last_error"] else "ok"
        syslog_summary = (f"Слушает {syslog['protocol'].upper()} "
                          f"{syslog['bind']}:{syslog['port']}; сохранено {syslog['stored']}")
    elif syslog["state"] == "error":
        syslog_state, syslog_summary = "critical", "Приёмник включен, но сокет не слушает"
    else:
        syslog_state, syslog_summary = "warning", "Ожидается запуск фонового приёмника"
    checks.append(_check(
        "syslog", "Syslog", syslog_state, syslog_summary,
        error=syslog["last_error"], received=syslog["received"],
        stored=syslog["stored"], dropped=syslog["dropped"],
    ))

    backup_error = backups["loop"]["last_error"]
    if backups["overdue"]:
        backup_state = "warning"
        backup_summary = "Автоматическая копия отсутствует или устарела"
    elif backup_error:
        backup_state, backup_summary = "warning", "Последний автоматический запуск завершился ошибкой"
    elif backups["latest"]:
        backup_state = "ok"
        backup_summary = f"Последняя копия: {backups['latest']['created']}"
    else:
        backup_state = "ok"
        backup_summary = "На standby расписание отключено; локальных копий пока нет"
    checks.append(_check(
        "backups", "Резервное копирование", backup_state, backup_summary,
        error=backup_error, overdue=backups["overdue"],
    ))

    tasks = runtime["tasks"]
    stopped = [task for task in tasks if not task["alive"]]
    task_errors = [task for task in tasks if task["last_error"]]
    if stopped:
        runtime_state = "critical"
        runtime_summary = "Остановлены: " + ", ".join(task["label"] for task in stopped[:3])
    elif task_errors:
        runtime_state = "warning"
        runtime_summary = "Есть ошибки последних итераций фоновых задач"
    elif runtime["started"]:
        runtime_state = "ok"
        runtime_summary = f"Запущено задач: {len(tasks)}"
    else:
        runtime_state = "ok"
        runtime_summary = "Фоновые задачи не запускались в этом процессе"
    checks.append(_check("runtime", "Фоновые задачи", runtime_state, runtime_summary))

    cluster_info = {
        "enabled": CLUSTER_ENABLED, "node_id": CLUSTER_NODE_ID, "primary": primary,
        "replication": cluster_replication_status(), "nodes": [],
    }
    if not CLUSTER_ENABLED:
        checks.append(_check("cluster", "HA-кластер", "ok", "Одиночный узел; репликация не требуется"))
    else:
        nodes = cluster_status()
        cluster_info["nodes"] = nodes
        dead_peers = [node for node in nodes if not node["is_me"] and not node["alive"]]
        primary_nodes = [node for node in nodes if node["alive"] and node["is_primary"]]
        if not CLUSTER_PEERS or not CLUSTER_SECRET:
            cluster_state = "critical"
            cluster_summary = "Не заданы CLUSTER_PEERS или CLUSTER_SECRET"
        elif len(primary_nodes) > 1:
            cluster_state = "critical"
            cluster_summary = "Обнаружено несколько активных primary"
        elif not primary and cluster_info["replication"]["stale"]:
            cluster_state = "critical"
            cluster_summary = "Локальная реплика устарела или отсутствует"
        elif dead_peers:
            cluster_state = "warning"
            cluster_summary = "Недоступны соседние узлы: " + ", ".join(
                node["node_id"] for node in dead_peers[:3])
        else:
            cluster_state = "ok"
            cluster_summary = "Узлы и репликация доступны"
        checks.append(_check("cluster", "HA-кластер", cluster_state, cluster_summary))

    git = git_status_info()
    if git.get("dirty"):
        git_state, git_summary = "warning", "Локальные изменения блокируют автоматическое обновление"
    elif git.get("is_repo"):
        git_state = "ok"
        git_summary = f"Ветка {git.get('branch', '?')}; коммит {git.get('commit', '?')}"
    else:
        git_state, git_summary = "ok", "Каталог не является Git-репозиторием; обновление вручную"
    checks.append(_check("git", "Обновления", git_state, git_summary))

    status = "ok"
    if any(item["status"] == "critical" for item in checks):
        status = "critical"
    elif any(item["status"] == "warning" for item in checks):
        status = "warning"
    return {
        "ok": status == "ok", "status": status, "generated_at": datetime.now().strftime(TS_FMT),
        "node": {"id": CLUSTER_NODE_ID, "primary": primary, "cluster_enabled": CLUSTER_ENABLED},
        "checks": checks, "database": database, "monitor": monitor,
        "backups": backups, "runtime": runtime, "cluster": cluster_info, "git": git,
        "syslog": syslog, "last_database_check": _LAST_DATABASE_CHECK,
    }
