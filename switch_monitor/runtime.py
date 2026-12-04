"""Однократный запуск фоновых задач приложения и учёт их состояния."""
import threading
from .backups import backup_loop
from .cluster import cluster_am_i_primary, cluster_loop
from .config import CLUSTER_ENABLED, CLUSTER_NODE_ID, CLUSTER_PEERS, CLUSTER_SECRET
from .db import init_db
from .monitoring import monitor_loop
from .network import clients_loop, fdb_loop, trap_loop
from .reports import daily_report_loop, tg_bot_loop
from .state import register_task, task_snapshot, task_stopped
from .syslog import syslog_loop
from .topology_map import topology_loop
from .updates import update_loop

_background_start_lock = threading.Lock()


_background_started = False


def _task_runner(name, target):
    """Необработанный выход из цикла становится виден в эксплуатационной сводке."""
    try:
        target()
    except Exception as exc:  # noqa: BLE001 — последний рубеж диагностики потока
        task_stopped(name, str(exc))
        print(f"background task {name} stopped: {exc}")
    else:
        task_stopped(name)


def _start_task(name, label, target):
    thread = threading.Thread(
        target=_task_runner, args=(name, target), name=f"sm-{name}", daemon=True)
    register_task(name, label, thread)
    thread.start()


def runtime_status():
    return {"started": _background_started, "tasks": task_snapshot()}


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
            _start_task("cluster", "HA-репликация и heartbeat", cluster_loop)
        _start_task("monitor", "Опрос устройств и портов", monitor_loop)
        _start_task("clients", "Интеграция MikroTik", clients_loop)
        _start_task("fdb", "MAC-таблицы и обнаружение петель", fdb_loop)
        _start_task("topology", "Топология LLDP/CDP и MAC-связи", topology_loop)
        _start_task("telegram_bot", "Telegram-бот", tg_bot_loop)
        _start_task("daily_report", "Ежедневный отчёт", daily_report_loop)
        _start_task("snmp_traps", "Приём SNMP traps", trap_loop)
        _start_task("syslog", "Приём Syslog", syslog_loop)
        _start_task("backups", "Автоматические резервные копии", backup_loop)
        _start_task("updates", "Проверка Git-обновлений", update_loop)
