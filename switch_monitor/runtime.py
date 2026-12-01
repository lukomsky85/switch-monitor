"""Однократный запуск фоновых задач приложения."""
import threading
from .backups import backup_loop
from .cluster import cluster_am_i_primary, cluster_loop
from .config import CLUSTER_ENABLED, CLUSTER_NODE_ID, CLUSTER_PEERS, CLUSTER_SECRET
from .db import init_db
from .monitoring import monitor_loop
from .network import clients_loop, fdb_loop, trap_loop
from .reports import daily_report_loop, tg_bot_loop
from .updates import update_loop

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
