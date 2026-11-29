"""Production-запуск Switch Monitor: один worker сохраняет HA-состояние и блокировки."""
import os

bind = f"0.0.0.0:{int(os.environ.get('PORT', '8080'))}"
worker_class = "gthread"
workers = 1
threads = max(4, int(os.environ.get("GUNICORN_THREADS", "8")))
# Общее обновление кластера последовательно ждёт перезапуск standby.
timeout = max(120, int(os.environ.get("GUNICORN_TIMEOUT", "600")))
graceful_timeout = 30
keep_alive = 5
errorlog = "-"
accesslog = None
preload_app = False


def post_worker_init(worker):
    """Запускается внутри worker после fork, поэтому фоновые потоки не дублируются."""
    from app import start_background_threads
    start_background_threads()
