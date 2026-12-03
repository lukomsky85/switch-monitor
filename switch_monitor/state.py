"""Разделяемые примитивы синхронизации и состояние фоновых задач."""
from datetime import datetime
import re
import threading
import time

MONITOR_WAKE = threading.Event()

_TASKS = {}
_TASKS_LOCK = threading.Lock()
_TELEGRAM_TOKEN_URL = re.compile(r"(https?://api\.telegram\.org/bot)[^/\s]+", re.IGNORECASE)
_URL_CREDENTIALS = re.compile(r"\b((?:https?|socks5)://)[^\s/@]+@", re.IGNORECASE)


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe_task_error(error):
    """Ошибки задач не должны переносить токены и пароли из URL в интерфейс."""
    text = str(error or "").strip()
    text = _TELEGRAM_TOKEN_URL.sub(r"\1[скрыто]", text)
    text = _URL_CREDENTIALS.sub(r"\1", text)
    return text[:500]


def register_task(name, label, thread):
    with _TASKS_LOCK:
        _TASKS[name] = {
            "name": name, "label": label, "thread": thread,
            "started_at": _now(), "started_monotonic": time.monotonic(),
            "last_heartbeat": "", "last_heartbeat_monotonic": 0.0,
            "last_error": "", "finished_at": "", "stopped": False,
        }


def task_heartbeat(name, error=""):
    """Вызывается циклом на каждой итерации; следующая итерация очищает старую ошибку."""
    with _TASKS_LOCK:
        task = _TASKS.get(name)
        if not task or task["stopped"]:
            return
        task["last_heartbeat"] = _now()
        task["last_heartbeat_monotonic"] = time.monotonic()
        task["last_error"] = _safe_task_error(error)


def task_stopped(name, error=""):
    with _TASKS_LOCK:
        task = _TASKS.get(name)
        if not task:
            return
        task["stopped"] = True
        task["finished_at"] = _now()
        if error:
            task["last_error"] = _safe_task_error(error)


def task_snapshot():
    """JSON-совместимый снимок без объекта Thread и без внутренних monotonic-полей."""
    with _TASKS_LOCK:
        rows = [dict(item) for item in _TASKS.values()]
    current = time.monotonic()
    out = []
    for item in rows:
        thread = item.pop("thread", None)
        heartbeat_mono = item.pop("last_heartbeat_monotonic", 0.0)
        item.pop("started_monotonic", None)
        stopped = item.pop("stopped", False)
        item["alive"] = bool(thread and thread.is_alive()) and not stopped
        item["state"] = "running" if item["alive"] else "stopped"
        item["heartbeat_age_sec"] = (
            max(0, int(current - heartbeat_mono)) if heartbeat_mono else None)
        out.append(item)
    return out
