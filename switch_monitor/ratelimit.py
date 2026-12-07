"""Ограничение подбора паролей для всех способов входа и защита от CPU-DoS через PBKDF2."""
import os
import threading
from datetime import datetime, timedelta

from .config import TS_FMT
from .db import q

LOGIN_MAX_ATTEMPTS = max(3, int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5")))
LOGIN_WINDOW_MINUTES = max(1, int(os.environ.get("LOGIN_WINDOW_MINUTES", "15")))
# Лимит неудач с одного IP по ВСЕМ логинам: перебор разных имён не обходит ограничение.
LOGIN_MAX_ATTEMPTS_PER_IP = max(
    LOGIN_MAX_ATTEMPTS, int(os.environ.get("LOGIN_MAX_ATTEMPTS_PER_IP", str(LOGIN_MAX_ATTEMPTS * 4))))
# PBKDF2 с 600 000 итераций дорог: одновременно считаем не больше N проверок пароля.
AUTH_CONCURRENCY = max(1, int(os.environ.get("AUTH_CONCURRENCY", "2")))
AUTH_WAIT_SECONDS = 3.0

_slots = threading.BoundedSemaphore(AUTH_CONCURRENCY)


class AuthBusy(RuntimeError):
    """Все слоты проверки паролей заняты; запрос нужно повторить позже."""


class auth_slot:
    def __enter__(self):
        if not _slots.acquire(timeout=AUTH_WAIT_SECONDS):
            raise AuthBusy("проверка паролей перегружена")
        return self

    def __exit__(self, *exc):
        _slots.release()
        return False


def normalize(username):
    return (username or "").strip().lower()[:64]


def _cutoff():
    return (datetime.now() - timedelta(minutes=LOGIN_WINDOW_MINUTES)).strftime(TS_FMT)


def is_blocked(username, ip, max_user=None, max_ip=None):
    max_user = LOGIN_MAX_ATTEMPTS if max_user is None else max_user
    max_ip = max(max_user, LOGIN_MAX_ATTEMPTS_PER_IP) if max_ip is None else max_ip
    row = q("SELECT COALESCE(SUM(username=?),0) per_user, COUNT(*) per_ip "
            "FROM login_attempts WHERE ip=? AND ts>=?",
            (normalize(username), ip or "", _cutoff()), one=True)
    return row["per_user"] >= max_user or row["per_ip"] >= max_ip


def record_failure(username, ip):
    q("INSERT INTO login_attempts(username,ip,ts) VALUES(?,?,?)",
      (normalize(username), ip or "", datetime.now().strftime(TS_FMT)))


def clear_failures(username, ip):
    q("DELETE FROM login_attempts WHERE username=? AND ip=?", (normalize(username), ip or ""))
