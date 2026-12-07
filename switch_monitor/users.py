"""Пользователи, PBKDF2-хэши паролей и серверные сессии."""
from datetime import datetime, timedelta
import base64
import hashlib
import hmac
import os
import secrets

from .config import TS_FMT, WEB_PASS, WEB_USER
from .db import now, q
from .ratelimit import auth_slot

ROLES = ("admin", "operator", "viewer")
ROLE_LABELS = {
    "admin": "Администратор",
    "operator": "Оператор",
    "viewer": "Наблюдатель",
}
ROLE_LEVELS = {"viewer": 1, "operator": 2, "admin": 3}
PBKDF2_ITERATIONS = 600_000
SESSION_COOKIE = "sm_session"
SESSION_IDLE_SECONDS = max(300, int(os.environ.get("SESSION_IDLE_HOURS", "12")) * 3600)
SESSION_ABSOLUTE_SECONDS = max(3600, int(os.environ.get("SESSION_DAYS", "7")) * 86400)
SESSION_TOUCH_SECONDS = 60


def _ts(value):
    return value.strftime(TS_FMT)


def hash_password(password, iterations=PBKDF2_ITERATIONS):
    """PBKDF2-HMAC-SHA256 с отдельной случайной солью; пароль в БД не хранится."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.urlsafe_b64encode(salt).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(digest).decode("ascii").rstrip("="),
    )


def verify_password(password, encoded):
    try:
        algorithm, iterations, salt_text, digest_text = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations)
        if not 100_000 <= iterations <= 5_000_000:
            return False
        decode = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        salt, expected = decode(salt_text), decode(digest_text)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (AttributeError, TypeError, ValueError):
        return False


def validate_username(username):
    username = (username or "").strip()
    if not 3 <= len(username) <= 64:
        raise ValueError("Логин должен содержать от 3 до 64 символов")
    if not all(ch.isalnum() or ch in "_.@-" for ch in username):
        raise ValueError("В логине допустимы буквы, цифры и символы . _ @ -")
    return username


def validate_new_password(password):
    if not 12 <= len(password or "") <= 128:
        raise ValueError("Новый пароль должен содержать от 12 до 128 символов")
    return password


def user_by_name(username):
    return q("SELECT * FROM users WHERE username=? COLLATE NOCASE",
             ((username or "").strip(),), one=True)


def user_by_id(user_id):
    return q("SELECT * FROM users WHERE id=?", (user_id,), one=True)


def authenticate(username, password):
    user = user_by_name(username)
    # Даже при неизвестном логине выполняем PBKDF2, чтобы не раскрывать его временем ответа.
    encoded = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
    with auth_slot():                 # ограничивает число одновременных дорогих PBKDF2
        valid = verify_password(password or "", encoded)
    if not user or not user["enabled"] or not valid:
        return None
    return user


_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-constant-time-check")


def bootstrap_admin():
    """Однократно переносит прежнюю пару WEB_USER/WEB_PASS в первого администратора."""
    if q("SELECT 1 FROM users LIMIT 1", one=True):
        return
    # Прежний WEB_USER мог не соответствовать правилам для новых учётных записей;
    # миграция не должна мешать запуску существующей установки.
    username = (WEB_USER or "admin").strip()[:64] or "admin"
    q("INSERT INTO users(username,password_hash,role,enabled,created_at,updated_at) "
      "VALUES(?,?, 'admin',1,?,?)",
      (username, hash_password(WEB_PASS), now(), now()))


def create_user(username, password, role):
    username = validate_username(username)
    validate_new_password(password)
    if role not in ROLES:
        raise ValueError("Неизвестная роль")
    ts = now()
    q("INSERT INTO users(username,password_hash,role,enabled,created_at,updated_at) VALUES(?,?,?,1,?,?)",
      (username, hash_password(password), role, ts, ts))
    return user_by_name(username)


def update_user(user_id, role, enabled, password=""):
    user = user_by_id(user_id)
    if not user:
        raise ValueError("Пользователь не найден")
    if role not in ROLES:
        raise ValueError("Неизвестная роль")
    if password:
        validate_new_password(password)
        q("UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
          (hash_password(password), now(), user_id))
    q("UPDATE users SET role=?,enabled=?,updated_at=? WHERE id=?",
      (role, 1 if enabled else 0, now(), user_id))
    return user_by_id(user_id)


def change_password(user_id, new_password):
    validate_new_password(new_password)
    q("UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
      (hash_password(new_password), now(), user_id))


def active_admin_count(exclude_id=None):
    if exclude_id is None:
        return q("SELECT COUNT(*) n FROM users WHERE role='admin' AND enabled=1", one=True)["n"]
    return q("SELECT COUNT(*) n FROM users WHERE role='admin' AND enabled=1 AND id<>?",
             (exclude_id,), one=True)["n"]


def _token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def create_session(user, ip="", user_agent=""):
    token = secrets.token_urlsafe(32)
    created = datetime.now().replace(microsecond=0)
    q("INSERT INTO sessions(token_hash,user_id,created_at,last_seen,expires_at,absolute_expires_at,ip,user_agent) "
      "VALUES(?,?,?,?,?,?,?,?)",
      (_token_hash(token), user["id"], _ts(created), _ts(created),
       _ts(created + timedelta(seconds=SESSION_IDLE_SECONDS)),
       _ts(created + timedelta(seconds=SESSION_ABSOLUTE_SECONDS)),
       (ip or "")[:64], (user_agent or "")[:300]))
    q("UPDATE users SET last_login=? WHERE id=?", (_ts(created), user["id"]))
    return token, created + timedelta(seconds=SESSION_ABSOLUTE_SECONDS)


def session_user(token):
    if not token:
        return None
    current = datetime.now().replace(microsecond=0)
    row = q("SELECT s.id session_id,s.last_seen,s.expires_at,s.absolute_expires_at,"
            "u.id,u.username,u.role,u.enabled,u.created_at,u.updated_at,u.last_login "
            "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
            (_token_hash(token),), one=True)
    if not row:
        return None
    if (not row["enabled"] or row["expires_at"] <= _ts(current)
            or row["absolute_expires_at"] <= _ts(current)):
        q("DELETE FROM sessions WHERE id=?", (row["session_id"],))
        return None
    # Не создаём запись в SQLite при каждом пятисекундном обновлении графиков.
    if (current - datetime.strptime(row["last_seen"], TS_FMT)).total_seconds() >= SESSION_TOUCH_SECONDS:
        q("UPDATE sessions SET last_seen=?,expires_at=? WHERE id=?",
          (_ts(current), _ts(current + timedelta(seconds=SESSION_IDLE_SECONDS)), row["session_id"]))
    return row


def revoke_session(token):
    if token:
        q("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))


def revoke_other_sessions(user_id, current_token=None):
    if current_token:
        q("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, _token_hash(current_token)))
    else:
        q("DELETE FROM sessions WHERE user_id=?", (user_id,))


def revoke_user_sessions(user_id):
    q("DELETE FROM sessions WHERE user_id=?", (user_id,))


def list_sessions(user_id):
    current = _ts(datetime.now())
    return q("SELECT id,created_at,last_seen,expires_at,absolute_expires_at,ip,user_agent "
             "FROM sessions WHERE user_id=? AND expires_at>? AND absolute_expires_at>? "
             "ORDER BY last_seen DESC", (user_id, current, current))


def cleanup_auth_tables():
    current = _ts(datetime.now())
    q("DELETE FROM sessions WHERE expires_at<=? OR absolute_expires_at<=?", (current, current))
    cutoff = _ts(datetime.now() - timedelta(days=30))
    q("DELETE FROM login_attempts WHERE ts<?", (cutoff,))
    q("DELETE FROM audit_log WHERE ts<?", (_ts(datetime.now() - timedelta(days=180)),))
