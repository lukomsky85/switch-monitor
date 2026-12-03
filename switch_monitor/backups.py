"""Создание, хранение и безопасное восстановление резервных копий."""
from datetime import datetime
import gzip
import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from .cluster import _cluster_apply_snapshot, cluster_am_i_primary
from .config import BACKUP_CATEGORIES, BACKUP_DIR, BACKUP_INTERVAL_HOURS, BACKUP_KEEP_WEEKLY, BACKUP_NAME_RE, DB_PATH, TS_FMT
from .db import q
from .state import task_heartbeat

_backup_lock = threading.RLock()
_backup_loop_state = {"last_attempt": "", "last_success": "", "last_error": ""}


def _backup_file(category, name):
    """Безопасный путь к существующей копии без возможности path traversal."""
    if category not in BACKUP_CATEGORIES or not BACKUP_NAME_RE.fullmatch(name):
        raise ValueError("некорректное имя резервной копии")
    root = os.path.realpath(os.path.join(BACKUP_DIR, category))
    path = os.path.realpath(os.path.join(root, name))
    if os.path.dirname(path) != root:
        raise ValueError("некорректное имя резервной копии")
    if not os.path.isfile(path):
        raise FileNotFoundError("резервная копия не найдена")
    return path


def _prune_backups_locked(category):
    keep = BACKUP_CATEGORIES[category]
    directory = os.path.join(BACKUP_DIR, category)
    files = [os.path.join(directory, n) for n in os.listdir(directory)
             if BACKUP_NAME_RE.fullmatch(n)]
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    for path in files[keep:]:
        try:
            os.unlink(path)
        except OSError:
            pass


def _newest_backup(category):
    directory = os.path.join(BACKUP_DIR, category)
    try:
        files = [os.path.join(directory, n) for n in os.listdir(directory)
                 if BACKUP_NAME_RE.fullmatch(n)]
    except OSError:
        return None
    return max(files, key=os.path.getmtime) if files else None


def _format_bytes(size):
    value = float(size)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if value < 1024 or unit == "ГБ":
            return f"{value:.0f} {unit}" if unit == "Б" else f"{value:.1f} {unit}"
        value /= 1024


def list_backups():
    out = []
    for category in BACKUP_CATEGORIES:
        directory = os.path.join(BACKUP_DIR, category)
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if not BACKUP_NAME_RE.fullmatch(name):
                continue
            path = os.path.join(directory, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            out.append({
                "id": f"{category}/{name}", "category": category, "name": name,
                "size": st.st_size, "size_human": _format_bytes(st.st_size),
                "created": datetime.fromtimestamp(st.st_mtime).strftime(TS_FMT),
                "age_sec": max(0, int(time.time() - st.st_mtime)),
            })
    out.sort(key=lambda b: b["created"], reverse=True)
    checks = {r["backup_id"]: dict(r) for r in q("SELECT * FROM backup_checks")}
    for item in out:
        check = checks.get(item["id"])
        if check:
            check["ok"] = bool(check["ok"])
            item["verification"] = check
    return out


def verify_backup(category, name):
    """Проверяет gzip и SQLite во временном файле, не изменяя рабочую БД."""
    backup_id = f"{category}/{name}"
    result = {
        "id": backup_id, "ok": False, "checked_at": datetime.now().strftime(TS_FMT),
        "sha256": "", "uncompressed_bytes": 0, "counts": {}, "error": "",
    }
    with _backup_lock:
        path = _backup_file(category, name)
        fd, tmp = tempfile.mkstemp(prefix=".verify-", dir=BACKUP_DIR)
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as raw:
                for chunk in iter(lambda: raw.read(1024 * 1024), b""):
                    digest.update(chunk)
            result["sha256"] = digest.hexdigest()
            # Сначала передаём fd файловому объекту: даже ошибка gzip не оставит
            # открытый дескриптор временного файла.
            with os.fdopen(fd, "wb") as raw:
                with gzip.open(path, "rb") as packed:
                    while True:
                        chunk = packed.read(1024 * 1024)
                        if not chunk:
                            break
                        result["uncompressed_bytes"] += len(chunk)
                        raw.write(chunk)
            c = sqlite3.connect(tmp, timeout=30)
            try:
                errors = [r[0] for r in c.execute("PRAGMA integrity_check")]
                if errors != ["ok"]:
                    raise ValueError("integrity_check: " + "; ".join(errors[:3]))
                tables = {r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"switches", "settings"}.issubset(tables):
                    raise ValueError("архив не является резервной копией Switch Monitor")
                for table in ("switches", "users", "clients", "port_incidents"):
                    if table in tables:
                        result["counts"][table] = int(c.execute(
                            f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            finally:
                c.close()
            result["ok"] = True
        except Exception as exc:  # noqa: BLE001 — результат проверки показываем администратору
            result["error"] = str(exc)[:500]
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    q("""INSERT INTO backup_checks(
        backup_id,category,name,checked_at,ok,error,sha256,uncompressed_bytes)
        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(backup_id) DO UPDATE SET
        checked_at=excluded.checked_at,ok=excluded.ok,error=excluded.error,
        sha256=excluded.sha256,uncompressed_bytes=excluded.uncompressed_bytes""",
      (backup_id, category, name, result["checked_at"], int(result["ok"]),
       result["error"], result["sha256"], result["uncompressed_bytes"]))
    return result


def backup_status():
    """Состояние расписания и последней копии; сами файлы между узлами не реплицируются."""
    items = list_backups()
    latest = items[0] if items else None
    latest_daily = next((item for item in items if item["category"] == "daily"), None)
    primary = cluster_am_i_primary()
    max_age = BACKUP_INTERVAL_HOURS * 3600
    overdue = bool(primary and (
        latest_daily is None or latest_daily["age_sec"] > max_age + 300))
    return {
        "primary": primary, "total": len(items), "latest": latest,
        "latest_daily": latest_daily, "interval_hours": BACKUP_INTERVAL_HOURS,
        "overdue": overdue, "loop": dict(_backup_loop_state),
    }


def create_backup(category="manual", reason="manual"):
    """Согласованный SQLite online-backup, gzip и атомарная публикация файла."""
    if category not in ("daily", "manual"):
        raise ValueError("некорректная категория резервной копии")
    reason = re.sub(r"[^a-z0-9-]", "", reason.lower())[:24] or "manual"
    with _backup_lock:
        directory = os.path.join(BACKUP_DIR, category)
        os.makedirs(directory, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        name = f"switch-monitor-{stamp}-{reason}.db.gz"
        final = os.path.join(directory, name)
        fd_db, tmp_db = tempfile.mkstemp(prefix=".backup-db-", dir=BACKUP_DIR)
        os.close(fd_db)
        fd_gz, tmp_gz = tempfile.mkstemp(prefix=".backup-gz-", dir=BACKUP_DIR)
        os.close(fd_gz)
        try:
            src = sqlite3.connect(DB_PATH, timeout=30)
            dst = sqlite3.connect(tmp_db)
            try:
                src.backup(dst)
                dst.commit()
                errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
                if errors != ["ok"]:
                    raise ValueError("integrity_check: " + "; ".join(errors[:3]))
            finally:
                dst.close()
                src.close()
            with open(tmp_db, "rb") as raw, gzip.open(tmp_gz, "wb", compresslevel=6) as packed:
                shutil.copyfileobj(raw, packed, 1024 * 1024)
            os.replace(tmp_gz, final)
            _prune_backups_locked(category)
            if category == "daily" and BACKUP_KEEP_WEEKLY:
                weekly = _newest_backup("weekly")
                if not weekly or time.time() - os.path.getmtime(weekly) >= 7 * 86400:
                    weekly_dir = os.path.join(BACKUP_DIR, "weekly")
                    os.makedirs(weekly_dir, exist_ok=True)
                    shutil.copy2(final, os.path.join(weekly_dir, name))
                    _prune_backups_locked("weekly")
            print(f"backup: создана копия {category}/{name}")
            return next(b for b in list_backups() if b["id"] == f"{category}/{name}")
        finally:
            for path in (tmp_db, tmp_gz):
                try:
                    os.unlink(path)
                except OSError:
                    pass


def restore_backup(category, name):
    """Перед восстановлением создаёт спасательную копию текущего состояния."""
    with _backup_lock:
        path = _backup_file(category, name)
        os.makedirs(BACKUP_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".restore-", dir=BACKUP_DIR)
        try:
            # Сначала распаковываем выбранную копию: retention спасательной копии
            # может удалить исходный файл, но не повлияет на уже подготовленный снимок.
            with gzip.open(path, "rb") as packed, os.fdopen(fd, "wb") as raw:
                shutil.copyfileobj(packed, raw, 1024 * 1024)
            safety = create_backup("manual", "pre-restore")
            _cluster_apply_snapshot(tmp)       # включает integrity_check и проверку таблиц
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print(f"backup: восстановлена копия {category}/{name}")
    return safety


def backup_loop():
    """Первый запуск через 20 секунд, далее проверка расписания раз в минуту."""
    time.sleep(20)
    while True:
        task_heartbeat("backups")
        _backup_loop_state["last_attempt"] = datetime.now().strftime(TS_FMT)
        try:
            if cluster_am_i_primary():
                latest = _newest_backup("daily")
                if not latest or time.time() - os.path.getmtime(latest) >= BACKUP_INTERVAL_HOURS * 3600:
                    created = create_backup("daily", "auto")
                    _backup_loop_state.update(
                        last_success=created["created"], last_error="")
        except Exception as e:  # noqa: BLE001
            _backup_loop_state["last_error"] = f"{datetime.now().strftime(TS_FMT)} — {e}"[:500]
            task_heartbeat("backups", str(e))
            print("backup error:", e)
        time.sleep(60)
