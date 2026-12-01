"""Создание, хранение и безопасное восстановление резервных копий."""
from datetime import datetime
import gzip
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from .cluster import _cluster_apply_snapshot, cluster_am_i_primary
from .config import BACKUP_CATEGORIES, BACKUP_DIR, BACKUP_INTERVAL_HOURS, BACKUP_KEEP_WEEKLY, BACKUP_NAME_RE, DB_PATH, TS_FMT

_backup_lock = threading.RLock()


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
    return out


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
        try:
            if cluster_am_i_primary():
                latest = _newest_backup("daily")
                if not latest or time.time() - os.path.getmtime(latest) >= BACKUP_INTERVAL_HOURS * 3600:
                    create_backup("daily", "auto")
        except Exception as e:  # noqa: BLE001
            print("backup error:", e)
        time.sleep(60)
