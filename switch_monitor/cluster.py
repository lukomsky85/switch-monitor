"""Роль VRRP, HTTP(S)-репликация и ограничения записи на standby."""
from flask import Response
from flask import jsonify
from flask import request
from functools import wraps
from urllib.parse import urlparse
import hashlib
import hmac
import os
import requests
import socket
import sqlite3
import tempfile
import threading
import time
from .config import CLUSTER_ENABLED, CLUSTER_MAX_SNAPSHOT_BYTES, CLUSTER_NODE_ID, CLUSTER_PEERS, CLUSTER_REPLICATION_INTERVAL, CLUSTER_REPLICATION_STALE_AFTER, CLUSTER_REPLICATION_TIMEOUT, CLUSTER_ROLE_FILE, CLUSTER_SECRET, CLUSTER_SWITCHOVER_FILE, CLUSTER_TLS_VERIFY, DB_PATH
from .db import now, q
from .extensions import app
from .state import MONITOR_WAKE, task_heartbeat

_cluster_role_cache = {"role": "UNKNOWN", "ts": 0.0}


_cluster_primary_since = time.monotonic()


_cluster_peer_cache = {}


_cluster_replication_lock = threading.Lock()


_cluster_replication_mono = {"last_attempt": 0.0, "last_success": 0.0}


_cluster_replication = {
    "last_attempt": "", "last_success": "", "last_error": "",
    "source": "", "bytes": 0, "snapshots": 0, "last_snapshot_sha256": "",
}


_cluster_switchover_lock = threading.Lock()


_cluster_switchover_in_progress = False


_cluster_enable_lock = threading.Lock()


@app.before_request
def standby_write_guard():
    """Изменения принимает только primary, иначе локальные БД узлов разойдутся."""
    if request.path in ("/api/cluster/replicate", "/api/cluster/update/apply") and request.method == "POST":
        return None                          # внутренние Bearer endpoints; изменения кода/реплики контролирует primary
    if request.path == "/api/operations/database-check" and request.method == "POST":
        return None                          # query_only integrity_check разрешён и на standby
    if request.method not in ("GET", "HEAD", "OPTIONS") and _cluster_switchover_in_progress:
        msg = "Выполняется контролируемый switchover; изменения временно приостановлены."
        if request.path.startswith("/api/"):
            return jsonify(ok=False, err=msg), 409
        return Response(msg, 409)
    if (request.method in ("GET", "HEAD", "OPTIONS") or not CLUSTER_ENABLED
            or cluster_am_i_primary()):
        return None
    msg = "Этот узел — standby (read-only). Изменения выполняйте через VIP текущего primary."
    if request.path.startswith("/api/"):
        return jsonify(ok=False, err=msg), 409
    return Response(msg, 409)


_CLUSTER_VERSION = "v5-ha-watchdog"


_CLUSTER_STARTED = now()


def _my_ip():
    """Локальный IP-адрес — для отображения в списке узлов."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:  # noqa: BLE001
        return "127.0.0.1"


def _cluster_role():
    """Текущее состояние VRRP. Только файл notify-скрипта keepalived задаёт роль."""
    global _cluster_primary_since
    if not CLUSTER_ENABLED:
        return "MASTER"
    if time.monotonic() - _cluster_role_cache["ts"] < 1:
        return _cluster_role_cache["role"]
    try:
        with open(CLUSTER_ROLE_FILE, encoding="ascii") as f:
            role = f.read(32).strip().upper()
        if role not in ("MASTER", "BACKUP", "FAULT", "STOP", "DELETED"):
            role = "UNKNOWN"
    except (OSError, ValueError):
        role = "UNKNOWN"                 # fail closed: до notify от keepalived не опрашиваем сеть
    previous = _cluster_role_cache["role"]
    _cluster_role_cache.update(role=role, ts=time.monotonic())
    if role != previous and role == "MASTER":
        _cluster_primary_since = time.monotonic()
        MONITOR_WAKE.set()             # не ждём старый интервал сна после повышения standby
    return role


def cluster_am_i_primary():
    """True только на VRRP MASTER. Одиночный узел всегда primary."""
    return not CLUSTER_ENABLED or _cluster_role() == "MASTER"


def cluster_replication_status():
    """Свежесть последнего успешного снимка; на primary входящая реплика не требуется."""
    out = dict(_cluster_replication)
    required = CLUSTER_ENABLED and not cluster_am_i_primary()
    success_ts = _cluster_replication_mono["last_success"]
    attempt_ts = _cluster_replication_mono["last_attempt"]
    age = max(0, int(time.monotonic() - success_ts)) if success_ts else None
    attempt_age = max(0, int(time.monotonic() - attempt_ts)) if attempt_ts else None
    stale = required and (age is None or age > CLUSTER_REPLICATION_STALE_AFTER)
    out.update(
        required=required, age_sec=age, last_attempt_age_sec=attempt_age,
        max_age_sec=CLUSTER_REPLICATION_STALE_AFTER, stale=stale,
        healthy=not stale, in_progress=_cluster_replication_lock.locked(),
    )
    return out


def cluster_auth(f):
    """Отдельная авторизация межузловых запросов, не зависящая от пароля веб-UI."""
    @wraps(f)
    def wrapper(*a, **kw):
        if not CLUSTER_ENABLED or not CLUSTER_SECRET:
            return jsonify(ok=False, err="кластер или CLUSTER_SECRET не настроены"), 503
        supplied = request.headers.get("Authorization", "")
        expected = "Bearer " + CLUSTER_SECRET
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            return jsonify(ok=False, err="недействительный cluster token"), 401
        return f(*a, **kw)
    return wrapper


def _cluster_local_info():
    # updates сам использует cluster, поэтому импорт только при формировании статуса.
    from .updates import git_current_commit
    db_ready = True
    db_error = ""
    try:
        q("SELECT count(*) FROM sqlite_master", one=True)
    except Exception as e:  # noqa: BLE001
        db_ready = False
        db_error = str(e)
    return {
        "node_id": CLUSTER_NODE_ID,
        "hostname": socket.gethostname(),
        "ip": _my_ip(),
        "is_primary": cluster_am_i_primary(),
        "vrrp_role": _cluster_role(),
        "version": _CLUSTER_VERSION,
        "started_at": _CLUSTER_STARTED,
        "git_commit": git_current_commit(),
        "db_ready": db_ready,
        "db_error": db_error,
        "replication": cluster_replication_status(),
    }


def _cluster_get(peer, path, stream=False, timeout=None):
    if not CLUSTER_SECRET:
        raise RuntimeError("CLUSTER_SECRET не задан")
    return requests.get(
        peer.rstrip("/") + path,
        headers={"Authorization": "Bearer " + CLUSTER_SECRET},
        stream=stream,
        timeout=timeout or (3, CLUSTER_REPLICATION_TIMEOUT),
        verify=CLUSTER_TLS_VERIFY,
    )


def _cluster_post(peer, path, timeout=None, payload=None):
    if not CLUSTER_SECRET:
        raise RuntimeError("CLUSTER_SECRET не задан")
    return requests.post(
        peer.rstrip("/") + path,
        headers={"Authorization": "Bearer " + CLUSTER_SECRET},
        json=payload,
        timeout=timeout or (3, CLUSTER_REPLICATION_TIMEOUT * 2 + 15),
        verify=CLUSTER_TLS_VERIFY,
    )


def _cluster_poll_peers(force=False):
    """Обновляет heartbeat; на standby забирает снимок у единственного primary."""
    primary_peers = []
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            r.raise_for_status()
            info = r.json()
            if not info.get("node_id") or info["node_id"] == CLUSTER_NODE_ID:
                raise ValueError("сосед вернул пустой или совпадающий node_id")
            if info.get("db_ready") is False:
                raise ValueError("локальная БД соседа недоступна: " + info.get("db_error", ""))
            info.update(_seen=time.time(), _received=now(), _error="")
            _cluster_peer_cache[peer] = info
            if info.get("is_primary"):
                primary_peers.append(peer)
        except Exception as e:  # noqa: BLE001 — сосед недоступен, локальная БД остаётся рабочей
            old = dict(_cluster_peer_cache.get(peer, {}))
            old["_error"] = str(e)
            _cluster_peer_cache[peer] = old
    if cluster_am_i_primary():
        return False
    if not primary_peers:
        if force:
            _cluster_replication["last_error"] = f"{now()} — доступный primary не найден"
        return False
    if len(primary_peers) > 1:
        _cluster_replication["last_error"] = f"{now()} — несколько primary; репликация приостановлена"
        return False
    return _cluster_replicate(primary_peers[0], force=force)


def _cluster_apply_snapshot(path):
    """Применяет снимок транзакционно, не подменяя файлы работающей WAL-БД."""
    src = sqlite3.connect(path, timeout=30)
    dst = None
    try:
        errors = [r[0] for r in src.execute("PRAGMA integrity_check")]
        if errors != ["ok"]:
            raise ValueError("повреждённый снимок SQLite: " + "; ".join(errors[:3]))
        tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"switches", "settings"}.issubset(tables):
            raise ValueError("снимок не является БД Switch Monitor")
        dst = sqlite3.connect(DB_PATH, timeout=30)
        dst.execute("PRAGMA busy_timeout=30000")
        src.backup(dst)               # Online Backup API: читатели видят старое или новое состояние целиком
        dst.commit()
        local_errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
        if local_errors != ["ok"]:
            raise ValueError("локальная БД после репликации повреждена")
    finally:
        src.close()
        if dst is not None:
            dst.close()


def _cluster_replicate(peer, force=False):
    """Скачивает и применяет снимок; force ждёт текущую репликацию и делает новую."""
    if force:
        acquired = _cluster_replication_lock.acquire(timeout=CLUSTER_REPLICATION_TIMEOUT)
    else:
        acquired = _cluster_replication_lock.acquire(blocking=False)
    if not acquired:
        return False
    tmp = ""
    try:
        if cluster_am_i_primary():
            return False
        _cluster_replication["last_attempt"] = now()
        _cluster_replication_mono["last_attempt"] = time.monotonic()
        fd, tmp = tempfile.mkstemp(prefix=".replica-", dir=os.path.dirname(DB_PATH))
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "wb") as out:
            with _cluster_get(peer, "/api/cluster/snapshot", stream=True) as r:
                r.raise_for_status()
                expected_sha = r.headers.get("X-SHA256", "").lower()
                if len(expected_sha) != 64:
                    raise ValueError("primary не вернул SHA-256 снимка")
                length = int(r.headers.get("Content-Length", "0") or 0)
                if length > CLUSTER_MAX_SNAPSHOT_BYTES:
                    raise ValueError("снимок превышает CLUSTER_MAX_SNAPSHOT_BYTES")
                for chunk in r.iter_content(1024 * 1024):
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > CLUSTER_MAX_SNAPSHOT_BYTES:
                        raise ValueError("поток снимка превышает установленный лимит")
                    out.write(chunk)
                    digest.update(chunk)
        if not size or not hmac.compare_digest(digest.hexdigest(), expected_sha):
            raise ValueError("SHA-256 снимка не совпал")
        _cluster_replication.update(source=peer, bytes=size, last_error="")
        if digest.hexdigest() == _cluster_replication["last_snapshot_sha256"]:
            _cluster_replication["last_success"] = now()
            _cluster_replication_mono["last_success"] = time.monotonic()
            return True
        if not cluster_am_i_primary():
            _cluster_apply_snapshot(tmp)
            _cluster_replication.update(
                last_success=now(), last_error="", last_snapshot_sha256=digest.hexdigest(),
                snapshots=_cluster_replication["snapshots"] + 1)
            _cluster_replication_mono["last_success"] = time.monotonic()
            print(f"cluster: реплика от {peer} применена ({size} байт)")
            return True
        return False
    except Exception as e:  # noqa: BLE001 — ошибка репликации не должна остановить standby
        _cluster_replication["last_error"] = f"{now()} — {e}"
        print("cluster replication error:", e)
        return False
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        _cluster_replication_lock.release()


def cluster_status():
    """Локальный узел + последнее состояние HTTP-соседей, без записей в БД."""
    me = _cluster_local_info()
    me.update(last_heartbeat=now(), age_sec=0, alive=True, is_me=True,
              error=me.get("db_error", ""))
    out = [me]
    alive_ttl = max(15, CLUSTER_REPLICATION_INTERVAL * 3)
    for peer in CLUSTER_PEERS:
        cached = dict(_cluster_peer_cache.get(peer, {}))
        seen = cached.get("_seen", 0)
        age = max(0, int(time.time() - seen)) if seen else -1
        out.append({
            "node_id": cached.get("node_id") or urlparse(peer).netloc,
            "hostname": cached.get("hostname") or urlparse(peer).hostname or peer,
            "ip": cached.get("ip") or urlparse(peer).hostname or "",
            "last_heartbeat": cached.get("_received", ""),
            "age_sec": age,
            "is_primary": bool(cached.get("is_primary")),
            "vrrp_role": cached.get("vrrp_role", "UNKNOWN"),
            "alive": age >= 0 and age < alive_ttl,
            "is_me": False,
            "version": cached.get("version", ""),
            "started_at": cached.get("started_at", ""),
            "git_commit": cached.get("git_commit", ""),
            "db_ready": cached.get("db_ready", False),
            "db_error": cached.get("db_error", ""),
            "replication": cached.get("replication", {}),
            "error": cached.get("_error", ""),
        })
    return out


def cluster_switchover_target():
    """Живой VRRP BACKUP с читаемой БД и свежей репликой; heartbeat запрашивается заново."""
    if not CLUSTER_PEERS:
        raise RuntimeError("не настроен ни один соседний узел")
    candidates = []
    errors = []
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            r.raise_for_status()
            info = r.json()
            node = info.get("node_id") or urlparse(peer).netloc
            if info.get("is_primary"):
                raise RuntimeError(f"{node} тоже сообщает PRIMARY — обнаружен split-brain")
            if info.get("vrrp_role") != "BACKUP":
                raise RuntimeError(f"{node} имеет состояние {info.get('vrrp_role', 'UNKNOWN')}, нужно BACKUP")
            if not info.get("db_ready"):
                raise RuntimeError(f"{node}: локальная БД не готова")
            replication = info.get("replication") or {}
            if replication.get("stale") or not replication.get("healthy"):
                age = replication.get("age_sec")
                age_text = "копии ещё не было" if age is None else f"возраст {age} с"
                raise RuntimeError(f"{node}: реплика устарела ({age_text})")
            candidates.append((peer, info))
        except Exception as e:  # noqa: BLE001
            if "split-brain" in str(e):
                raise
            errors.append(str(e))
    if not candidates:
        raise RuntimeError("нет готового standby: " + "; ".join(errors))
    candidates.sort(key=lambda item: item[1]["replication"].get("age_sec")
                    if item[1]["replication"].get("age_sec") is not None else 10 ** 9)
    return candidates[0]


def cluster_force_peer_sync(peer):
    """Standby обязан получить новый снимок непосредственно перед освобождением primary."""
    r = _cluster_post(peer, "/api/cluster/replicate")
    try:
        info = r.json()
    except ValueError:
        info = {}
    if r.status_code != 200 or not info.get("ok"):
        raise RuntimeError("принудительная репликация не удалась: " +
                           (info.get("err") or f"HTTP {r.status_code}"))
    replication = info.get("replication") or {}
    if replication.get("stale") or not replication.get("healthy"):
        raise RuntimeError("standby после синхронизации всё ещё имеет устаревшую реплику")
    return info


def cluster_release_primary():
    """Плановый switchover: track-script keepalived временно уводит узел в FAULT."""
    if not CLUSTER_ENABLED or not cluster_am_i_primary():
        return False
    fd, tmp = tempfile.mkstemp(prefix=".switchover-", dir=os.path.dirname(DB_PATH))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(now() + "\n")
        os.replace(tmp, CLUSTER_SWITCHOVER_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return True


def cluster_loop():
    while True:
        task_heartbeat("cluster")
        try:
            _cluster_poll_peers()
        except Exception as e:  # noqa: BLE001
            task_heartbeat("cluster", str(e))
            print("cluster peer error:", e)
        time.sleep(CLUSTER_REPLICATION_INTERVAL)
