"""Веб-маршруты: cluster."""
from flask import Response
from flask import jsonify
from flask import request
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import stat
import tempfile
from .. import cluster as cluster_service
from ..cluster import _cluster_enable_lock, _cluster_local_info, _cluster_poll_peers, _cluster_replication, _cluster_switchover_lock, cluster_am_i_primary, cluster_auth, cluster_force_peer_sync, cluster_release_primary, cluster_replication_status, cluster_status, cluster_switchover_target
from ..config import CLUSTER_ENABLED, CLUSTER_ENABLE_HELPER, CLUSTER_ENABLE_PATH_UNIT, CLUSTER_ENABLE_REQUEST, CLUSTER_ENABLE_STATUS, CLUSTER_MAX_SNAPSHOT_BYTES, CLUSTER_NODE_ID, CLUSTER_REPLICATION_INTERVAL, CLUSTER_REPLICATION_STALE_AFTER, DB_PATH
from ..db import now
from ..extensions import app
from ..notifications import notify
from ..security import admin_required
from ..updates import _trigger_restart, git_apply_update

def cluster_enable_available():
    """Root-helper должен быть root-owned и не доступен веб-пользователю на запись."""
    try:
        st = os.stat(CLUSTER_ENABLE_HELPER)
        return (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_mode & 0o111
                and not st.st_mode & 0o022 and os.path.isfile(CLUSTER_ENABLE_PATH_UNIT))
    except OSError:
        return False


def cluster_enable_status():
    out = {"state": "idle", "message": "", "updated": "",
           "available": cluster_enable_available(), "restarting": False}
    try:
        with open(CLUSTER_ENABLE_STATUS, encoding="utf-8") as f:
            data = json.loads(f.read(32768))
        if isinstance(data, dict):
            for key in ("state", "message", "updated", "vip", "prefix", "restarting"):
                if key in data:
                    out[key] = data[key]
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        out.update(state="error", message="Не удалось прочитать состояние включения кластера")
    if os.path.lexists(CLUSTER_ENABLE_REQUEST) and out["state"] != "running":
        out.update(state="queued", message="Запрос передан системной службе")
    return out


def _cluster_enable_status_write(state, message):
    directory = os.path.dirname(CLUSTER_ENABLE_STATUS)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cluster-enable-status-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"state": state, "message": message, "updated": now()}, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CLUSTER_ENABLE_STATUS)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _cluster_enable_params(data):
    if not isinstance(data, dict):
        raise ValueError("передайте параметры в JSON")
    try:
        vip_addr = ipaddress.IPv4Address(str(data.get("vip", "")).strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError("укажите корректный IPv4-адрес VIP") from exc
    if vip_addr.is_unspecified or vip_addr.is_loopback or vip_addr.is_multicast:
        raise ValueError("VIP должен быть unicast-адресом локальной сети")
    try:
        prefix = int(data.get("prefix", 24))
        router_id = int(data.get("router_id", 51))
    except (TypeError, ValueError) as exc:
        raise ValueError("маска и VRID должны быть числами") from exc
    if not 1 <= prefix <= 32:
        raise ValueError("маска должна быть в диапазоне 1–32")
    if not 1 <= router_id <= 255:
        raise ValueError("VRID должен быть в диапазоне 1–255")
    iface = str(data.get("interface", "")).strip()
    if iface and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", iface):
        raise ValueError("некорректное имя сетевого интерфейса")
    peer = str(data.get("peer_ip", "")).strip()
    if peer:
        try:
            peer_addr = ipaddress.IPv4Address(peer)
        except ipaddress.AddressValueError as exc:
            raise ValueError("укажите корректный IPv4-адрес standby") from exc
        if peer_addr == vip_addr:
            raise ValueError("IP standby не должен совпадать с VIP")
        peer = str(peer_addr)
    return {"vip": str(vip_addr), "prefix": prefix, "router_id": router_id,
            "interface": iface, "peer_ip": peer}


@app.route("/api/cluster/enable/status")
@admin_required
def api_cluster_enable_status():
    return jsonify(ok=True, **cluster_enable_status())


@app.route("/api/cluster/enable", methods=["POST"])
@admin_required
def api_cluster_enable():
    if CLUSTER_ENABLED:
        return jsonify(ok=False, err="кластер уже включён"), 409
    if not cluster_enable_available():
        return jsonify(ok=False, err="Системный помощник не установлен. Один раз обновите установку новым install.sh, затем повторите включение."), 503
    if not _cluster_enable_lock.acquire(blocking=False):
        return jsonify(ok=False, err="другой запрос на включение уже обрабатывается"), 409
    try:
        state = cluster_enable_status()
        if state.get("state") == "running" or os.path.lexists(CLUSTER_ENABLE_REQUEST):
            return jsonify(ok=False, err="включение кластера уже выполняется"), 409
        try:
            data = request.get_json(silent=True)
            if data is None:
                data = request.form.to_dict()
            params = _cluster_enable_params(data)
        except ValueError as exc:
            return jsonify(ok=False, err=str(exc)), 400
        _cluster_enable_status_write("queued", "Запрос передан системной службе")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(CLUSTER_ENABLE_REQUEST, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(params, f, ensure_ascii=False)
        except Exception:
            _cluster_enable_status_write("error", "Не удалось создать запрос на включение кластера")
            raise
        return jsonify(ok=True, message="Настройка кластера запущена",
                       status=cluster_enable_status()), 202
    except OSError as exc:
        return jsonify(ok=False, err="не удалось передать запрос системной службе: " + str(exc)), 500
    finally:
        _cluster_enable_lock.release()


@app.route("/api/cluster/peer")
@cluster_auth
def api_cluster_peer():
    """Межузловой heartbeat по HTTP; не зависит от доступности какой-либо другой БД."""
    info = _cluster_local_info()
    return jsonify(ok=info["db_ready"], **info), (200 if info["db_ready"] else 503)


@app.route("/api/cluster/replicate", methods=["POST"])
@cluster_auth
def api_cluster_replicate():
    """Принудительная синхронизация по запросу primary перед плановым switchover."""
    if cluster_am_i_primary():
        return jsonify(ok=False, err="принудительно забирать снимок может только standby"), 409
    if not _cluster_poll_peers(force=True):
        return jsonify(ok=False, err=_cluster_replication["last_error"] or "primary недоступен",
                       replication=cluster_replication_status()), 503
    return jsonify(ok=True, node_id=CLUSTER_NODE_ID, replication=cluster_replication_status())


@app.route("/api/cluster/update/apply", methods=["POST"])
@cluster_auth
def api_cluster_update_apply():
    """Обновление/откат соседа до коммита, выбранного primary; без рекурсивного fan-out."""
    data = request.get_json(silent=True) or {}
    target = data.get("commit", "")
    ok, msg = git_apply_update(target, rollback=bool(data.get("rollback")))
    if not ok:
        return jsonify(ok=False, err=msg), 400
    _trigger_restart(2)
    return jsonify(ok=True, message=msg, node_id=CLUSTER_NODE_ID,
                   commit=target, restarting=True)


@app.route("/api/cluster/snapshot")
@cluster_auth
def api_cluster_snapshot():
    """Согласованный online-backup локальной БД primary, включая изменения из WAL."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="снимки отдаёт только primary"), 409
    fd, tmp = tempfile.mkstemp(prefix=".snapshot-", dir=os.path.dirname(DB_PATH))
    os.close(fd)
    try:
        src = sqlite3.connect(DB_PATH, timeout=30)
        dst = sqlite3.connect(tmp)
        try:
            src.backup(dst)
            dst.commit()
            errors = [r[0] for r in dst.execute("PRAGMA integrity_check")]
            if errors != ["ok"]:
                raise ValueError("integrity_check: " + "; ".join(errors[:3]))
        finally:
            dst.close()
            src.close()
        size = os.path.getsize(tmp)
        if size > CLUSTER_MAX_SNAPSHOT_BYTES:
            os.unlink(tmp)
            return jsonify(ok=False, err="снимок превышает CLUSTER_MAX_SNAPSHOT_BYTES"), 413
        digest = hashlib.sha256()
        with open(tmp, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(block)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    def stream():
        try:
            with open(tmp, "rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    yield block
        finally:
            cleanup()               # нормальное завершение или обрыв соединения

    def cleanup():
        try:
            os.unlink(tmp)
        except OSError:
            pass

    response = Response(stream(), mimetype="application/octet-stream", direct_passthrough=True, headers={
        "Content-Length": str(size),
        "Content-Disposition": "attachment; filename=monitor-replica.db",
        "X-SHA256": digest.hexdigest(),
        "X-Cluster-Node": CLUSTER_NODE_ID,
        "Cache-Control": "no-store",
    })
    response.call_on_close(cleanup)
    return response


@app.route("/api/cluster")
@admin_required
def api_cluster():
    """VRRP-роль, состояние соседей и последней HTTP-репликации."""
    nodes = cluster_status()
    me_primary = cluster_am_i_primary()
    primary_node = next((n for n in nodes if n["is_primary"] and n["alive"]), None)
    return jsonify(
        enabled=CLUSTER_ENABLED,
        mode="local-sqlite-http-replica",
        node_id=CLUSTER_NODE_ID,
        am_i_primary=me_primary,
        primary=primary_node,
        nodes=nodes,
        replication_interval=CLUSTER_REPLICATION_INTERVAL,
        replication_stale_after=CLUSTER_REPLICATION_STALE_AFTER,
        replication=cluster_replication_status(),
        switchover_in_progress=cluster_service._cluster_switchover_in_progress,
    )


@app.route("/api/cluster/switchover", methods=["POST"])
@admin_required
def api_cluster_switchover():
    """Проверяет standby, принудительно реплицирует БД и только затем освобождает VIP."""
    if not CLUSTER_ENABLED:
        return jsonify(ok=False, err="кластер не включён"), 400
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="этот узел не primary — переключать нечего"), 409
    if not _cluster_switchover_lock.acquire(blocking=False):
        return jsonify(ok=False, err="другое переключение уже выполняется"), 409
    try:
        target_peer, target = cluster_switchover_target()
        cluster_service._cluster_switchover_in_progress = True   # новые HTTP-изменения временно блокируются
        try:
            synced = cluster_force_peer_sync(target_peer)
            if not cluster_release_primary():
                raise RuntimeError("роль primary изменилась до освобождения — операция отменена")
        finally:
            cluster_service._cluster_switchover_in_progress = False
        target_id = target["node_id"]
        try:
            notify(f"🔄 Плановое переключение primary и VIP: {CLUSTER_NODE_ID} → {target_id}; "
                   "перед переключением получен свежий снимок БД")
        except Exception:  # noqa: BLE001
            pass
        return jsonify(
            ok=True,
            message=f"Standby {target_id} синхронизирован. Узел {CLUSTER_NODE_ID} освобождает VIP и роль primary.",
            target_node=target_id,
            replication=synced.get("replication", {}),
            released_at=now(),
        )
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"переключение отменено: {e}"), 409
    finally:
        cluster_service._cluster_switchover_in_progress = False
        _cluster_switchover_lock.release()
