"""Журнал действий без паролей, community, токенов и других секретов."""
import json

from flask import g, request

from .db import now, q
from .extensions import app

_SECRET_PARTS = ("pass", "secret", "token", "community", "key", "authorization", "cookie")
_REDACTED = "[скрыто]"

# Код действия сохраняется стабильным, а подпись можно менять в интерфейсе.
ACTIONS = {
    "add": "switch.create",
    "delete": "switch.delete",
    "edit": "switch.edit",
    "toggle": "switch.toggle",
    "maintenance": "switch.maintenance",
    "ports": "ports.save",
    "ports_uplink": "ports.uplink",
    "incident_ack": "incident.ack",
    "api_incident_ack": "incident.ack",
    "api_check_now": "monitor.check_now",
    "settings": "settings.save",
    "settings_mt_test": "settings.mikrotik_test",
    "settings_chats": "settings.telegram_chats",
    "settings_test": "settings.telegram_test",
    "syslog_clear": "syslog.clear",
    "config_import": "config.import",
    "backup_create": "backup.create",
    "api_backup_create": "backup.create",
    "backup_restore": "backup.restore",
    "api_backup_restore": "backup.restore",
    "backup_verify": "backup.verify",
    "api_backup_verify": "backup.verify",
    "api_database_check": "database.check",
    "api_db_maintenance": "database.maintenance",
    "api_update_apply": "update.apply",
    "api_update_rollback": "update.rollback",
    "api_cluster_enable": "cluster.enable",
    "api_cluster_switchover": "cluster.switchover",
    "clients_add": "client.save",
    "clients_edit": "client.edit",
    "clients_delete": "client.delete",
    "clients_import": "client.import",
    "api_topology_discover": "topology.discover",
    "api_topology_link_add": "topology.link.save",
    "api_topology_link_confirm": "topology.link.confirm",
    "api_topology_link_delete": "topology.link.delete",
    "api_topology_dismiss_candidates": "topology.link.dismiss_all",
    "api_topology_ignored_restore": "topology.link.restore",
    "api_topology_positions": "topology.positions.save",
}
READ_ACTIONS = {
    "config_export": "config.export",
    "backup_download": "backup.download",
}
SKIP_ENDPOINTS = {"login", "logout", "account_password", "account_revoke_others",
                  "user_create", "user_edit", "user_revoke_sessions",
                  "api_cluster_replicate", "api_cluster_update_apply"}


def redact(value, depth=0):
    """Рекурсивно скрывает секретные поля; произвольные form/query сюда не передаются."""
    if depth > 5:
        return "[ограничено]"
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            name = str(key)
            clean[name[:100]] = _REDACTED if any(part in name.lower() for part in _SECRET_PARTS) else redact(item, depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [redact(item, depth + 1) for item in value[:50]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]


def audit_event(action, actor=None, target="", details=None, ip=""):
    try:
        if actor is None:
            actor = getattr(g, "current_user", None)
        actor_id = actor["id"] if actor and "id" in actor.keys() else None
        username = actor["username"] if actor else "system"
        payload = json.dumps(redact(details or {}), ensure_ascii=False, separators=(",", ":"))[:8000]
        q("INSERT INTO audit_log(ts,user_id,username,action,target,details,ip) VALUES(?,?,?,?,?,?,?)",
          (now(), actor_id, str(username)[:64], str(action)[:100], str(target)[:300], payload, (ip or "")[:64]))
    except Exception as exc:  # аудит не должен обрывать уже выполненную операцию
        app.logger.warning("Не удалось записать аудит %s: %s", action, exc)


@app.after_request
def audit_successful_actions(response):
    endpoint = request.endpoint or ""
    if endpoint in SKIP_ENDPOINTS:
        return response
    action = ACTIONS.get(endpoint) if request.method == "POST" else READ_ACTIONS.get(endpoint)
    if not action or not 200 <= response.status_code < 400:
        return response
    actor = getattr(g, "current_user", None)
    if not actor:
        return response
    details = {"method": request.method, "status": response.status_code}
    if request.view_args:
        details["target"] = request.view_args
    audit_event(action, target=request.path, details=details, ip=request.remote_addr or "")
    return response


def list_audit(limit=250, action="", username=""):
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 250
    clauses, args = [], []
    if action:
        clauses.append("action=?")
        args.append(action)
    if username:
        clauses.append("username=? COLLATE NOCASE")
        args.append(username)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return q("SELECT * FROM audit_log" + where + " ORDER BY id DESC LIMIT ?", (*args, limit))
