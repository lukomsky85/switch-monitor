"""Страница и API жизненного цикла портовых инцидентов."""
from flask import flash, jsonify, redirect, render_template, request, url_for
from ..extensions import app
from ..incidents import (KIND_LABELS, STATUS_LABELS, acknowledge_incident,
                         incident_counts, list_incidents)
from ..notifications import notify
from ..security import auth


def _filters():
    status = request.args.get("status", "open")
    if status not in ("open", "all", *STATUS_LABELS):
        status = "open"
    kind = request.args.get("kind", "")
    if kind not in KIND_LABELS:
        kind = ""
    try:
        limit = max(1, min(500, int(request.args.get("limit", "200"))))
    except (TypeError, ValueError):
        limit = 200
    return status, kind, request.args.get("q", "").strip()[:200], limit


def _acknowledge(incident_id):
    username = (request.authorization.username if request.authorization else "admin") or "admin"
    item, changed = acknowledge_incident(incident_id, username)
    if item and changed:
        notify(f"👤 Инцидент #{item['id']} принят в работу: {item['kind_label'].lower()} "
               f"на порту {item['port_label'] or item['port_descr']} "
               f"свича {item['switch_name']}. Ответственный: {item['acknowledged_by']}.", send=False)
    return item, changed


@app.route("/incidents")
@auth
def incidents():
    status, kind, search, limit = _filters()
    items = list_incidents(status, kind, search, limit)
    return render_template(
        "incidents.html", incidents=items, counts=incident_counts(), status=status,
        kind=kind, q=search, limit=limit, kind_labels=KIND_LABELS, status_labels=STATUS_LABELS)


@app.route("/api/incidents")
@auth
def api_incidents():
    status, kind, search, limit = _filters()
    return jsonify(ok=True, incidents=list_incidents(status, kind, search, limit),
                   counts=incident_counts(), limit=limit)


@app.route("/incidents/<int:incident_id>/ack", methods=["POST"])
@auth
def incident_ack(incident_id):
    item, changed = _acknowledge(incident_id)
    if item is None:
        flash("Инцидент не найден")
    elif item["status"] == "resolved":
        flash("Завершённый инцидент нельзя принять в работу")
    elif changed:
        flash(f"Инцидент #{incident_id} принят в работу")
    else:
        flash(f"Инцидент #{incident_id} уже находится в работе")
    return redirect(request.referrer or url_for("incidents"))


@app.route("/api/incidents/<int:incident_id>/ack", methods=["POST"])
@auth
def api_incident_ack(incident_id):
    item, changed = _acknowledge(incident_id)
    if item is None:
        return jsonify(ok=False, err="Инцидент не найден"), 404
    if item["status"] == "resolved":
        return jsonify(ok=False, err="Завершённый инцидент нельзя принять в работу",
                       incident=item), 409
    return jsonify(ok=True, changed=changed, incident=item)
