"""Страница аналитики и JSON временных рядов/рейтингов."""
import json
from flask import jsonify, render_template, request
from .. import analytics as data
from ..config import TS_FMT
from ..db import q
from ..extensions import app
from ..security import auth


def _period():
    value = request.args.get("period", "24h")
    return value if value in data.PERIODS else "24h"


def _port_options(sw):
    watched = {int(x) for x in (sw["watch_ports"] or "").split(",") if x.strip().isdigit()}
    indexes = sorted(watched | set(data.available_ports(sw["id"])))
    labels = {r["if_index"]: r["label"] for r in q(
        "SELECT if_index, label FROM port_labels WHERE switch_id=?", (sw["id"],))}
    try:
        state = json.loads(sw["port_state"] or "{}")
    except (TypeError, ValueError):
        state = {}
    options = []
    for if_index in indexes:
        current = state.get(str(if_index)) or {}
        descr = current.get("descr") or f"Порт #{if_index}"
        options.append({"if_index": if_index, "name": labels.get(if_index) or descr,
                        "descr": descr, "label": labels.get(if_index, "")})
    return options


def _selected_switch():
    switches = q("SELECT * FROM switches WHERE check_type='snmp' ORDER BY name, id")
    if not switches:
        return switches, None
    try:
        switch_id = int(request.args.get("switch_id", "0"))
    except (TypeError, ValueError):
        switch_id = 0
    selected = next((sw for sw in switches if sw["id"] == switch_id), switches[0])
    return switches, selected


@app.route("/analytics")
@auth
def analytics():
    switches, selected = _selected_switch()
    options = _port_options(selected) if selected else []
    try:
        requested_if = int(request.args.get("if_index", "0"))
    except (TypeError, ValueError):
        requested_if = 0
    selected_if = requested_if if any(p["if_index"] == requested_if for p in options) else (
        options[0]["if_index"] if options else 0)
    return render_template("analytics.html", switches=switches, sw=selected, ports=options,
                           switch_id=selected["id"] if selected else 0, if_index=selected_if,
                           period=_period(), periods=data.PERIODS)


@app.route("/api/analytics/port")
@auth
def api_analytics_port():
    try:
        switch_id = int(request.args.get("switch_id", "0"))
        if_index = int(request.args.get("if_index", "0"))
    except (TypeError, ValueError):
        return jsonify(ok=False, err="Некорректные switch_id или if_index"), 400
    period = request.args.get("period", "24h")
    if period not in data.PERIODS or switch_id <= 0 or if_index <= 0:
        return jsonify(ok=False, err="Некорректные параметры периода или порта"), 400
    sw = q("SELECT id, name, ip, watch_ports, port_state FROM switches WHERE id=? AND check_type='snmp'",
           (switch_id,), one=True)
    if not sw:
        return jsonify(ok=False, err="SNMP-свич не найден"), 404
    option = next((p for p in _port_options(sw) if p["if_index"] == if_index), None)
    if option is None:
        return jsonify(ok=False, err="Порт не найден в истории или списке контролируемых"), 404
    result = data.port_series(switch_id, if_index, period)
    result.update(ok=True, switch={"id": sw["id"], "name": sw["name"], "ip": sw["ip"]}, port=option)
    return jsonify(result)


@app.route("/api/analytics/rankings")
@auth
def api_analytics_rankings():
    period = request.args.get("period", "24h")
    if period not in data.PERIODS:
        return jsonify(ok=False, err="Некорректный период"), 400
    _period_value, start, end = data.period_range(period)
    return jsonify(ok=True, period=period, period_label=data.PERIODS[period]["label"],
                   start=start.strftime(TS_FMT), end=end.strftime(TS_FMT),
                   ports=data.port_loss_ranking(period), devices=data.downtime_ranking(period))
