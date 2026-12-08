"""Адаптивная карта физической топологии и её JSON API."""
from flask import g, jsonify, render_template, request

from .. import topology_map as data
from ..extensions import app
from ..security import auth, operator_required


def _payload():
    return request.get_json(silent=True) or request.form


def _value(payload, name, default=""):
    value = payload.get(name, default)
    return value if value is not None else default


@app.route("/topology")
@auth
def topology_page():
    return render_template("topology.html", initial=data.topology_snapshot())


@app.route("/api/topology")
@auth
def api_topology():
    result = data.topology_snapshot()
    result["ok"] = True
    response = jsonify(result)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/api/topology/discover", methods=["POST"])
@operator_required
def api_topology_discover():
    payload = _payload()
    try:
        status = data.start_discovery(payload.get("switch_ids"))
        return jsonify(ok=True, started=True, discovery=status), 202
    except ValueError as exc:
        return jsonify(ok=False, err=str(exc)), 400
    except RuntimeError as exc:
        return jsonify(ok=False, err=str(exc)), 409


@app.route("/api/topology/links", methods=["POST"])
@operator_required
def api_topology_link_add():
    payload = _payload()
    try:
        link_id = data.add_manual_link(
            _value(payload, "a_switch_id"), _value(payload, "a_if_index", 0),
            _value(payload, "a_port"), _value(payload, "b_switch_id"),
            _value(payload, "b_if_index", 0), _value(payload, "b_port"),
            g.current_user["username"])
        return jsonify(ok=True, link_id=link_id)
    except (TypeError, ValueError) as exc:
        return jsonify(ok=False, err=str(exc)), 400


@app.route("/api/topology/links/<int:link_id>/confirm", methods=["POST"])
@operator_required
def api_topology_link_confirm(link_id):
    if not data.confirm_link(link_id, g.current_user["username"]):
        return jsonify(ok=False, err="Связь не найдена"), 404
    return jsonify(ok=True)


@app.route("/api/topology/links/<int:link_id>/delete", methods=["POST"])
@operator_required
def api_topology_link_delete(link_id):
    """Ручная связь удаляется, неподтверждённая (кандидат) скрывается и не возвращается при опросе."""
    result = data.remove_link(link_id, g.current_user["username"])
    if result is None:
        return jsonify(ok=False, err="Связь не найдена"), 404
    if result == "uplink":
        return jsonify(ok=False, err="Связь построена из аплинка: измените или снимите аплинк на странице «Порты» "
                                     "этого свича (родитель выбирается там же)"), 409
    if result is False:
        return jsonify(ok=False, err="Подтверждённую автоматическую связь (LLDP/CDP или подтверждённый MAC) "
                                     "удалить нельзя: скройте её фильтром или добавьте ручную связь"), 409
    return jsonify(ok=True, action=result)


@app.route("/api/topology/links/dismiss-candidates", methods=["POST"])
@operator_required
def api_topology_dismiss_candidates():
    return jsonify(ok=True, dismissed=data.dismiss_all_candidates(g.current_user["username"]))


@app.route("/api/topology/ignored/<int:ignored_id>/restore", methods=["POST"])
@operator_required
def api_topology_ignored_restore(ignored_id):
    if not data.restore_ignored(ignored_id):
        return jsonify(ok=False, err="Скрытая связь не найдена"), 404
    return jsonify(ok=True)


@app.route("/api/topology/positions", methods=["POST"])
@operator_required
def api_topology_positions():
    payload = _payload()
    try:
        count = data.save_positions(payload.get("positions", []))
        return jsonify(ok=True, saved=count)
    except (TypeError, ValueError) as exc:
        return jsonify(ok=False, err=str(exc)), 400
