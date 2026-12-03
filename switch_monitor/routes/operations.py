"""Административная эксплуатационная сводка и ручная диагностика SQLite."""
from flask import jsonify, render_template

from ..extensions import app
from ..operations import database_integrity_check, operational_status
from ..security import admin_required


@app.route("/operations")
@admin_required
def operations_page():
    return render_template("operations.html")


@app.route("/api/operations/status")
@admin_required
def api_operations_status():
    """Быстрый локальный статус: без Git fetch, Telegram, SNMP и HTTP к соседям."""
    return jsonify(operational_status())


@app.route("/api/operations/database-check", methods=["POST"])
@admin_required
def api_database_check():
    """Полная проверка по явному запросу; query_only не изменяет содержимое БД."""
    result = database_integrity_check()
    if result.get("busy"):
        return jsonify(ok=False, busy=True, err=result["error"]), 409
    # Обнаруженная повреждённость — успешно выполненная диагностика, а не сбой HTTP.
    return jsonify(ok=True, check=result)
