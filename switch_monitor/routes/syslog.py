"""Журнал Syslog, фильтры и локальный статус приёмника."""
from flask import flash, jsonify, redirect, render_template, request, url_for

from ..cluster import cluster_am_i_primary
from ..db import q
from ..extensions import app
from ..notifications import notify
from ..security import admin_required, auth
from ..syslog import (
    FACILITY_LABELS, SEVERITY_LABELS, normalize_filters, query_messages,
    syslog_counts, syslog_status,
)


@app.route("/syslog")
@auth
def syslog_page():
    filters = normalize_filters(request.args)
    messages, total, has_next = query_messages(filters)
    devices = q("SELECT id,name,ip FROM switches ORDER BY name")
    return render_template(
        "syslog.html", messages=messages, total=total, has_next=has_next,
        filters=filters, devices=devices, counts=syslog_counts(),
        status=syslog_status(), severity_labels=SEVERITY_LABELS,
        facility_labels=FACILITY_LABELS,
    )


@app.route("/api/syslog/status")
@auth
def api_syslog_status():
    return jsonify(ok=True, syslog=syslog_status())


@app.route("/syslog/clear", methods=["POST"])
@admin_required
def syslog_clear():
    if not cluster_am_i_primary():
        flash("Очистка Syslog доступна только на primary")
        return redirect(url_for("syslog_page"))
    count = q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"]
    q("DELETE FROM syslog_messages")
    notify(f"🧹 Журнал Syslog очищен администратором: удалено записей {count}.", send=False)
    flash(f"Журнал Syslog очищен: удалено записей {count}")
    return redirect(url_for("syslog_page"))
