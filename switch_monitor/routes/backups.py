"""Веб-маршруты: backups."""
from flask import Response
from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import send_file
from flask import url_for
import sqlite3
from ..backups import _backup_file, create_backup, list_backups, restore_backup, verify_backup
from ..cluster import cluster_am_i_primary
from ..config import BACKUP_CATEGORIES, BACKUP_INTERVAL_HOURS
from ..extensions import app
from ..security import admin_required

@app.route("/backups")
@admin_required
def backups_page():
    labels = {"daily": "Авто", "weekly": "Еженедельная", "manual": "Ручная / служебная"}
    return render_template(
        "backups.html", backups=list_backups(), category_labels=labels,
        interval=BACKUP_INTERVAL_HOURS, retention=BACKUP_CATEGORIES,
        can_write=cluster_am_i_primary(),
    )


@app.route("/backups/create", methods=["POST"])
@admin_required
def backup_create():
    try:
        backup = create_backup("manual", "manual")
        flash(f"Резервная копия создана: {backup['name']} ({backup['size_human']})")
    except Exception as e:  # noqa: BLE001
        flash(f"Не удалось создать резервную копию: {e}")
    return redirect(url_for("backups_page"))


@app.route("/backups/<category>/<name>/download")
@admin_required
def backup_download(category, name):
    try:
        path = _backup_file(category, name)
    except (ValueError, FileNotFoundError):
        return Response("Резервная копия не найдена", 404)
    return send_file(path, mimetype="application/gzip", as_attachment=True,
                     download_name=name, conditional=True)


@app.route("/backups/<category>/<name>/verify", methods=["POST"])
@admin_required
def backup_verify(category, name):
    try:
        result = verify_backup(category, name)
        if result["ok"]:
            flash(f"Копия {name} проверена: архив и SQLite исправны")
        else:
            flash(f"Копия {name} не прошла проверку: {result['error']}")
    except Exception as e:  # noqa: BLE001
        flash(f"Проверка не выполнена: {e}")
    return redirect(url_for("backups_page"))


@app.route("/backups/<category>/<name>/restore", methods=["POST"])
@admin_required
def backup_restore(category, name):
    try:
        safety = restore_backup(category, name)
        flash(f"БД восстановлена из {name}. Состояние перед восстановлением: {safety['id']}")
    except Exception as e:  # noqa: BLE001
        flash(f"Восстановление не выполнено: {e}")
    return redirect(url_for("backups_page"))


@app.route("/api/backups")
@admin_required
def api_backups():
    return jsonify(ok=True, backups=list_backups(), interval_hours=BACKUP_INTERVAL_HOURS,
                   retention=BACKUP_CATEGORIES, primary=cluster_am_i_primary())


@app.route("/api/backups/create", methods=["POST"])
@admin_required
def api_backup_create():
    try:
        return jsonify(ok=True, backup=create_backup("manual", "manual")), 201
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"не удалось создать резервную копию: {e}"), 500


@app.route("/api/backups/<category>/<name>/verify", methods=["POST"])
@admin_required
def api_backup_verify(category, name):
    try:
        result = verify_backup(category, name)
        return jsonify(ok=True, verification=result,
                       message="Архив и SQLite исправны" if result["ok"]
                       else "Резервная копия не прошла проверку")
    except FileNotFoundError as e:
        return jsonify(ok=False, err=str(e)), 404
    except ValueError as e:
        return jsonify(ok=False, err=str(e)), 400
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"проверка не выполнена: {e}"), 500


@app.route("/api/backups/<category>/<name>/restore", methods=["POST"])
@admin_required
def api_backup_restore(category, name):
    try:
        safety = restore_backup(category, name)
        return jsonify(ok=True, restored=f"{category}/{name}", safety_backup=safety,
                       message="База данных восстановлена; спасательная копия создана")
    except FileNotFoundError as e:
        return jsonify(ok=False, err=str(e)), 404
    except (ValueError, OSError, sqlite3.Error) as e:
        return jsonify(ok=False, err=f"восстановление не выполнено: {e}"), 400
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"восстановление не выполнено: {e}"), 500
