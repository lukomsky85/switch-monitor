"""Веб-маршруты: settings."""
import ipaddress

from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
from ..cluster import cluster_am_i_primary, cluster_replication_status, cluster_status
from ..config import CLUSTER_ENABLED, CLUSTER_NODE_ID, CLUSTER_REPLICATION_INTERVAL, CLUSTER_REPLICATION_STALE_AFTER, DB_MAINTENANCE_INTERVAL, DEFAULTS, MT_ENCODINGS, MT_ENC_LABELS
from ..db import get_settings, q, set_setting
from ..extensions import app
from ..monitoring import db_maintenance, db_stats, monitor_health
from ..network import TRAP_STATS, update_clients
from ..notifications import find_chats, mask_pass, mask_token, send_telegram
from .cluster import cluster_enable_status
from ..security import admin_required
from ..snmp import SNMP_TRAP_PORT
from ..syslog import syslog_status
from ..updates import _trigger_restart, git_apply_update_cluster, git_check_update, git_rollback_info, git_status_info

@app.route("/api/db/maintenance", methods=["POST"])
@admin_required
def api_db_maintenance():
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="обслуживание БД доступно только на primary"), 409
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form
    vacuum = str(data.get("vacuum", "0")).lower() in ("1", "true", "yes")
    try:
        result = db_maintenance(vacuum=vacuum)
        action = "VACUUM" if vacuum else "Оптимизация"
        return jsonify(
            ok=True, maintenance=result,
            message=f"{action} завершена за {result['duration_sec']} с. "
                    f"Размер до: {result['before']['total_human']}; "
                    f"после: {result['after']['total_human']}.")
    except RuntimeError as e:
        return jsonify(ok=False, err=str(e)), 409
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=f"обслуживание БД не выполнено: {e}"), 500


@app.route("/api/update")
@admin_required
def api_update():
    """Проверяет наличие обновлений в git-репозитории."""
    info = git_check_update()
    info["repo"] = git_status_info()
    return jsonify(info)


@app.route("/api/update/apply", methods=["POST"])
@admin_required
def api_update_apply():
    """Обновляет все standby и primary до одного remote-коммита."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="обновление доступно только на primary-узле"), 400
    info = git_check_update()
    if not info.get("available"):
        return jsonify(ok=False, err=info.get("err") or "новых коммитов нет"), 400
    data = request.get_json(silent=True) or {}
    requested = data.get("commit", "")
    # Не позволяем применить более новый коммит, который появился уже после предпросмотра.
    if requested and requested != info["remote_full"]:
        return jsonify(ok=False, err="на remote появился другой коммит; обновите предпросмотр",
                       preview_changed=True), 409
    ok, msg = git_apply_update_cluster(info["remote_full"])
    if ok:
        _trigger_restart(2)
        return jsonify(ok=True, message=msg, restarting=True, cluster=CLUSTER_ENABLED)
    return jsonify(ok=False, err=msg), 400


@app.route("/api/update/rollback", methods=["POST"])
@admin_required
def api_update_rollback():
    """Откат всех узлов на локально сохранённый предыдущий коммит."""
    if not cluster_am_i_primary():
        return jsonify(ok=False, err="откат доступен только на primary-узле"), 400
    rollback = git_rollback_info()
    if not rollback.get("available"):
        return jsonify(ok=False, err="точка отката отсутствует или совпадает с текущим коммитом"), 400
    ok, msg = git_apply_update_cluster(rollback["previous"], rollback=True)
    if ok:
        _trigger_restart(2)
        return jsonify(ok=True, message=msg, restarting=True, cluster=CLUSTER_ENABLED)
    return jsonify(ok=False, err=msg), 400


def save_mt_settings(f):
    set_setting("mt_enabled", "1" if f.get("mt_enabled") else "0")
    set_setting("mt_tls", "1" if f.get("mt_tls") else "0")
    for k in ("mt_host", "mt_user"):
        set_setting(k, f.get(k, "").strip())
    enc = f.get("mt_encoding", "auto")
    set_setting("mt_encoding", enc if enc in MT_ENCODINGS else "auto")
    pw = f.get("mt_pass", "")
    if pw != mask_pass(get_settings()["mt_pass"]):          # маска = «не менять»
        set_setting("mt_pass", pw)
    for k, lo in (("mt_port", 1), ("mt_refresh", 15)):
        try:
            set_setting(k, str(max(lo, int(f.get(k, DEFAULTS[k])))))
        except ValueError:
            set_setting(k, DEFAULTS[k])


@app.route("/settings/mikrotik-test", methods=["POST"])
@admin_required
def settings_mt_test():
    save_mt_settings(request.form)
    if not get_settings()["mt_host"].strip():
        flash("Укажите адрес MikroTik")
        return redirect(url_for("settings"))
    n, err = update_clients(force=True)
    flash(f"MikroTik: подключение успешно, получено клиентов: {n}" if not err else f"MikroTik: ошибка — {err}")
    return redirect(url_for("settings"))


def save_syslog_settings(f):
    bind = f.get("syslog_bind", "0.0.0.0").strip() or "0.0.0.0"
    try:
        ipaddress.ip_address(bind)
    except ValueError as exc:
        raise ValueError("Syslog bind: укажите IP-адрес, например 0.0.0.0, 127.0.0.1 или ::") from exc
    protocol = f.get("syslog_protocol", "udp")
    if protocol not in ("udp", "tcp", "both"):
        protocol = "udp"
    set_setting("syslog_bind", bind[:64])
    set_setting("syslog_protocol", protocol)
    for key in ("syslog_enabled", "syslog_notify", "syslog_notify_unknown"):
        set_setting(key, "1" if f.get(key) else "0")
    for key, default, low, high in (
            ("syslog_port", "1514", 1, 65535),
            ("syslog_keep_days", "30", 1, 365),
            ("syslog_max_rows", "100000", 1000, 1000000),
            ("syslog_notify_level", "4", 0, 7),
            ("syslog_notify_per_min", "5", 1, 60)):
        try:
            value = max(low, min(high, int(f.get(key, default))))
        except (TypeError, ValueError):
            value = int(default)
        set_setting(key, str(value))


@app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    if request.method == "POST":
        try:
            save_syslog_settings(request.form)
        except ValueError as e:
            flash(str(e))
            return redirect(url_for("settings"))
        tok = request.form.get("tg_token", "").strip()
        if tok != mask_token(get_settings()["tg_token"]):   # маска = «не менять»
            set_setting("tg_token", tok)
        for k in ("tg_chat", "tg_proxy"):
            set_setting(k, request.form.get(k, "").strip())
        for k, lo in (("interval", 5), ("threshold", 1)):
            try:
                set_setting(k, str(max(lo, int(request.form.get(k, DEFAULTS[k])))))
            except ValueError:
                set_setting(k, DEFAULTS[k])
        set_setting("notify_up", "1" if request.form.get("notify_up") else "0")
        set_setting("snmp_strict", "1" if request.form.get("snmp_strict") else "0")
        save_mt_settings(request.form)
        set_setting("mac_history", "1" if request.form.get("mac_history") else "0")
        # Новые настройки v2
        set_setting("notify_new_device", "1" if request.form.get("notify_new_device") else "0")
        set_setting("notify_moved_device", "1" if request.form.get("notify_moved_device") else "0")
        set_setting("loop_detect", "1" if request.form.get("loop_detect") else "0")
        set_setting("port_counters", "1" if request.form.get("port_counters") else "0")
        # v3: бот, ежедневный отчёт, зависимости, uptime
        set_setting("parent_suppress", "1" if request.form.get("parent_suppress") else "0")
        set_setting("port_deep_diag", "1" if request.form.get("port_deep_diag") else "0")
        set_setting("port_discard_quiet_background", "1" if request.form.get("port_discard_quiet_background") else "0")
        set_setting("tg_bot_enabled", "1" if request.form.get("tg_bot_enabled") else "0")
        set_setting("daily_report", "1" if request.form.get("daily_report") else "0")
        set_setting("uptime_track", "1" if request.form.get("uptime_track") else "0")
        set_setting("tg_bot_allowed", request.form.get("tg_bot_allowed", "").strip())
        # Git-обновление
        set_setting("auto_update", "1" if request.form.get("auto_update") else "0")
        try:
            set_setting("update_check_interval_h", str(max(1, int(request.form.get("update_check_interval_h", "6")))))
        except ValueError:
            set_setting("update_check_interval_h", "6")
        for k, lo, default in (("new_device_quiet_h", 1, "24"), ("moved_device_quiet_m", 5, "30"),
                                ("loop_window_min", 5, "60"), ("loop_jumps", 2, "4"),
                                ("loop_quiet_h", 1, "6"), ("port_err_threshold", 1, "10"),
                                ("port_discard_threshold", 0, "10"), ("port_alert_cycles", 1, "2"),
                                ("port_speed_alert", 50, "90"),
                                ("tg_bot_poll", 2, "5"),
                                ("daily_report_hour", 0, "9"),
                                ("uptime_resolution", 1, "5")):
            try:
                v = int(request.form.get(k, default))
                if k == "daily_report_hour":
                    v = max(0, min(23, v))
                if k == "port_alert_cycles":
                    v = min(20, v)
                set_setting(k, str(max(lo, v)))
            except ValueError:
                set_setting(k, default)
        try:
            set_setting("mac_refresh", str(max(30, int(request.form.get("mac_refresh", "60")))))
        except ValueError:
            set_setting("mac_refresh", "60")
        flash("Настройки сохранены")
        return redirect(url_for("settings"))
    s = get_settings()
    return render_template("settings.html", s=s, tg_mask=mask_token(s["tg_token"]),
                           mt_mask=mask_pass(s["mt_pass"]), mt_encs=MT_ENC_LABELS, mt_last=s.get("mt_last", ""),
                           mt_err=s.get("mt_last_error", ""),
                           last_error=s.get("tg_last_error", ""),
                           pending=q("SELECT COUNT(*) c FROM outbox", one=True)["c"],
                           trap_stats=TRAP_STATS, trap_port=SNMP_TRAP_PORT,
                           syslog=syslog_status(s),
                           cluster_nodes=cluster_status(), cluster_am_primary=cluster_am_i_primary(),
                           cluster_node_id=CLUSTER_NODE_ID, cluster_enabled=CLUSTER_ENABLED,
                           cluster_enable=cluster_enable_status(),
                           cluster_replication=cluster_replication_status(),
                           cluster_replication_interval=CLUSTER_REPLICATION_INTERVAL,
                           cluster_replication_stale_after=CLUSTER_REPLICATION_STALE_AFTER,
                           monitor=monitor_health(), db=db_stats(),
                           db_maintenance_interval=DB_MAINTENANCE_INTERVAL)


@app.route("/settings/chats", methods=["POST"])
@admin_required
def settings_chats():
    chats, err = find_chats()
    if err:
        flash(f"Не удалось получить чаты: {err}")
    elif not chats:
        flash("Telegram не вернул ни одного чата. Напишите боту сообщение (в личке — /start; "
              "для группы добавьте бота в группу и напишите там) и нажмите кнопку ещё раз.")
    else:
        flash("Найдено — скопируйте нужный ID в поле Chat ID: "
              + "; ".join(f"{c['title']} [{c['type']}] → {c['id']}" for c in chats))
    return redirect(url_for("settings"))


@app.route("/settings/test", methods=["POST"])
@admin_required
def settings_test():
    ok, err = send_telegram("✅ Тестовое сообщение от Switch Monitor")
    flash("Сообщение отправлено в Telegram" if ok else f"Ошибка отправки: {err}")
    return redirect(url_for("settings"))
