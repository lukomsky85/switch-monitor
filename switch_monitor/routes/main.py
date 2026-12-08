"""Веб-маршруты: main."""
from datetime import datetime
from datetime import timedelta
from flask import Response
from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
import json
import re
import sqlite3
from ..cluster import cluster_am_i_primary
from ..config import CLUSTER_NODE_ID, CONFIG_FIELDS, DB_PATH, DEFAULTS, HOST_RE, MAX_IF_INDEX, MT_ENCODINGS, TS_FMT
from ..db import encrypt_setting, get_settings, now, q
from ..extensions import app
from ..incidents import close_incidents_for_switch
from ..monitoring import CHECK_LOCK, cycle, monitor_health, switch_list
from ..network import TRAP_STATS, mt_ports_summary, parse_port_list
from ..presentation import ICONS
from ..reports import daily_report_text
from ..security import admin_required, auth, operator_required
from ..topology_map import sync_uplink_links
from ..snmp import SNMP_TRAP_PORT
from ..snmpv3 import (SnmpCredentialError, empty_v3_config, normalize_v3_config,
                      safe_v3_view)
from ..topology import parent_chain

def parse_line(line):
    """'Имя IP' | 'Имя IP порт' | 'Имя IP snmp[:community]' | 'Имя;IP;порт|snmp:community'.
    Возвращает (имя, ip, tcp-порт, community); community не None, если выбран SNMP."""
    line = line.strip()
    if not line:
        return None
    if ";" in line:
        parts = [x.strip() for x in line.split(";")]
        name, ip = parts[0], (parts[1] if len(parts) > 1 else parts[0])
        extra = parts[2] if len(parts) > 2 else ""
    else:
        t = line.split()
        extra = ""
        if len(t) >= 2 and t[-1].lower().startswith("snmp"):
            extra = t.pop()
        elif len(t) >= 3 and t[-1].isdigit():
            extra = t.pop()
        ip = t[-1]
        name = " ".join(t[:-1]) or ip
    if not HOST_RE.match(ip):
        return None
    port = comm = None
    if extra.lower().startswith("snmp"):
        comm = extra.partition(":")[2] or "public"
    elif extra.isdigit():
        port = int(extra)
    return name, ip, port, comm


def import_config(data, mode, with_settings):
    """Возвращает (добавлено, пропущено_дублей, с_ошибками, настройки_загружены)."""
    if (not isinstance(data, dict) or data.get("app") != "switch-monitor"
            or not isinstance(data.get("switches"), list)):
        raise ValueError("это не файл конфигурации Switch Monitor")
    clean, bad = [], 0
    for it in data["switches"]:
        try:
            ip = str(it["ip"]).strip()
            if not HOST_RE.match(ip):
                raise ValueError
            ctype = it.get("check_type") or "ping"
            if ctype not in ("ping", "tcp", "snmp"):
                raise ValueError
            port = it.get("port")
            port = int(port) if port not in (None, "") else None
            if port is not None and not 1 <= port <= 65535:
                raise ValueError
            if ctype == "tcp" and port is None:
                raise ValueError
            if ctype == "ping":
                port = None
            comm = ver = watch = up_ports = None
            if ctype == "snmp":
                ver = 0 if str(it.get("snmp_version", 1)) == "0" else 3 if str(it.get("snmp_version", 1)) == "3" else 1
                comm = (str(it.get("snmp_community") or "public").strip() or "public") if ver != 3 else None
                watch = ",".join(str(int(x)) for x in str(it.get("watch_ports") or "").split(",")
                                 if x.strip().isdigit()) or None
                up_ports = ",".join(str(int(x)) for x in str(it.get("uplink_ports") or "").split(",")
                                    if x.strip().isdigit() and 0 < int(x) <= MAX_IF_INDEX) or None
            else:
                ver = 1
            v3 = normalize_v3_config({
                "snmp_v3_user": it.get("snmp_v3_user", ""),
                "snmp_v3_level": it.get("snmp_v3_level", "noAuthNoPriv"),
                "snmp_v3_auth_protocol": it.get("snmp_v3_auth_protocol", "SHA"),
                "snmp_v3_priv_protocol": it.get("snmp_v3_priv_protocol", "AES128"),
                "snmp_v3_context": it.get("snmp_v3_context", ""),
            }, allow_missing_keys=True) if ver == 3 else empty_v3_config()
            enabled = 0 if str(it.get("enabled", 1)).lower() in ("0", "false") else 1
            uplink = re.sub(r"[^\w.\-/ ]", "", str(it.get("mt_uplink") or "")).strip()[:40] or None
            clean.append((str(it.get("name") or ip).strip()[:100], ip, ctype, port, enabled,
                          comm, ver, watch, uplink, up_ports, *v3.values()))
        except (KeyError, ValueError, TypeError, AttributeError, SnmpCredentialError):
            bad += 1
    added = skipped = 0
    applied = False
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        if mode == "replace":
            c.execute("DELETE FROM switches")
        seen = {(r[0], r[1], r[2]) for r in c.execute("SELECT ip, check_type, port FROM switches")}
        for row in clean:
            key = (row[1], row[2], row[3])
            if key in seen:
                skipped += 1
                continue
            seen.add(key)
            c.execute("INSERT INTO switches(name, ip, check_type, port, enabled, snmp_community, "
                      "snmp_version, watch_ports, mt_uplink, uplink_ports, snmp_v3_user, snmp_v3_level, "
                      "snmp_v3_auth_protocol, snmp_v3_auth_key, snmp_v3_priv_protocol, "
                      "snmp_v3_priv_key, snmp_v3_context) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
            added += 1
        st = data.get("settings")
        if with_settings and isinstance(st, dict):
            for k, v in st.items():
                if k not in DEFAULTS:
                    continue
                v = str(v).strip()
                if k in ("interval", "threshold"):
                    try:
                        v = str(max(5 if k == "interval" else 1, int(v)))
                    except ValueError:
                        continue
                elif k in ("mt_port", "mt_refresh", "mac_refresh"):
                    try:
                        v = str(max({"mt_port": 1, "mt_refresh": 15}.get(k, 30), int(v)))
                    except ValueError:
                        continue
                elif k in ("notify_up", "snmp_strict", "mt_enabled", "mt_tls", "mac_history"):
                    v = "1" if v == "1" else "0"
                elif k == "mt_encoding":
                    v = v if v in MT_ENCODINGS else "auto"
                c.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, encrypt_setting(k, v)))
                applied = True
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()
    return added, skipped, bad, applied


@app.route("/")
@auth
def index():
    return render_template("index.html", data=switch_list(), icons=ICONS)


@app.route("/api/switches")
@auth
def api_switches():
    monitor = monitor_health()
    return jsonify(switches=switch_list(), server_time=now(),
                   stale=monitor["primary"] and monitor["stale"], monitor=monitor)


@app.route("/healthz/live")
def healthz_live():
    """Liveness процесса: не зависит от БД, опроса, Git и состояния HA."""
    return jsonify(ok=True, node_id=CLUSTER_NODE_ID)


@app.route("/healthz")
def healthz():
    """Без авторизации: 503, если текущий опрос завис или успешных циклов давно не было."""
    monitor = monitor_health()
    return jsonify(ok=monitor["ok"], last_cycle_ago=monitor["last_cycle_age_sec"],
                   monitor=monitor), (200 if monitor["ok"] else 503)


@app.route("/healthz/ready")
def healthz_ready():
    """Keepalived: БД обязательна всегда, свежий опрос — только на primary."""
    try:
        q("SELECT count(*) FROM sqlite_master", one=True)
        primary = cluster_am_i_primary()
        monitor = monitor_health()
        ok = not primary or monitor["ok"]
        return jsonify(ok=ok, node_id=CLUSTER_NODE_ID, primary=primary, monitor=monitor), (200 if ok else 503)
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, err=str(e)), 503


@app.route("/api/check-now", methods=["POST"])
@operator_required
def api_check_now():
    if CHECK_LOCK.locked():                   # проверка уже идёт — не ждём, отдаём текущее состояние
        return jsonify(switches=switch_list(), server_time=now(), busy=True)
    cycle()
    return jsonify(switches=switch_list(), server_time=now())


@app.route("/config/export")
@admin_required
def config_export():
    data = {"app": "switch-monitor", "format": 1, "exported": now(),
            "switches": [{k: r[k] for k in CONFIG_FIELDS} for r in q("SELECT * FROM switches ORDER BY id")]}
    if request.args.get("settings") == "1":
        cur = get_settings()
        data["settings"] = {k: cur[k] for k in DEFAULTS}
    fname = "switch-monitor-config-" + datetime.now().strftime("%Y%m%d-%H%M") + ".json"
    return Response(json.dumps(data, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.route("/config/import", methods=["POST"])
@admin_required
def config_import():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Выберите файл конфигурации (.json)")
        return redirect(url_for("settings"))
    try:
        data = json.loads(f.read().decode("utf-8-sig"))
        added, skipped, bad, applied = import_config(
            data, request.form.get("mode", "merge"), bool(request.form.get("with_settings")))
    except ValueError as e:                   # в т.ч. ошибки разбора JSON
        flash(f"Не удалось импортировать: {e}")
        return redirect(url_for("settings"))
    except Exception as e:  # noqa: BLE001
        flash(f"Не удалось импортировать: {e}")
        return redirect(url_for("settings"))
    msg = f"Импорт завершён: добавлено {added}, пропущено повторов {skipped}"
    if bad:
        msg += f", не распознано записей {bad}"
    if applied:
        msg += ", настройки загружены"
    if any(isinstance(item, dict) and str(item.get("snmp_version")) == "3"
           and item.get("snmp_v3_level", "noAuthNoPriv") != "noAuthNoPriv"
           for item in data.get("switches", [])):
        msg += "; ключи SNMPv3 не переносятся — введите их в карточках устройств"
    flash(msg)
    return redirect(url_for("index"))


@app.route("/add", methods=["POST"])
@admin_required
def add():
    added, dups, bad = 0, 0, []
    for line in request.form.get("lines", "").splitlines():
        if not line.strip():
            continue
        p = parse_line(line)
        if not p:
            bad.append(line.strip())
            continue
        name, ip, port, comm = p
        ctype = "snmp" if comm else ("tcp" if port else "ping")
        if q("SELECT 1 FROM switches WHERE ip=? AND check_type=? AND IFNULL(port,0)=IFNULL(?,0)",
             (ip, ctype, port), one=True):
            dups += 1
            continue
        name = name[:100]
        q("INSERT INTO switches(name, ip, check_type, port, snmp_community, snmp_version) "
          "VALUES(?,?,?,?,?,1)", (name, ip, ctype, port, comm))
        added += 1
    if added:
        flash(f"Добавлено: {added}")
    if dups:
        flash(f"Пропущено повторов (уже есть в списке): {dups}")
    if bad:
        flash("Не удалось разобрать: " + "; ".join(bad))
    return redirect(url_for("index"))


def _sync_uplink_topology():
    try:
        sync_uplink_links()
    except Exception as exc:  # noqa: BLE001 — основное действие уже выполнено; карта пересоберётся при обнаружении
        print("uplink topology sync error:", exc)


@app.route("/delete/<int:sid>", methods=["POST"])
@admin_required
def delete(sid):
    close_incidents_for_switch(sid)
    q("DELETE FROM port_labels WHERE switch_id=?", (sid,))
    q("DELETE FROM port_counter_state WHERE switch_id=?", (sid,))
    q("DELETE FROM port_counters WHERE switch_id=?", (sid,))
    q("DELETE FROM port_hourly WHERE switch_id=?", (sid,))
    q("DELETE FROM port_link_history WHERE switch_id=?", (sid,))
    q("DELETE FROM topology_links WHERE a_switch_id=? OR b_switch_id=?", (sid, sid))
    q("DELETE FROM topology_ignored WHERE a_switch_id=? OR b_switch_id=?", (sid, sid))
    q("DELETE FROM topology_neighbors WHERE switch_id=?", (sid,))
    q("UPDATE topology_neighbors SET remote_switch_id=NULL WHERE remote_switch_id=?", (sid,))
    q("DELETE FROM topology_positions WHERE switch_id=?", (sid,))
    q("DELETE FROM switch_uplinks WHERE switch_id=? OR parent_id=?", (sid, sid))
    q("UPDATE syslog_messages SET switch_id=NULL WHERE switch_id=?", (sid,))
    q("DELETE FROM switches WHERE id=?", (sid,))
    _sync_uplink_topology()
    return redirect(url_for("index"))


def _uplink_summary(sw, candidates):
    """Сводка аплинков для карточки свича и подсказка «сделать вышестоящим», если родитель задан только у портов."""
    names = {r["id"]: r["name"] for r in q("SELECT id, name FROM switches")}
    explicit = {r["if_index"]: r for r in q("SELECT * FROM switch_uplinks WHERE switch_id=?", (sw["id"],))}
    labels = {r["if_index"]: r["label"] for r in q("SELECT if_index, label FROM port_labels WHERE switch_id=?", (sw["id"],))}
    rows = []
    for ifx in sorted(parse_port_list(sw["uplink_ports"])):
        chosen = explicit.get(ifx)
        if chosen and chosen["parent_id"] in names:
            kind, parent_name = "explicit", names[chosen["parent_id"]]
            parent_port = chosen["parent_port"] or (f"порт {chosen['parent_if_index']}" if chosen["parent_if_index"] else "")
        elif sw["parent_id"] in names:
            kind, parent_name, parent_port = "card", names[sw["parent_id"]], ""
        else:
            kind, parent_name, parent_port = "none", "", ""
        rows.append({"if_index": ifx, "label": labels.get(ifx, ""), "kind": kind,
                     "parent_name": parent_name, "parent_port": parent_port})
    suggest = None
    chosen_parents = {r["parent_id"] for r in explicit.values() if r["parent_id"] in names}
    if sw["parent_id"] is None and len(chosen_parents) == 1:
        pid = next(iter(chosen_parents))
        if any(c["id"] == pid for c in candidates):
            suggest = {"id": pid, "name": names[pid]}
    return rows, suggest


@app.route("/edit/<int:sid>", methods=["GET", "POST"])
@admin_required
def edit(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        flash("Свич не найден")
        return redirect(url_for("index"))
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        name = request.form.get("name", "").strip() or ip
        ctype = request.form.get("check_type", "ping")
        if ctype not in ("ping", "tcp", "snmp"):
            ctype = "ping"
        if not HOST_RE.match(ip):
            flash("Некорректный адрес (допустимы IP или имя хоста)")
            return redirect(url_for("edit", sid=sid))
        port, p = None, request.form.get("port", "").strip()
        if ctype == "tcp" or (ctype == "snmp" and p):
            if not (p.isdigit() and 1 <= int(p) <= 65535):
                flash("Укажите порт от 1 до 65535")
                return redirect(url_for("edit", sid=sid))
            port = int(p)
        ver_raw = request.form.get("snmp_version", "1")
        ver = 0 if ver_raw == "0" else 3 if ver_raw == "3" else 1
        if ctype != "snmp":
            ver = 1
        comm = (request.form.get("snmp_community", "").strip() or "public") if ctype == "snmp" and ver != 3 else None
        try:
            v3 = normalize_v3_config(request.form, existing=sw) if ctype == "snmp" and ver == 3 else empty_v3_config()
        except SnmpCredentialError as exc:
            flash(str(exc))
            return redirect(url_for("edit", sid=sid))
        enabled = 1 if request.form.get("enabled") else 0
        old_ver = 1 if sw["snmp_version"] is None else sw["snmp_version"]
        # Родительский свич (зависимости) — None или валидный id, не циклический
        parent_raw = request.form.get("parent_id", "").strip()
        parent_id = None
        if parent_raw.isdigit():
            pid = int(parent_raw)
            if pid != sid and pid not in parent_chain(sid):  # защита от циклов
                parent_id = pid
        v3_changed = ctype == "snmp" and any(v3[key] != sw[key] for key in v3)
        changed = (ip != sw["ip"] or ctype != sw["check_type"] or port != sw["port"]
                   or enabled != sw["enabled"] or comm != sw["snmp_community"]
                   or (ctype == "snmp" and ver != old_ver) or v3_changed
                   or parent_id != sw["parent_id"])
        if changed:
            # Сбрасываем состояние, чтобы не было ложных уведомлений.
            q("UPDATE switches SET name=?, ip=?, check_type=?, port=?, enabled=?, snmp_community=?, "
              "snmp_version=?, watch_ports=?, parent_id=?, snmp_v3_user=?, snmp_v3_level=?, "
              "snmp_v3_auth_protocol=?, snmp_v3_auth_key=?, snmp_v3_priv_protocol=?, "
              "snmp_v3_priv_key=?, snmp_v3_context=?, status='unknown', fail_count=0, "
              "last_uptime=NULL, port_state=NULL WHERE id=?",
              (name, ip, ctype, port, enabled, comm, ver,
               sw["watch_ports"] if ctype == "snmp" else None, parent_id, *v3.values(), sid))
        else:
            q("UPDATE switches SET name=? WHERE id=?", (name, sid))
        uplink = re.sub(r"[^\w.\-/ ]", "", request.form.get("mt_uplink", "")).strip()[:40] or None
        q("UPDATE switches SET mt_uplink=? WHERE id=?", (uplink if ctype == "snmp" else None, sid))
        _sync_uplink_topology()                    # родитель в карточке участвует в связях из аплинков
        flash("Изменения сохранены")
        if ctype == "snmp" and not sw["watch_ports"]:
            flash("SNMP настроен. Кнопка «Порты» в таблице позволяет выбрать порты для контроля.")
        return redirect(url_for("edit", sid=sid))
    # Кандидаты в родители — все свичи кроме текущего и его потомков
    all_sw = q("SELECT id, name, ip FROM switches WHERE id != ? ORDER BY name", (sid,))
    children = {sid}
    for r in q("SELECT id FROM switches WHERE parent_id=?", (sid,)):
        children.add(r["id"])
    candidates = [r for r in all_sw if r["id"] not in children]
    # uptime % за 30 дней для графика
    since30 = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    ups_rows = q("SELECT ts, ok, latency_ms FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts",
                 (sid, since30))
    total = len(ups_rows)
    ok_cnt = sum(1 for r in ups_rows if r["ok"] == 1)
    uptime_pct = round(100 * ok_cnt / total, 2) if total else None
    avg_lat = (sum(r["latency_ms"] for r in ups_rows if r["latency_ms"]) /
               max(1, sum(1 for r in ups_rows if r["latency_ms"])))
    avg_lat = int(avg_lat) if avg_lat else 0
    # Точки для графика (не более 300, прореживаем)
    pts = ups_rows
    if len(pts) > 300:
        step = len(pts) // 300
        pts = pts[::step]
    uplink_rows, suggest_parent = _uplink_summary(sw, candidates)
    return render_template("edit.html", sw=sw, v3=safe_v3_view(sw), mt_ports=mt_ports_summary(),
                           parent_candidates=candidates, parent_id=sw["parent_id"],
                           uplink_rows=uplink_rows, suggest_parent=suggest_parent,
                           uptime_pct=uptime_pct, avg_lat=avg_lat, uptime_pts=pts,
                           total_pts=total)


@app.route("/toggle/<int:sid>", methods=["POST"])
@admin_required
def toggle(sid):
    q("UPDATE switches SET enabled = 1 - enabled, status='unknown', fail_count=0 WHERE id=?", (sid,))
    return redirect(url_for("index"))


@app.route("/maintenance/<int:sid>", methods=["POST"])
@admin_required
def maintenance(sid):
    """Включить/выключить режим обслуживания. Без аргумента — на 2 часа;?hours=N — на N часов;
    ?off — выключить."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        flash("Свич не найден")
        return redirect(url_for("edit", sid=sid))
    if request.args.get("off") == "1" or request.form.get("off") == "1":
        q("UPDATE switches SET maintenance_until=NULL WHERE id=?", (sid,))
        flash("Режим обслуживания выключен")
    else:
        try:
            hours = max(1, int(request.form.get("hours", request.args.get("hours", "2"))))
        except (ValueError, TypeError):
            hours = 2
        until = (datetime.now() + timedelta(hours=hours)).strftime(TS_FMT)
        q("UPDATE switches SET maintenance_until=? WHERE id=?", (until, sid))
        flash(f"Режим обслуживания на {hours} ч (до {until}). Тревоги подавлены.")
    return redirect(url_for("edit", sid=sid))


@app.route("/uptime/<int:sid>")
@auth
def uptime(sid):
    """JSON с историей доступности за 30 дней для графиков."""
    sw = q("SELECT id FROM switches WHERE id=?", (sid,), one=True)
    if not sw:
        return jsonify(ok=False, err="свич не найден"), 404
    since = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    rows = q("SELECT ts, ok, latency_ms FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts",
             (sid, since))
    return jsonify(ok=True, points=[{"ts": r["ts"], "ok": r["ok"], "lat": r["latency_ms"]} for r in rows])


@app.route("/api/daily-preview")
@auth
def daily_preview():
    """Предпросмотр ежедневного отчёта прямо в браузере (для проверки)."""
    return Response(daily_report_text(), mimetype="text/plain; charset=utf-8")


@app.route("/api/traps")
@auth
def api_traps():
    """Статистика приёмника SNMP traps — для отображения в настройках."""
    return jsonify(
        port=SNMP_TRAP_PORT,
        started=TRAP_STATS["started"],
        count=TRAP_STATS["count"],
        last_ts=TRAP_STATS["last_ts"],
        last_src=TRAP_STATS["last_src"],
        last_kind=TRAP_STATS["last_kind"],
    )


@app.route("/events")
@auth
def events():
    return render_template("events.html", events=q("SELECT * FROM events ORDER BY id DESC LIMIT 200"))
