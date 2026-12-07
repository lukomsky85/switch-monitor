"""Веб-маршруты: clients."""
from datetime import datetime
from datetime import timedelta
from flask import flash
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
import re
from ..config import TS_FMT
from ..db import get_settings, now, q
from ..extensions import app
from ..network import NOT_UPLINK_SQL, norm_mac
from ..oui import oui_lookup
from ..presentation import ICONS
from ..security import admin_required, auth

@app.route("/clients")
@auth
def clients_page():
    """Список всех известных устройств (MAC → IP/имя/комментарий).
    Часть данных из MikroTik, часть — введена вручную."""
    rows = q("SELECT mac, ip, name, comment, iface, updated, mt_port FROM clients ORDER BY "
             "CASE WHEN name != '' THEN 0 ELSE 1 END, name, mac")
    total = len(rows)
    named = sum(1 for r in rows if r["name"])
    stats = {
        "all": total,
        "with_ip": sum(1 for r in rows if r["ip"]),
        "named": named,
        "unnamed": total - named,
    }
    return render_template("clients.html", clients=rows, total=total, stats=stats, icons=ICONS)


@app.route("/clients/add", methods=["POST"])
@admin_required
def clients_add():
    mac = norm_mac(request.form.get("mac", ""))
    if not mac:
        flash("Некорректный MAC — нужен формат AA:BB:CC:DD:EE:FF (12 hex-символов)")
        return redirect(url_for("clients_page"))
    ip = request.form.get("ip", "").strip()[:40] or None
    name = request.form.get("name", "").strip()[:100] or None
    comment = request.form.get("comment", "").strip()[:200] or None
    q("INSERT INTO clients(mac, ip, name, comment, iface, updated) VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, name=excluded.name, comment=excluded.comment, updated=excluded.updated",
      (mac, ip, name, comment, "", now()))
    flash(f"Устройство {mac} сохранено")
    return redirect(url_for("clients_page"))


@app.route("/clients/edit/<path:mac>", methods=["POST"])
@admin_required
def clients_edit(mac):
    mac = norm_mac(mac)
    if not mac:
        flash("Некорректный MAC")
        return redirect(url_for("clients_page"))
    ip = request.form.get("ip", "").strip()[:40] or None
    name = request.form.get("name", "").strip()[:100] or None
    comment = request.form.get("comment", "").strip()[:200] or None
    q("UPDATE clients SET ip=?, name=?, comment=?, updated=? WHERE mac=?",
      (ip, name, comment, now(), mac))
    flash(f"Устройство {mac} обновлено")
    return redirect(url_for("clients_page"))


@app.route("/clients/delete/<path:mac>", methods=["POST"])
@admin_required
def clients_delete(mac):
    mac = norm_mac(mac)
    if not mac:
        flash("Некорректный MAC")
        return redirect(url_for("clients_page"))
    q("DELETE FROM clients WHERE mac=?", (mac,))
    flash(f"Устройство {mac} удалено")
    return redirect(url_for("clients_page"))


@app.route("/clients/import", methods=["POST"])
@admin_required
def clients_import():
    """Импорт MAC-таблицы из CSV. Формат: MAC,IP,Имя,Комментарий (заголовок пропускается).
    Разделитель — запятая или точка с запятой. MAC в любом формате."""
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Выберите CSV-файл")
        return redirect(url_for("clients_page"))
    try:
        raw = f.read().decode("utf-8-sig", errors="replace")
    except Exception as e:  # noqa: BLE001
        flash(f"Ошибка чтения файла: {e}")
        return redirect(url_for("clients_page"))
    added = updated = errors = 0
    ts = now()
    for i, line in enumerate(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        # Пропускаем заголовок
        if i == 0 and ("mac" in line.lower() or "MAC" in line):
            continue
        # Разделитель — ; или , или табуляция
        parts = re.split(r"[;,\t]", line)
        if len(parts) < 1:
            continue
        mac = norm_mac(parts[0])
        if not mac:
            errors += 1
            continue
        ip = parts[1].strip()[:40] if len(parts) > 1 and parts[1].strip() else ""
        name = parts[2].strip()[:100] if len(parts) > 2 and parts[2].strip() else ""
        comment = parts[3].strip()[:200] if len(parts) > 3 and parts[3].strip() else ""
        try:
            existing = q("SELECT 1 FROM clients WHERE mac=?", (mac,), one=True)
            q("INSERT INTO clients(mac, ip, name, comment, iface, updated) VALUES(?,?,?,?,?,?) "
              "ON CONFLICT(mac) DO UPDATE SET ip=CASE WHEN excluded.ip!='' THEN excluded.ip ELSE clients.ip END, "
              "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE clients.name END, "
              "comment=CASE WHEN excluded.comment!='' THEN excluded.comment ELSE clients.comment END, "
              "updated=excluded.updated",
              (mac, ip, name, comment, "", ts))
            if existing:
                updated += 1
            else:
                added += 1
        except Exception:  # noqa: BLE001
            errors += 1
    msg = f"Импорт: добавлено {added}, обновлено {updated}"
    if errors:
        msg += f", ошибок {errors}"
    flash(msg)
    return redirect(url_for("clients_page"))


def _norm_mac_query(s):
    """Если строка похожа на MAC — нормализуем; иначе возвращаем как есть."""
    h = re.sub(r"[^0-9A-Fa-f]", "", s or "")
    if len(h) == 12:
        return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper()
    return None


@app.route("/search")
@auth
def search():
    q_str = request.args.get("q", "").strip()
    results = []
    err = ""
    if q_str:
        mac_q = _norm_mac_query(q_str)
        # Строим условия: MAC (точное), IP/имя (LIKE) по таблице clients
        # port_clients покрывает все MAC на всех свичах
        sql = ("SELECT p.switch_id, p.if_index, p.mac, p.vlan, p.first_seen, p.last_seen, "
               "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip, s.check_type "
               "FROM port_clients p "
               "LEFT JOIN clients c ON c.mac = p.mac "
               "LEFT JOIN switches s ON s.id = p.switch_id "
               "WHERE 1=0")
        args = []
        conditions = []
        if mac_q:
            conditions.append("p.mac = ?")
            args.append(mac_q)
        else:
            # Поиск по IP или имени — через JOIN с clients
            like = f"%{q_str.lower()}%"
            conditions.append("(LOWER(c.ip) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(c.comment) LIKE ?)")
            args += [like, like, like]
        if conditions:
            # Двухшаговый поиск: сначала уникальные MAC, потом свежайшая запись каждого
            if mac_q:
                macs_sql = ("SELECT DISTINCT p.mac FROM port_clients p "
                            "LEFT JOIN switches s ON s.id = p.switch_id "
                            "WHERE p.mac=? AND " + NOT_UPLINK_SQL)
                macs_args = [mac_q]
            else:
                macs_sql = ("SELECT DISTINCT p.mac FROM port_clients p "
                            "LEFT JOIN clients c ON c.mac = p.mac "
                            "LEFT JOIN switches s ON s.id = p.switch_id "
                            "WHERE (" + " OR ".join(conditions) + ") AND " + NOT_UPLINK_SQL)
                macs_args = args
            try:
                matching_macs = [r["mac"] for r in q(macs_sql, macs_args)]
                results = []
                for mac in matching_macs[:50]:
                    r = q("SELECT p.switch_id, p.if_index, p.mac, p.vlan, p.first_seen, p.last_seen, "
                          "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip, s.check_type "
                          "FROM port_clients p "
                          "LEFT JOIN clients c ON c.mac = p.mac "
                          "LEFT JOIN switches s ON s.id = p.switch_id "
                          "WHERE p.mac = ? AND " + NOT_UPLINK_SQL + " "
                          "ORDER BY p.last_seen DESC LIMIT 1", (mac,), one=True)
                    if not r:
                        continue
                    d = dict(r)
                    d["oui"] = oui_lookup(d.get("mac", ""))
                    hist = q("SELECT COUNT(*) AS cnt, COUNT(DISTINCT switch_id) AS sw_cnt "
                             "FROM port_clients WHERE mac=?", (d["mac"],), one=True)
                    d["hist_cnt"] = hist["cnt"] if hist else 1
                    d["hist_sw"] = hist["sw_cnt"] if hist else 1
                    results.append(d)
            except Exception as e:  # noqa: BLE001
                err = str(e)[:200]
    return render_template("search.html", q=q_str, results=results, err=err, icons=ICONS)


@app.route("/loops")
@auth
def loops():
    """Список «прыгающих» MAC — тех, что за последнее время мелькали на >=2 портах."""
    s = get_settings()
    try:
        window_min = max(5, int(s.get("loop_window_min", "60") or 60))
        jumps = max(2, int(s.get("loop_jumps", "4") or 4))
    except (ValueError, TypeError):
        window_min, jumps = 60, 4
    since = (datetime.now() - timedelta(minutes=window_min)).strftime(TS_FMT)
    rows = q("""
        SELECT switch_id, mac, COUNT(*) AS cnt, COUNT(DISTINCT if_index) AS ports,
               GROUP_CONCAT(DISTINCT if_index) AS ifxs,
               MIN(ts) AS first_ts, MAX(ts) AS last_ts
        FROM mac_moves
        WHERE ts >= ?
        GROUP BY switch_id, mac
        HAVING ports >= 2
        ORDER BY cnt DESC
        LIMIT 100
    """, (since,))
    # Дополним именами свичей и клиентов
    out = []
    sw_names = {r["id"]: r for r in q("SELECT id, name, ip FROM switches")}
    for r in rows:
        sw = sw_names.get(r["switch_id"])
        cl = q("SELECT ip, name, comment FROM clients WHERE mac=?", (r["mac"],), one=True)
        out.append({
            "switch_id": r["switch_id"],
            "sw_name": sw["name"] if sw else f"#{r['switch_id']}",
            "sw_ip": sw["ip"] if sw else "",
            "mac": r["mac"],
            "ports_cnt": r["ports"],
            "moves": r["cnt"],
            "ifxs": r["ifxs"] or "",
            "first_ts": r["first_ts"],
            "last_ts": r["last_ts"],
            "client_ip": cl["ip"] if cl else "",
            "client_name": cl["name"] if cl else "",
            "client_comment": cl["comment"] if cl else "",
        })
    return render_template("loops.html", rows=out, window_min=window_min, jumps=jumps, icons=ICONS)
