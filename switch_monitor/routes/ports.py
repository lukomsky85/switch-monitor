"""Веб-маршруты: ports."""
from datetime import datetime
from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
import re
import sqlite3
from ..cluster import cluster_am_i_primary
from ..config import DB_PATH, HIST_MAX_PER_PORT, MAX_IF_INDEX, MAX_WATCH_PORTS, PORT_LABEL_MAX, TS_FMT
from ..db import get_settings, now, q
from ..extensions import app
from ..network import OID_IFPHYS, _ip_key, behind_switch, diag_verdict, get_fdb, manual_uplinks, mt_ports_summary, parse_port_list, record_behind, snmp_diag, switch_macs, switch_macs_guess, update_clients
from ..security import admin_required, auth, role
from ..topology_map import sync_uplink_links
from ..snmp import snmp_walk_ifaces, traffic_rates

def _parse_uplink_parents(sid, ports_selected):
    """{ifIndex: (parent_id, parent_if_index, parent_port)} из полей up_parent_<ifx> и up_pport_<ifx>."""
    known = {r["id"] for r in q("SELECT id FROM switches")}
    parents = {}
    for ifx in ports_selected:
        raw = request.form.get(f"up_parent_{ifx}", "").strip()
        if not raw.isdigit() or int(raw) == sid or int(raw) not in known:
            continue                                   # не выбран, сам себе или несуществующий — без родителя
        text = " ".join(request.form.get(f"up_pport_{ifx}", "").split())[:PORT_LABEL_MAX]
        if text.isdigit() and 0 < int(text) <= MAX_IF_INDEX:
            parents[ifx] = (int(raw), int(text), "")   # число — ifIndex порта родителя
        else:
            parents[ifx] = (int(raw), 0, text)         # иначе — произвольная подпись порта
    return parents


@app.route("/ports/<int:sid>", methods=["GET", "POST"])
@role("operator", write_only=True)
def ports(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        flash("Выбор портов доступен только для свичей с проверкой SNMP")
        return redirect(url_for("index"))
    if request.method == "POST":
        sel = sorted({int(x) for x in request.form.getlist("p")
                      if x.isdigit() and 0 < int(x) <= MAX_IF_INDEX})[:MAX_WATCH_PORTS]
        new_watch = ",".join(map(str, sel)) or None
        # Аплинки меняем только если форма их прислала (маркер u_present): старая страница/скрипт не сотрёт выбор.
        uplinks_posted = request.form.get("u_present") == "1"
        new_uplinks = sorted({int(x) for x in request.form.getlist("u")
                              if x.isdigit() and 0 < int(x) <= MAX_IF_INDEX})[:MAX_WATCH_PORTS]
        old_uplinks = parse_port_list(sw["uplink_ports"])
        added_uplinks = [x for x in new_uplinks if x not in old_uplinks] if uplinks_posted else []
        uplink_parents = _parse_uplink_parents(sid, new_uplinks) if uplinks_posted else {}
        submitted = {}
        for key, value in request.form.items():
            m = re.fullmatch(r"label_([1-9]\d{0,9})", key)
            if not m:
                continue
            ifx = int(m.group(1))
            if ifx > MAX_IF_INDEX:
                flash("Некорректный ifIndex в подписи порта")
                return redirect(url_for("ports", sid=sid))
            # Поле однострочное: убираем управляющие пробелы и ограничиваем длину.
            label = " ".join((value or "").split())
            if len(label) > PORT_LABEL_MAX:
                flash(f"Подпись порта #{ifx} длиннее {PORT_LABEL_MAX} символов")
                return redirect(url_for("ports", sid=sid))
            submitted[ifx] = label
        if len(submitted) > 400:
            flash("За один раз можно сохранить не более 400 подписей")
            return redirect(url_for("ports", sid=sid))
        ts = now()
        c = sqlite3.connect(DB_PATH, timeout=10)
        try:
            if new_watch != sw["watch_ports"]:
                c.execute("UPDATE switches SET watch_ports=?, port_state=NULL WHERE id=?",
                          (new_watch, sid))
            else:
                c.execute("UPDATE switches SET watch_ports=? WHERE id=?", (new_watch, sid))
            if uplinks_posted:
                c.execute("UPDATE switches SET uplink_ports=? WHERE id=?",
                          (",".join(map(str, new_uplinks)) or None, sid))
                # Родители аплинков: из них строится топология (topology_map.sync_uplink_links).
                c.execute("DELETE FROM switch_uplinks WHERE switch_id=?", (sid,))
                for ifx, (pid, pif, plabel) in uplink_parents.items():
                    c.execute("INSERT INTO switch_uplinks(switch_id, if_index, parent_id, parent_if_index, parent_port) "
                              "VALUES(?,?,?,?,?)", (sid, ifx, pid, pif, plabel))
                for ifx in added_uplinks:
                    # То, что раньше записали как «клиентов» этого порта, — транзитные MAC: убираем,
                    # иначе поиск и детекция петель продолжат на них ссылаться.
                    c.execute("DELETE FROM port_clients WHERE switch_id=? AND if_index=?", (sid, ifx))
                    c.execute("DELETE FROM mac_moves WHERE switch_id=? AND if_index=?", (sid, ifx))
            for ifx, label in submitted.items():
                if label:
                    c.execute("INSERT INTO port_labels(switch_id, if_index, label, updated) "
                              "VALUES(?,?,?,?) ON CONFLICT(switch_id, if_index) "
                              "DO UPDATE SET label=excluded.label, updated=excluded.updated",
                              (sid, ifx, label, ts))
                else:
                    c.execute("DELETE FROM port_labels WHERE switch_id=? AND if_index=?", (sid, ifx))
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()
        topo_note = ""
        if uplinks_posted:
            try:
                topo_note = f"; аплинков: {len(new_uplinks)}, связей на карте: {sync_uplink_links()}"
            except Exception as exc:  # noqa: BLE001 — настройки портов уже сохранены, карта обновится при обнаружении
                print("uplink topology sync error:", exc)
                topo_note = f"; аплинков: {len(new_uplinks)}"
        flash(f"Контролируемых портов: {len(sel)}; пользовательских подписей: "
              f"{sum(bool(x) for x in submitted.values())}" + topo_note)
        return redirect(url_for("ports", sid=sid) if submitted else url_for("index"))
    try:
        rows = snmp_walk_ifaces(sw["ip"], sw["snmp_community"] or "public", sw["port"] or 161,
                                1 if sw["snmp_version"] is None else sw["snmp_version"])
        err = ""
    except Exception as e:  # noqa: BLE001
        rows, err = {}, str(e)
    watched = {int(x) for x in (sw["watch_ports"] or "").split(",") if x.isdigit()}
    labels = {r["if_index"]: r["label"]
              for r in q("SELECT if_index, label FROM port_labels WHERE switch_id=?", (sid,))}
    return render_template("ports.html", sw=sw, rows=sorted(rows.items()), err=err,
                           watched=watched, labels=labels, label_max=PORT_LABEL_MAX,
                           uplinks=parse_port_list(sw["uplink_ports"]), config_hist_max=HIST_MAX_PER_PORT,
                           uplink_parents={r["if_index"]: r for r in q("SELECT * FROM switch_uplinks WHERE switch_id=?", (sid,))},
                           other_switches=q("SELECT id, name, ip FROM switches WHERE id!=? ORDER BY name COLLATE NOCASE, id", (sid,)),
                           card_parent=(q("SELECT name FROM switches WHERE id=?", (sw["parent_id"],), one=True)
                                        if sw["parent_id"] else None))


@app.route("/ports/<int:sid>/uplink", methods=["POST"])
@admin_required
def ports_uplink(sid):
    """Быстрый выбор порта MikroTik, в который включён свич (кнопки на странице «Порты»)."""
    up = re.sub(r"[^\w.\-/ ]", "", request.form.get("mt_uplink", "")).strip()[:40] or None
    q("UPDATE switches SET mt_uplink=? WHERE id=?", (up, sid))
    flash(f"Порт MikroTik: {up}" if up else "Порт MikroTik сброшен — будет определяться автоматически")
    return redirect(url_for("ports", sid=sid))


@app.route("/ports/<int:sid>/diag")
@auth
def ports_diag(sid):
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False), 404
    s = get_settings()
    probes = snmp_diag(sw, connection_only=request.args.get("connection") == "1")
    if request.args.get("connection") == "1":
        ok = any(p["key"] == "uptime" and p["st"] == "ok" for p in probes)
        return jsonify(ok=ok, probes=probes,
                       verdict="SNMP-соединение установлено" if ok else "SNMP-соединение не установлено")
    mt_on = s["mt_enabled"] == "1" and bool(s["mt_host"].strip())
    info, why = behind_switch(sw) if mt_on else (None, "")
    macs, guess = sorted(switch_macs(sw)), sorted(switch_macs_guess(sw) - switch_macs(sw))
    probes.append({"key": "own", "name": "MAC самого свича (ifPhysAddress)", "oid": OID_IFPHYS,
                   "st": "ok" if macs else "empty",
                   "detail": ((", ".join(macs[:4]) + ("…" if len(macs) > 4 else "")
                               + (f"; вероятный базовый: {', '.join(guess)}" if guess else "")) if macs else "свич не отдал свои MAC")})
    if mt_on:
        probes.append({"key": "mt", "name": "Порт MikroTik, за которым стоит свич", "oid": "—",
                       "st": "ok" if info else "empty",
                       "detail": (f"{info['port']} ({info['how']}), клиентов сейчас: {len(info['now'])}" if info else
                                  why + " Порты MikroTik сейчас: " + (", ".join(f"{p['port']} ({p['count']})" for p in mt_ports_summary()[:8]) or "нет данных"))})
    return jsonify(ok=True, probes=probes, verdict=diag_verdict(probes, mt_on, info, why))


@app.route("/ports/<int:sid>/macs")
@auth
def ports_macs(sid):
    """MAC-адреса по портам свича + IP/имя клиента из MikroTik (JSON для страницы портов)."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False, err="доступно только для свичей с проверкой SNMP"), 404
    force = request.args.get("refresh") == "1"
    s = get_settings()
    mt_on = s["mt_enabled"] == "1" and bool(s["mt_host"].strip())
    if force and mt_on and cluster_am_i_primary():
        update_clients()
    mode, note = "snmp", ""
    try:
        fdb = get_fdb(sw, force)
    except Exception as e:  # noqa: BLE001
        snmp_err = str(e)
        info, why = behind_switch(sw) if mt_on else (None, "MikroTik не подключён (Настройки) — запасной вариант недоступен")
        if not info:
            return jsonify(ok=False, err=snmp_err, hint=why, mt_ports=(mt_ports_summary() if mt_on else []))
        mode = "mikrotik"
        note = (f"свич не отдаёт таблицу MAC по SNMP — показаны все устройства за портом MikroTik «{info['port']}» "
                f"({info['how']}), привязки к портам свича нет")
        fdb = {"ports": {0: [(r["mac"], 0) for r in info["now"]]}, "total": len(info["now"]), "partial": False}
        try:
            if cluster_am_i_primary():
                record_behind(sw)
        except Exception as e2:  # noqa: BLE001
            print("behind error:", e2)
    known = {r["mac"]: r for r in q("SELECT * FROM clients")}
    out = {}
    for ifx, items in fdb["ports"].items():
        lst = []
        for mac, vlan in items:
            c = known.get(mac)
            lst.append({"mac": mac, "vlan": vlan, "ip": c["ip"] if c else "",
                        "name": c["name"] if c else "", "comment": c["comment"] if c else ""})
        lst.sort(key=lambda x: (_ip_key(x["ip"]), x["mac"]))
        out[str(ifx)] = lst
    here = {mac: ifx for ifx, items in fdb["ports"].items() for mac, _v in items}   # где MAC виден сейчас
    was = {}
    for r in q("SELECT * FROM port_clients WHERE switch_id=? ORDER BY last_seen DESC", (sid,)):
        if here.get(r["mac"]) == r["if_index"]:
            continue                                   # всё ещё на этом порту — он в списке «сейчас»
        lst = was.setdefault(str(r["if_index"]), [])
        if len(lst) >= 30:
            continue
        c = known.get(r["mac"])
        lst.append({"mac": r["mac"], "vlan": r["vlan"], "first": r["first_seen"], "last": r["last_seen"],
                    "ip": c["ip"] if c else "", "name": c["name"] if c else "",
                    "comment": c["comment"] if c else "", "moved_to": here.get(r["mac"])})
    mt_err = s.get("mt_last_error", "")
    manual = manual_uplinks(sid)
    auto = sorted(ifx for ifx, items in fdb["ports"].items()
                  if ifx and len(items) > HIST_MAX_PER_PORT and ifx not in manual)
    return jsonify(ok=True, mode=mode, note=note, ports=out, was=was, history=(s["mac_history"] == "1"),
                   uplinks=sorted(manual), auto_uplinks=auto, uplink_threshold=HIST_MAX_PER_PORT,
                   total=fdb["total"], partial=fdb["partial"],
                   mt=("off" if not mt_on else ("error" if mt_err else "ok")),
                   mt_last=s.get("mt_last", ""), mt_err=mt_err)


@app.route("/ports/<int:sid>/counters")
@auth
def ports_counters(sid):
    """JSON со счётчиками трафика/ошибок портов свича — для таблицы на странице «Порты»."""
    sw = q("SELECT * FROM switches WHERE id=?", (sid,), one=True)
    if not sw or sw["check_type"] != "snmp":
        return jsonify(ok=False, err="доступно только для SNMP-свичей"), 404
    s = get_settings()
    if s.get("port_counters") != "1":
        return jsonify(ok=False, err="счётчики выключены в настройках")
    # Берём последние 2 замера на каждый порт для вычисления дельты
    ports = [int(x) for x in (sw["watch_ports"] or "").split(",") if x.strip().isdigit()][:MAX_WATCH_PORTS]
    out = {}
    for ifx in ports:
        rows = q("SELECT * FROM port_counters WHERE switch_id=? AND if_index=? "
                 "ORDER BY ts DESC LIMIT 2", (sid, ifx))
        if not rows:
            continue
        cur = rows[0]
        prev = rows[1] if len(rows) > 1 else None
        dt = 0
        if prev:
            try:
                dt = (datetime.strptime(cur["ts"], TS_FMT) - datetime.strptime(prev["ts"], TS_FMT)).total_seconds()
            except (ValueError, TypeError):
                dt = 0
        item = {
            "in_oct": cur["in_octets"], "out_oct": cur["out_octets"],
            "in_err": cur["in_errors"], "out_err": cur["out_errors"],
            "in_disc": cur["in_discards"], "out_disc": cur["out_discards"],
            "speed": cur["speed_bps"], "ts": cur["ts"], "dt": dt,
        }
        if prev and dt > 0:
            speed = cur["speed_bps"] or prev["speed_bps"] or 0
            rates = traffic_rates(
                cur["in_octets"], prev["in_octets"], cur["out_octets"], prev["out_octets"],
                dt, speed, cur["in_octets_bits"], cur["out_octets_bits"],
                prev["in_octets_bits"], prev["out_octets_bits"])
            item["in_bps"], item["out_bps"] = rates if rates is not None else (0.0, 0.0)
            item["d_in_err"] = max(0, cur["in_errors"] - prev["in_errors"])
            item["d_out_err"] = max(0, cur["out_errors"] - prev["out_errors"])
            item["d_in_disc"] = max(0, cur["in_discards"] - prev["in_discards"])
            item["d_out_disc"] = max(0, cur["out_discards"] - prev["out_discards"])
        else:
            item["in_bps"] = item["out_bps"] = 0
            item["d_in_err"] = item["d_out_err"] = item["d_in_disc"] = item["d_out_disc"] = 0
        out[str(ifx)] = item
    return jsonify(ok=True, ports=out)
