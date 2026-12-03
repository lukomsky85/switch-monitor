"""Журнал подтверждённых портовых инцидентов и их жизненный цикл."""
from datetime import datetime
import sqlite3
from .config import DB_PATH, TS_FMT
from .db import now, q

KIND_LABELS = {
    "port_errors": "Ошибки приёма/передачи",
    "port_discards": "Отброшенные кадры",
    "port_combined": "Ошибки и отброшенные кадры",
}
STATUS_LABELS = {
    "active": "Активен",
    "acknowledged": "В работе",
    "resolved": "Завершён",
}


def _connect():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def _duration(opened_at, closed_at=None):
    try:
        end = datetime.strptime(closed_at, TS_FMT) if closed_at else datetime.now()
        seconds = max(0, int((end - datetime.strptime(opened_at, TS_FMT)).total_seconds()))
    except (TypeError, ValueError):
        return 0
    return seconds


def duration_text(seconds):
    if seconds < 60:
        return f"{seconds} с"
    if seconds < 3600:
        return f"{seconds // 60} мин"
    if seconds < 86400:
        return f"{seconds // 3600} ч {seconds % 3600 // 60} мин"
    return f"{seconds // 86400} д {seconds % 86400 // 3600} ч"


def incident_dict(row):
    if row is None:
        return None
    item = dict(row)
    item["kind_label"] = KIND_LABELS.get(item["kind"], item["kind"])
    item["status_label"] = STATUS_LABELS.get(item["status"], item["status"])
    item["duration_sec"] = _duration(item["opened_at"], item.get("resolved_at"))
    item["duration_text"] = duration_text(item["duration_sec"])
    return item


def sync_port_incident(sw, if_index, port, kind, bad, streak, required_cycles,
                       errors=0, discards=0, load_pct=None, details=None, ts=None):
    """Открывает/обновляет подтверждённый инцидент либо завершает его на нормальном цикле.

    Возвращает словарь с id, признаком нового инцидента и текстом восстановления.
    Telegram здесь не вызывается: состояние сначала надёжно фиксируется в SQLite.
    """
    if kind not in KIND_LABELS:
        raise ValueError("Неизвестный тип портового инцидента")
    ts = ts or now()
    sid = int(sw["id"])
    if_index = int(if_index)
    c = _connect()
    try:
        c.execute("BEGIN IMMEDIATE")
        current = c.execute(
            "SELECT * FROM port_incidents WHERE switch_id=? AND if_index=? AND kind=? "
            "AND status<>'resolved'", (sid, if_index, kind)).fetchone()
        opened = False
        recovery = None
        if bad and int(streak) >= int(required_cycles):
            if current is None:
                recurrence = c.execute(
                    "SELECT COUNT(*) FROM port_incidents WHERE switch_id=? AND if_index=? AND kind=?",
                    (sid, if_index, kind)).fetchone()[0] + 1
                cur = c.execute(
                    "INSERT INTO port_incidents(switch_id, switch_name, switch_ip, if_index, "
                    "port_descr, port_label, kind, status, opened_at, updated_at, last_seen, "
                    "recurrence, bad_cycles, last_errors, last_discards, last_load_pct, last_details) "
                    "VALUES(?,?,?,?,?,?,?,'active',?,?,?,?,?,?,?,?,?)",
                    (sid, sw["name"], sw["ip"], if_index, port.get("descr") or f"#{if_index}",
                     port.get("label"), kind, ts, ts, ts, recurrence, int(streak), int(errors),
                     int(discards), load_pct, details))
                incident_id = cur.lastrowid
                opened = True
            else:
                incident_id = int(current["id"])
                c.execute(
                    "UPDATE port_incidents SET switch_name=?, switch_ip=?, port_descr=?, port_label=?, "
                    "updated_at=?, last_seen=?, bad_cycles=?, last_errors=?, last_discards=?, "
                    "last_load_pct=?, last_details=COALESCE(?, last_details) WHERE id=?",
                    (sw["name"], sw["ip"], port.get("descr") or f"#{if_index}", port.get("label"),
                     ts, ts, int(streak), int(errors), int(discards), load_pct, details, incident_id))
        elif not bad and current is not None:
            incident_id = int(current["id"])
            c.execute(
                "UPDATE port_incidents SET status='resolved', resolved_at=?, updated_at=?, "
                "resolve_reason='normal_cycle', last_errors=?, last_discards=?, last_load_pct=? WHERE id=?",
                (ts, ts, int(errors), int(discards), load_pct, incident_id))
            port_name = current["port_label"] or current["port_descr"] or f"#{if_index}"
            recovery = (f"✅ Инцидент #{incident_id} завершён: на порту {port_name} (#{if_index}) "
                        f"свича {current['switch_name']} ({current['switch_ip']}) показатели категории "
                        f"«{KIND_LABELS[kind].lower()}» снова в норме. "
                        f"Длительность: {duration_text(_duration(current['opened_at'], ts))}.")
        else:
            incident_id = int(current["id"]) if current is not None else None
        c.commit()
        return {"incident_id": incident_id, "opened": opened, "recovery": recovery}
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def acknowledge_incident(incident_id, username):
    """Переводит активный инцидент в работу. Повторный запрос идемпотентен."""
    c = _connect()
    try:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM port_incidents WHERE id=?", (int(incident_id),)).fetchone()
        if row is None:
            c.rollback()
            return None, False
        if row["status"] == "resolved":
            c.rollback()
            return incident_dict(row), False
        changed = row["status"] == "active"
        if changed:
            ts = now()
            c.execute(
                "UPDATE port_incidents SET status='acknowledged', acknowledged_at=?, "
                "acknowledged_by=?, updated_at=? WHERE id=? AND status='active'",
                (ts, (username or "admin")[:100], ts, int(incident_id)))
            row = c.execute("SELECT * FROM port_incidents WHERE id=?", (int(incident_id),)).fetchone()
        c.commit()
        return incident_dict(row), changed
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def close_incidents_for_switch(switch_id):
    """При удалении устройства история остаётся, а открытые записи закрываются без recovery-spam."""
    ts = now()
    count = q("SELECT COUNT(*) n FROM port_incidents WHERE switch_id=? AND status<>'resolved'",
              (int(switch_id),), one=True)["n"]
    if count:
        q("UPDATE port_incidents SET status='resolved', resolved_at=?, updated_at=?, "
          "resolve_reason='switch_deleted' WHERE switch_id=? AND status<>'resolved'",
          (ts, ts, int(switch_id)))
    return count


def list_incidents(status="open", kind="", query="", limit=200):
    where, args = [], []
    if status == "open":
        where.append("status<>'resolved'")
    elif status in STATUS_LABELS:
        where.append("status=?")
        args.append(status)
    if kind in KIND_LABELS:
        where.append("kind=?")
        args.append(kind)
    query = (query or "").strip()
    if query:
        where.append("(switch_name LIKE ? OR switch_ip LIKE ? OR port_descr LIKE ? OR port_label LIKE ?)")
        args.extend([f"%{query}%"] * 4)
    sql = "SELECT * FROM port_incidents"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, " \
           "updated_at DESC, id DESC LIMIT ?"
    args.append(max(1, min(500, int(limit))))
    return [incident_dict(r) for r in q(sql, args)]


def incident_counts():
    rows = q("SELECT status, COUNT(*) n FROM port_incidents GROUP BY status")
    counts = {"active": 0, "acknowledged": 0, "resolved": 0}
    counts.update({r["status"]: r["n"] for r in rows})
    counts["open"] = counts["active"] + counts["acknowledged"]
    counts["all"] = sum(counts[s] for s in STATUS_LABELS)
    return counts
