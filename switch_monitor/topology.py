"""Родительские зависимости, обслуживание и история доступности."""
from datetime import datetime
from datetime import timedelta
from .config import TS_FMT
from .db import get_settings, now, q

def is_in_maintenance(sw):
    """True, если свич сейчас в режиме обслуживания (alerting подавлено).
    Принимает dict, sqlite3.Row или строку maintenance_until."""
    if isinstance(sw, str):
        until = sw
    elif sw is None:
        return False
    else:
        try:
            until = sw["maintenance_until"]
        except (KeyError, TypeError, IndexError):
            return False
    if not until:
        return False
    try:
        return datetime.strptime(until, TS_FMT) > datetime.now()
    except (ValueError, TypeError):
        return False


def parent_chain(sid):
    """Список id родительских свичей от ближайшего до корня. Защита от циклов."""
    out = []
    seen = {sid}
    cur = sid
    while True:
        r = q("SELECT parent_id FROM switches WHERE id=?", (cur,), one=True)
        if not r or not r["parent_id"] or r["parent_id"] in seen:
            break
        out.append(r["parent_id"])
        seen.add(r["parent_id"])
        cur = r["parent_id"]
    return out


def is_parent_down(sid):
    """True, если какой-то родитель сейчас в статусе down (его дети, вероятно, упали из-за него)."""
    for pid in parent_chain(sid):
        r = q("SELECT status FROM switches WHERE id=?", (pid,), one=True)
        if r and r["status"] == "down":
            return True
    return False


def switch_depth(sid):
    """Глубина в дереве зависимостей: 0 = корень, 1 = ребёнок корня, и т.д."""
    return len(parent_chain(sid))


def record_uptime(sid, ok, latency_ms):
    """Записывает точку в uptime_log, но не чаще чем uptime_resolution минут."""
    s = get_settings()
    if s.get("uptime_track") != "1":
        return
    try:
        res = max(1, int(s.get("uptime_resolution", "5") or 5))
    except (ValueError, TypeError):
        res = 5
    since = (datetime.now() - timedelta(minutes=res)).strftime(TS_FMT)
    last = q("SELECT ts FROM uptime_log WHERE switch_id=? AND ts >= ? ORDER BY ts DESC LIMIT 1",
             (sid, since), one=True)
    if last:
        return
    q("INSERT INTO uptime_log(switch_id, ts, ok, latency_ms) VALUES(?,?,?,?)",
      (sid, now(), 1 if ok else 0, int(latency_ms) if latency_ms else 0))
