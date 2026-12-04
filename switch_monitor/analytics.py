"""Агрегация истории портов, рейтинги потерь и времени недоступности."""
from datetime import datetime, timedelta
import math
from .config import TS_FMT
from .db import get_settings, q
from .snmp import traffic_rates

PERIODS = {
    "24h": {"seconds": 86400, "label": "24 часа", "max_points": 120},
    "7d": {"seconds": 7 * 86400, "label": "7 дней", "max_points": 240},
    "30d": {"seconds": 30 * 86400, "label": "30 дней", "max_points": 240},
}


def _dt(value):
    return datetime.strptime(value, TS_FMT)


def _ts(value):
    return value.strftime(TS_FMT)


def period_range(period="24h", end=None):
    if period not in PERIODS:
        period = "24h"
    end = end or datetime.now()
    end = end.replace(microsecond=0)
    start = end - timedelta(seconds=PERIODS[period]["seconds"])
    return period, start, end


def record_port_sample(switch_id, if_index, ts, in_bps, out_bps,
                       errors, discards, speed_bps):
    """Добавляет один достоверный интервал в часовой агрегат."""
    hour = _dt(ts).replace(minute=0, second=0).strftime(TS_FMT)
    q("""
        INSERT INTO port_hourly(switch_id, if_index, hour, samples,
            in_bps_sum, out_bps_sum, in_bps_max, out_bps_max, errors, discards, speed_bps)
        VALUES(?,?,?,1,?,?,?,?,?,?,?)
        ON CONFLICT(switch_id, if_index, hour) DO UPDATE SET
            samples=samples+1,
            in_bps_sum=in_bps_sum+excluded.in_bps_sum,
            out_bps_sum=out_bps_sum+excluded.out_bps_sum,
            in_bps_max=MAX(in_bps_max, excluded.in_bps_max),
            out_bps_max=MAX(out_bps_max, excluded.out_bps_max),
            errors=errors+excluded.errors,
            discards=discards+excluded.discards,
            speed_bps=excluded.speed_bps
    """, (int(switch_id), int(if_index), hour, float(in_bps), float(out_bps),
          float(in_bps), float(out_bps), int(errors), int(discards), int(speed_bps or 0)))


def record_port_samples(samples, connection):
    """Пакетная версия для цикла опроса; транзакцией управляет вызывающий код."""
    values = []
    for sample in samples:
        hour = _dt(sample["ts"]).replace(minute=0, second=0).strftime(TS_FMT)
        values.append((
            int(sample["switch_id"]), int(sample["if_index"]), hour,
            float(sample["in_bps"]), float(sample["out_bps"]),
            float(sample["in_bps"]), float(sample["out_bps"]),
            int(sample["errors"]), int(sample["discards"]), int(sample["speed_bps"] or 0),
        ))
    if not values:
        return
    connection.executemany("""
        INSERT INTO port_hourly(switch_id, if_index, hour, samples,
            in_bps_sum, out_bps_sum, in_bps_max, out_bps_max, errors, discards, speed_bps)
        VALUES(?,?,?,1,?,?,?,?,?,?,?)
        ON CONFLICT(switch_id, if_index, hour) DO UPDATE SET
            samples=samples+1,
            in_bps_sum=in_bps_sum+excluded.in_bps_sum,
            out_bps_sum=out_bps_sum+excluded.out_bps_sum,
            in_bps_max=MAX(in_bps_max, excluded.in_bps_max),
            out_bps_max=MAX(out_bps_max, excluded.out_bps_max),
            errors=errors+excluded.errors,
            discards=discards+excluded.discards,
            speed_bps=excluded.speed_bps
    """, values)


def record_port_link(switch_id, if_index, descr, state, speed_bps, ts):
    """Пишет начальное состояние и только реальные изменения link/speed."""
    if state not in ("up", "down"):
        return False
    speed_bps = int(speed_bps or 0)
    last = q("SELECT state, speed_bps FROM port_link_history WHERE switch_id=? AND if_index=? "
             "ORDER BY ts DESC, id DESC LIMIT 1", (int(switch_id), int(if_index)), one=True)
    if last and last["state"] == state and int(last["speed_bps"] or 0) == speed_bps:
        return False
    event = "initial" if last is None else ("link" if last["state"] != state else "speed")
    q("INSERT INTO port_link_history(switch_id, if_index, ts, state, speed_bps, event, descr) "
      "VALUES(?,?,?,?,?,?,?)",
      (int(switch_id), int(if_index), ts, state, speed_bps, event, (descr or "")[:160]))
    return True


def _empty_bucket():
    return {"weight": 0, "in_sum": 0.0, "out_sum": 0.0, "in_peak": 0.0,
            "out_peak": 0.0, "errors": 0, "discards": 0, "speed": 0}


def _bucketize(samples, start, end, max_points):
    """Уменьшает число точек без потери суммарных ошибок и пиковой нагрузки."""
    seconds = max(1, int((end - start).total_seconds()))
    width = max(1, math.ceil(seconds / max_points))
    buckets = {}
    for sample in samples:
        pos = min(seconds - 1, max(0, int((_dt(sample["ts"]) - start).total_seconds())))
        idx = min(max_points - 1, pos // width)
        bucket = buckets.setdefault(idx, _empty_bucket())
        weight = max(0, int(sample["weight"]))
        if not weight:
            continue
        bucket["weight"] += weight
        bucket["in_sum"] += float(sample["in_sum"])
        bucket["out_sum"] += float(sample["out_sum"])
        bucket["in_peak"] = max(bucket["in_peak"], float(sample["in_peak"]))
        bucket["out_peak"] = max(bucket["out_peak"], float(sample["out_peak"]))
        bucket["errors"] += int(sample["errors"])
        bucket["discards"] += int(sample["discards"])
        bucket["speed"] = int(sample["speed"] or 0)
    points = []
    for idx, bucket in sorted(buckets.items()):
        weight = bucket["weight"]
        if not weight:
            continue
        points.append({
            "ts": _ts(start + timedelta(seconds=min(seconds, (idx + 1) * width))),
            "in_bps": bucket["in_sum"] / weight,
            "out_bps": bucket["out_sum"] / weight,
            "in_peak": bucket["in_peak"],
            "out_peak": bucket["out_peak"],
            "errors": bucket["errors"],
            "discards": bucket["discards"],
            "speed_bps": bucket["speed"],
            "samples": weight,
        })
    return points


def _raw_samples(switch_id, if_index, start, end):
    previous = q("SELECT * FROM port_counters WHERE switch_id=? AND if_index=? AND ts<=? "
                 "ORDER BY ts DESC LIMIT 1", (switch_id, if_index, _ts(start)), one=True)
    rows = q("SELECT * FROM port_counters WHERE switch_id=? AND if_index=? AND ts>? AND ts<=? "
             "ORDER BY ts", (switch_id, if_index, _ts(start), _ts(end)))
    samples, prev = [], previous
    for row in rows:
        if prev is not None:
            dt = (_dt(row["ts"]) - _dt(prev["ts"])).total_seconds()
            if dt > 0:
                speed = row["speed_bps"] or prev["speed_bps"] or 0
                rates = traffic_rates(
                    row["in_octets"], prev["in_octets"], row["out_octets"], prev["out_octets"],
                    dt, speed, row["in_octets_bits"], row["out_octets_bits"],
                    prev["in_octets_bits"], prev["out_octets_bits"])
                in_bps, out_bps = rates if rates is not None else (0.0, 0.0)
                errors = (max(0, row["in_errors"] - prev["in_errors"]) +
                          max(0, row["out_errors"] - prev["out_errors"]))
                discards = (max(0, row["in_discards"] - prev["in_discards"]) +
                            max(0, row["out_discards"] - prev["out_discards"]))
                samples.append({"ts": row["ts"], "weight": 1, "in_sum": in_bps,
                                "out_sum": out_bps, "in_peak": in_bps, "out_peak": out_bps,
                                "errors": errors, "discards": discards,
                                "speed": speed})
        prev = row
    return samples


def _hourly_samples(switch_id, if_index, start, end):
    rows = q("SELECT * FROM port_hourly WHERE switch_id=? AND if_index=? AND hour>=? AND hour<=? "
             "ORDER BY hour", (switch_id, if_index, _ts(start), _ts(end)))
    samples = []
    for r in rows:
        speed = int(r["speed_bps"] or 0)
        invalid = speed > 0 and max(r["in_bps_max"], r["out_bps_max"]) > speed * 1.10
        samples.append({
            "ts": _ts(_dt(r["hour"]) + timedelta(hours=1)), "weight": r["samples"],
            "in_sum": 0.0 if invalid else r["in_bps_sum"],
            "out_sum": 0.0 if invalid else r["out_bps_sum"],
            "in_peak": 0.0 if invalid else r["in_bps_max"],
            "out_peak": 0.0 if invalid else r["out_bps_max"],
            "errors": r["errors"], "discards": r["discards"], "speed": speed,
        })
    return samples


def port_series(switch_id, if_index, period="24h", end=None):
    period, start, end = period_range(period, end)
    source = "raw" if period == "24h" else "hourly"
    samples = (_raw_samples(switch_id, if_index, start, end) if source == "raw"
               else _hourly_samples(switch_id, if_index, start, end))
    points = _bucketize(samples, start, end, PERIODS[period]["max_points"])
    weight = sum(p["samples"] for p in points)
    links = q("SELECT ts, state, speed_bps, event, descr FROM port_link_history "
              "WHERE switch_id=? AND if_index=? AND ts>=? AND ts<=? ORDER BY ts, id",
              (switch_id, if_index, _ts(start), _ts(end)))
    current_link = q("SELECT state FROM port_link_history WHERE switch_id=? AND if_index=? AND ts<=? "
                     "ORDER BY ts DESC, id DESC LIMIT 1", (switch_id, if_index, _ts(end)), one=True)
    summary = {
        "avg_in_bps": sum(p["in_bps"] * p["samples"] for p in points) / weight if weight else 0,
        "avg_out_bps": sum(p["out_bps"] * p["samples"] for p in points) / weight if weight else 0,
        "peak_in_bps": max((p["in_peak"] for p in points), default=0),
        "peak_out_bps": max((p["out_peak"] for p in points), default=0),
        "errors": sum(p["errors"] for p in points),
        "discards": sum(p["discards"] for p in points),
        "speed_bps": next((p["speed_bps"] for p in reversed(points) if p["speed_bps"]), 0),
        "link": current_link["state"] if current_link else "unknown",
        "link_changes": sum(1 for r in links if r["event"] == "link"),
    }
    return {"period": period, "period_label": PERIODS[period]["label"],
            "start": _ts(start), "end": _ts(end), "source": source,
            "points": points, "links": [dict(r) for r in links], "summary": summary}


def port_loss_ranking(period="24h", end=None, limit=10):
    period, start, end = period_range(period, end)
    rows = q("""
        SELECT h.switch_id, h.if_index, s.name switch_name, s.ip switch_ip,
               COALESCE(l.label, '') port_label,
               (SELECT p.descr FROM port_link_history p
                WHERE p.switch_id=h.switch_id AND p.if_index=h.if_index
                ORDER BY p.ts DESC, p.id DESC LIMIT 1) port_descr,
               SUM(h.errors) errors, SUM(h.discards) discards,
               SUM(h.samples) samples, SUM(h.in_bps_sum) in_sum, SUM(h.out_bps_sum) out_sum,
               MAX(h.in_bps_max) in_peak, MAX(h.out_bps_max) out_peak,
               (SELECT COUNT(*) FROM port_link_history x
                WHERE x.switch_id=h.switch_id AND x.if_index=h.if_index
                  AND x.event='link' AND x.ts>=? AND x.ts<=?) link_changes
        FROM port_hourly h
        JOIN switches s ON s.id=h.switch_id
        LEFT JOIN port_labels l ON l.switch_id=h.switch_id AND l.if_index=h.if_index
        WHERE h.hour>=? AND h.hour<=?
        GROUP BY h.switch_id, h.if_index, s.name, s.ip, l.label
        HAVING SUM(h.errors) + SUM(h.discards) > 0
        ORDER BY SUM(h.errors) + SUM(h.discards) DESC, SUM(h.discards) DESC,
                 SUM(h.errors) DESC, s.name, h.if_index
        LIMIT ?
    """, (_ts(start), _ts(end), _ts(start), _ts(end), max(1, min(50, int(limit)))))
    result = []
    for r in rows:
        item = dict(r)
        item["losses"] = item["errors"] + item["discards"]
        item["avg_in_bps"] = item.pop("in_sum") / item["samples"] if item["samples"] else 0
        item["avg_out_bps"] = item.pop("out_sum") / item["samples"] if item["samples"] else 0
        item["port_name"] = item["port_label"] or item["port_descr"] or f"Порт #{item['if_index']}"
        result.append(item)
    return result


def duration_text(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} с"
    if seconds < 3600:
        return f"{seconds // 60} мин"
    if seconds < 86400:
        return f"{seconds // 3600} ч {seconds % 3600 // 60} мин"
    return f"{seconds // 86400} д {seconds % 86400 // 3600} ч"


def downtime_ranking(period="24h", end=None, limit=10):
    """Считает длительность состояния down только внутри наблюдаемых интервалов.

    Все точки и состояния перед периодом читаются тремя запросами независимо от
    числа устройств; дальше интервалы обрабатываются в памяти по каждому свичу.
    """
    period, start, end = period_range(period, end)
    try:
        resolution = max(1, int(get_settings().get("uptime_resolution", "5") or 5))
    except (TypeError, ValueError):
        resolution = 5
    coverage_cap = timedelta(minutes=resolution * 2)
    switches = q("SELECT id, name, ip, status FROM switches ORDER BY name")
    before_rows = q("""
        SELECT switch_id, ts, ok FROM (
            SELECT switch_id, ts, ok,
                   ROW_NUMBER() OVER(PARTITION BY switch_id ORDER BY ts DESC) rn
            FROM uptime_log WHERE ts<=?
        ) WHERE rn=1
    """, (_ts(start),))
    before_by_switch = {int(r["switch_id"]): r for r in before_rows}
    rows_by_switch = {}
    for row in q("SELECT switch_id, ts, ok FROM uptime_log WHERE ts>? AND ts<=? "
                 "ORDER BY switch_id, ts", (_ts(start), _ts(end))):
        rows_by_switch.setdefault(int(row["switch_id"]), []).append(row)

    result = []
    for sw in switches:
        sid = int(sw["id"])
        rows = rows_by_switch.get(sid, [])
        if not rows:
            continue
        before = before_by_switch.get(sid)
        # Состояние до начала периода можно переносить вперёд не дальше обычного
        # интервала наблюдения: старая точка не доказывает, что устройство всё ещё down.
        if before and start - _dt(before["ts"]) > coverage_cap:
            before = None
        points = ([before] if before else []) + rows
        observed = downtime = 0.0
        outages = 0
        for idx, point in enumerate(points):
            point_ts = max(start, _dt(point["ts"]))
            next_ts = _dt(points[idx + 1]["ts"]) if idx + 1 < len(points) else end
            segment_end = min(end, next_ts)
            duration = max(timedelta(0), segment_end - point_ts)
            covered = min(duration, coverage_cap)
            observed += covered.total_seconds()
            if not point["ok"]:
                downtime += covered.total_seconds()
            if not point["ok"] and (not idx or points[idx - 1]["ok"]):
                outages += 1
        if downtime <= 0:
            continue
        result.append({"switch_id": sw["id"], "switch_name": sw["name"], "switch_ip": sw["ip"],
                       "status": sw["status"], "downtime_sec": int(downtime),
                       "downtime_text": duration_text(downtime), "observed_sec": int(observed),
                       "downtime_pct": downtime * 100 / observed if observed else 0,
                       "outages": outages})
    result.sort(key=lambda x: (-x["downtime_sec"], x["switch_name"]))
    return result[:max(1, min(50, int(limit)))]


def available_ports(switch_id):
    rows = q("""
        SELECT if_index FROM port_hourly WHERE switch_id=?
        UNION SELECT if_index FROM port_counters WHERE switch_id=?
        UNION SELECT if_index FROM port_link_history WHERE switch_id=?
        ORDER BY if_index
    """, (switch_id, switch_id, switch_id))
    return [int(r[0]) for r in rows]
