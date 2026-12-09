"""Опрос устройств, состояние портов, метрики и обслуживание БД."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from datetime import timedelta
import json
import os
import re
import socket
import sqlite3
import subprocess
import threading
import time
from . import cluster as cluster_service
from .analytics import record_port_link, record_port_samples
from .backups import _format_bytes, create_backup
from .cluster import cluster_am_i_primary
from .config import CLUSTER_ENABLED, DB_MAINTENANCE_INTERVAL, DB_PATH, EVENTS_KEEP_DAYS, FLAP_N, HIST_KEEP_DAYS, IS_WIN, MAX_WATCH_PORTS, MONITOR_STALE_AFTER, TS_FMT
from .db import get_settings, now, q
from .incidents import sync_port_incident
from .network import _fmt_ticks, _is_ubnt_device, _parse_ubnt_model, _port_descr, last_clients_text, manual_uplinks, read_ubnt_wireless, switch_title
from .port_diagnosis import build_alert, is_background, steadiness
from .notifications import emit, flush_outbox, flush_pending, notify
from .snmp import OID_ALIAS, OID_IFDESCR, OID_IFHCINOCT, OID_IFHCOUTOCT, OID_IFHIGHSPEED, OID_IFINDISC, OID_IFINERR, OID_IFINNUCAST, OID_IFINOCT, OID_IFINUCAST, OID_IFINBCAST, OID_IFINMCAST, OID_IFHCINBCAST, OID_IFHCINMCAST, OID_IFINUNKNOWN, OID_IFOUTDISC, OID_IFOUTERR, OID_IFOUTNUCAST, OID_IFOUTOCT, OID_IFOUTUCAST, OID_IFSPEED, OID_IFSTATUS, OID_SYSNAME, OID_UPTIME, SnmpError, UBNT_OID_SYSDESCR, snmp_request_for, traffic_rates
from .state import MONITOR_WAKE, task_heartbeat
from .topology import is_in_maintenance, is_parent_down, record_uptime, switch_depth

_db_maintenance_lock = threading.Lock()


_db_maintenance_state = {
    "last_attempt": "", "last_success": "", "last_vacuum": "",
    "last_error": "", "last_duration_sec": 0.0,
}


def check_snmp(sw):
    """Доступность = ответ на запрос sysUpTime. Заодно читаем состояние выбранных портов,
    счётчики трафика/ошибок (если включены) и беспроводные метрики Ubiquiti airMAX."""
    ver = 1 if sw["snmp_version"] is None else int(sw["snmp_version"])
    up = dict(snmp_request_for(sw, [OID_UPTIME])).get(OID_UPTIME)
    extra = {"uptime": up if isinstance(up, int) else None, "ports": {}, "name": None,
             "counters": {}, "ubnt": None, "model": None}
    # sysDescr — для определения модели и Ubiquiti-устройств
    sysdescr = None
    try:
        sysdescr = dict(snmp_request_for(sw, [UBNT_OID_SYSDESCR])).get(UBNT_OID_SYSDESCR)
    except SnmpError:
        pass
    if isinstance(sysdescr, str) and sysdescr.strip():
        extra["model"] = _parse_ubnt_model(sysdescr)
        if _is_ubnt_device(sysdescr):
            # Читаем беспроводные метрики airMAX
            try:
                ubnt = read_ubnt_wireless(sw)
                if ubnt:
                    extra["ubnt"] = ubnt
            except Exception:  # noqa: BLE001
                pass
    if sw["name"] == sw["ip"]:                # имя не задано вручную — берём sysName со свича
        try:
            nm = dict(snmp_request_for(sw, [OID_SYSNAME])).get(OID_SYSNAME)
            if isinstance(nm, str) and nm.strip():
                extra["name"] = nm.strip()[:100]
        except SnmpError:
            pass
    ports = [int(x) for x in (sw["watch_ports"] or "").split(",") if x.strip().isdigit()][:MAX_WATCH_PORTS]
    s = get_settings()
    want_counters = s.get("port_counters") == "1"
    # v2c/v3 → предпочитаем 64-битные счётчики; v1 — только 32-битные
    use_hc = want_counters and ver in (1, 3)
    for i in range(0, len(ports), 4):         # небольшими пачками (по 4 порта = 8-12 OID)
        chunk = ports[i:i + 4]
        oids = []
        for n in chunk:
            oids += [f"{OID_IFSTATUS}.{n}", f"{OID_IFDESCR}.{n}"]
            if want_counters:
                # 32-битные всегда читаем (есть на любом свиче)
                oids += [f"{OID_IFINOCT}.{n}", f"{OID_IFOUTOCT}.{n}",
                         f"{OID_IFINERR}.{n}", f"{OID_IFOUTERR}.{n}",
                         f"{OID_IFINDISC}.{n}", f"{OID_IFOUTDISC}.{n}",
                         f"{OID_IFINUCAST}.{n}", f"{OID_IFINNUCAST}.{n}",
                         f"{OID_IFOUTUCAST}.{n}", f"{OID_IFOUTNUCAST}.{n}",
                         f"{OID_IFSPEED}.{n}"]
                if use_hc:
                    oids += [f"{OID_IFHCINOCT}.{n}", f"{OID_IFHCOUTOCT}.{n}",
                             f"{OID_IFHIGHSPEED}.{n}", f"{OID_ALIAS}.{n}"]
        try:
            vals = dict(snmp_request_for(sw, oids))
        except SnmpError:
            continue                          # порты — вторичны, на доступность свича не влияют
        for n in chunk:
            st = vals.get(f"{OID_IFSTATUS}.{n}")
            if isinstance(st, int):
                descr = str(vals.get(f"{OID_IFDESCR}.{n}") or f"порт {n}")
                if use_hc:
                    alias = vals.get(f"{OID_ALIAS}.{n}")
                    if isinstance(alias, str) and alias.strip():
                        descr = f"{descr} ({alias.strip()[:40]})"
                extra["ports"][n] = (descr, st)
            if want_counters and isinstance(st, int) and st == 1:
                # HC-счётчики если есть, иначе 32-бит. Разрядность сохраняем,
                # чтобы после обновления не сравнивать накопленный HC с Counter32.
                in_oct = vals.get(f"{OID_IFHCINOCT}.{n}") if use_hc else None
                in_bits = 64
                if not isinstance(in_oct, int):
                    in_oct = vals.get(f"{OID_IFINOCT}.{n}")
                    in_bits = 32
                out_oct = vals.get(f"{OID_IFHCOUTOCT}.{n}") if use_hc else None
                out_bits = 64
                if not isinstance(out_oct, int):
                    out_oct = vals.get(f"{OID_IFOUTOCT}.{n}")
                    out_bits = 32
                speed = vals.get(f"{OID_IFSPEED}.{n}")
                if use_hc and isinstance(vals.get(f"{OID_IFHIGHSPEED}.{n}"), int):
                    # ifHighSpeed в Mbps → переводим в bps для единообразия
                    speed = int(vals.get(f"{OID_IFHIGHSPEED}.{n}")) * 1_000_000
                packet_values = [vals.get(f"{oid}.{n}") for oid in
                                 (OID_IFINUCAST, OID_IFINNUCAST, OID_IFOUTUCAST, OID_IFOUTNUCAST)]
                in_packets = sum(packet_values[:2]) if all(isinstance(v, int) for v in packet_values[:2]) else None
                out_packets = sum(packet_values[2:]) if all(isinstance(v, int) for v in packet_values[2:]) else None
                extra["counters"][n] = {
                    "in_oct": in_oct if isinstance(in_oct, int) else 0,
                    "out_oct": out_oct if isinstance(out_oct, int) else 0,
                    "in_oct_bits": in_bits,
                    "out_oct_bits": out_bits,
                    "in_err": vals.get(f"{OID_IFINERR}.{n}") or 0,
                    "out_err": vals.get(f"{OID_IFOUTERR}.{n}") or 0,
                    "in_disc": vals.get(f"{OID_IFINDISC}.{n}") or 0,
                    "out_disc": vals.get(f"{OID_IFOUTDISC}.{n}") or 0,
                    "in_packets": in_packets,
                    "out_packets": out_packets,
                    "speed": speed if isinstance(speed, int) else 0,
                    "descr": extra["ports"].get(n, (f"порт {n}", 0))[0],
                }
    return True, extra


def apply_snmp_extra(sw, extra, threshold):
    label = switch_title(sw['name'], sw['ip'])
    ts = now()
    if extra.get("name"):
        q("UPDATE switches SET name=? WHERE id=? AND name=ip", (extra["name"], sw["id"]))
    up, last = extra.get("uptime"), sw["last_uptime"]
    if up is not None and last is not None and up < last and last < 0xF0000000:
        notify(f"🔄 Свич перезагрузился: {label}. Аптайм сейчас: {_fmt_ticks(up)}")
    # Модель из sysDescr (для всех SNMP-свичей, не только Ubiquiti)
    if extra.get("model"):
        # Сохраняем модель в last_error? Нет — отдельной колонки нет, показываем в UI
        # через /api/switches. Пока просто логируем при первом появлении.
        pass
    try:
        state = json.loads(sw["port_state"] or "{}")
    except ValueError:
        state = {}
    for idx, (descr, st) in extra["ports"].items():
        cur = "up" if st == 1 else "down"
        e = state.get(str(idx)) or {"state": cur, "pending": None, "cnt": 0}
        if cur == e["state"]:
            e["pending"], e["cnt"] = None, 0
        else:
            if e.get("pending") == cur:
                e["cnt"] += 1
            else:
                e["pending"], e["cnt"] = cur, 1
            if e["cnt"] >= threshold:         # подтверждено несколькими проверками подряд
                e["state"], e["pending"], e["cnt"] = cur, None, 0
                msg = f"🔌 Порт {_port_descr(sw['id'], int(idx))} (#{idx}) на {label}: " + ("🟢 поднялся" if cur == "up" else "🔴 упал")
                if cur == "down":
                    try:
                        msg += last_clients_text(sw["id"], int(idx))
                    except Exception:  # noqa: BLE001
                        pass
                notify(msg)
        e["descr"] = descr
        state[str(idx)] = e
        counter = extra.get("counters", {}).get(idx, {})
        record_port_link(sw["id"], int(idx), descr, e["state"], counter.get("speed", 0), ts)
    q("UPDATE switches SET last_uptime=?, port_state=? WHERE id=?",
      (up if up is not None else last, json.dumps(state), sw["id"]))
    # Счётчики трафика/ошибок
    if extra.get("counters"):
        try:
            apply_port_counters(sw, extra["counters"], threshold)
        except Exception as e:  # noqa: BLE001
            print(f"counters error for {sw['ip']}:", e)
    # Ubiquiti airMAX wireless stats
    if extra.get("ubnt"):
        try:
            apply_ubnt_extra(sw, extra["ubnt"], threshold)
        except Exception as e:  # noqa: BLE001
            print(f"ubnt error for {sw['ip']}:", e)


_UBNT_WIRELESS_QUIET = {}   # {(sid, radio_idx): last_alert_ts} — троттлинг тревог


def apply_ubnt_extra(sw, ubnt, threshold):
    """Проверяет беспроводные метрики airMAX и алертит при деградации радиосвязи.
    Сохраняет wireless stats в БД (колонка ubnt_state) для отображения в UI.
    Тревоги:
    - RSSI < -75 dBm → «Слабый сигнал беспроводной связи»
    - CCQ < 50% → «Низкое качество связи (CCQ)»
    - Noise floor > -85 dBm → «Высокий уровень шума»
    Троттлинг: не чаще раза в 30 минут на каждый радиомодуль."""
    sid = sw["id"]
    label = switch_title(sw['name'], sw['ip'])
    # Сохраняем stats в БД
    try:
        q("UPDATE switches SET ubnt_state=? WHERE id=?", (json.dumps(ubnt), sid))
    except Exception:  # noqa: BLE001
        pass
    now_t = time.time()
    quiet_cutoff = now_t - 1800   # 30 минут
    # Чистим устаревшие записи троттлинга
    for k in list(_UBNT_WIRELESS_QUIET.keys()):
        if _UBNT_WIRELESS_QUIET[k] < quiet_cutoff:
            del _UBNT_WIRELESS_QUIET[k]
    for radio in ubnt.get("radios", []):
        idx = radio.get("index", "0")
        key = (sid, idx)
        rssi = radio.get("rssi_dbm", 0)
        ccq = radio.get("ccq_pct", 0)
        noise = radio.get("noise_dbm", 0)
        essid = radio.get("essid", "")
        mode = radio.get("mode", "?")
        freq = radio.get("freq_mhz", 0)
        tx = radio.get("tx_rate_mbps", 0)
        rx = radio.get("rx_rate_mbps", 0)
        alerts = []
        if rssi < -75 and rssi != 0:
            alerts.append(f"слабый сигнал: RSSI={rssi} dBm")
        if ccq < 50 and ccq != 0:
            alerts.append(f"низкое качество: CCQ={ccq}%")
        if noise > -85 and noise != 0:
            alerts.append(f"высокий шум: noise={noise} dBm")
        if alerts and now_t > _UBNT_WIRELESS_QUIET.get(key, 0):
            radio_desc = f"радио #{idx} ({mode}"
            if essid:
                radio_desc += f", {essid}"
            if freq:
                radio_desc += f", {freq} МГц"
            radio_desc += f", tx={tx}/rx={rx} Мбит/с)"
            notify(f"📡 Деградация радиосвязи на {label} — {radio_desc}:\n   " + "; ".join(alerts))
            _UBNT_WIRELESS_QUIET[key] = now_t


def _fmt_rate(bps):
    """Человекочитаемая скорость: 1.2 Мбит/с, 850 Кбит/с."""
    if not bps or bps < 0:
        return "0"
    units = [(1_000_000_000, "Гбит/с"), (1_000_000, "Мбит/с"), (1_000, "Кбит/с")]
    for v, u in units:
        if bps >= v:
            return f"{bps / v:.1f} {u}"
    return f"{bps} бит/с"


def _optional_counter_delta(cur, prev):
    """None означает, что процент считать нельзя: нет данных или счётчик сброшен."""
    if cur is None or prev is None or cur < prev:
        return None
    return cur - prev


def _discard_pct(discards, packets):
    if discards <= 0 or packets is None:
        return None
    return discards * 100 / (packets + discards)


def _fmt_number(value, digits=1):
    return f"{value:.{digits}f}".replace(".", ",")


DEEP_DIAG_PORTS = 4          # сколько проблемных портов за цикл уточняем точечным SNMP-запросом
DEEP_DIAG_MAX_AGE = 900      # дельта дополнительных счётчиков годна, если выборки не старше 15 минут


def fetch_port_diag(sw, ports, timeout=1.0):
    """Точечно читает доп. счётчики (broadcast/multicast, unknown protos) для проблемных портов.

    Любой сбой даёт пустой результат: диагностика не должна мешать опросу и тревогам."""
    if not ports or sw["check_type"] != "snmp":
        return {}
    ver = 1 if sw["snmp_version"] is None else int(sw["snmp_version"])
    use_hc = ver in (1, 3)                          # как и в check_snmp: v2c/v3 → 64-битные счётчики
    oids = []
    for n in ports:
        oids += [f"{OID_IFINMCAST}.{n}", f"{OID_IFINBCAST}.{n}", f"{OID_IFINUNKNOWN}.{n}"]
        if use_hc:
            oids += [f"{OID_IFHCINMCAST}.{n}", f"{OID_IFHCINBCAST}.{n}"]
    try:
        vals = dict(snmp_request_for(sw, oids, timeout=timeout, retries=0))
    except Exception:  # noqa: BLE001 — SnmpError, таймаут, сбой разбора
        return {}

    def pick(hc, plain, n):
        value = vals.get(f"{hc}.{n}") if use_hc else None
        if not isinstance(value, int):
            value = vals.get(f"{plain}.{n}")
        return value if isinstance(value, int) else None

    result = {}
    for n in ports:
        unknown = vals.get(f"{OID_IFINUNKNOWN}.{n}")
        sample = {"in_mcast": pick(OID_IFHCINMCAST, OID_IFINMCAST, n),
                  "in_bcast": pick(OID_IFHCINBCAST, OID_IFINBCAST, n),
                  "in_unknown": unknown if isinstance(unknown, int) else None}
        if any(v is not None for v in sample.values()):
            result[n] = sample
    return result


def _diag_delta(previous, current, ts):
    """Прирост доп. счётчиков между двумя выборками; None — сравнивать нечего или счётчик сброшен."""
    if previous is None:
        return None
    try:
        dt = (datetime.strptime(ts, TS_FMT) - datetime.strptime(previous["ts"], TS_FMT)).total_seconds()
    except (ValueError, TypeError):
        return None
    if dt <= 0 or dt > DEEP_DIAG_MAX_AGE:
        return None
    delta = {"dt": dt}
    for key, name in (("in_mcast", "d_mcast"), ("in_bcast", "d_bcast"), ("in_unknown", "d_unknown")):
        now_v, prev_v = current.get(key), previous[key]
        delta[name] = now_v - prev_v if now_v is not None and prev_v is not None and now_v >= prev_v else None
    return delta if any(delta[k] is not None for k in ("d_mcast", "d_bcast", "d_unknown")) else None


def _port_context(sw, ifx, cur, job, deep, affected, up_ports):
    """Собирает контекст для диагностики: история порта, устройства за ним, соседний свич, скорость.

    Любой сбой запроса не должен лишать оператора уведомления — тогда диагностика работает по тому, что есть."""
    sid = sw["id"]
    ctx = {key: job[key] for key in ("dt", "d_in_err", "d_out_err", "d_in_disc", "d_out_disc", "d_in_packets",
                                     "d_out_packets", "in_load", "out_load", "speed")}
    ctx.update(affected_ports=affected, up_ports=up_ports, deep=deep)
    try:
        row = q("SELECT label FROM port_labels WHERE switch_id=? AND if_index=?", (sid, ifx), one=True)
        if row and row["label"]:
            ctx["port_label"] = row["label"]
        top = q("SELECT MAX(speed_bps) m FROM port_hourly WHERE switch_id=? AND if_index=? AND speed_bps>0",
                (sid, ifx), one=True)
        ctx["max_speed"] = int(top["m"] or 0) if top else 0
        week_ago = (datetime.now() - timedelta(days=7)).strftime(TS_FMT)
        kinds = ("port_errors", "port_combined") if job["d_in_err"] + job["d_out_err"] else ("port_discards", "port_combined")
        ctx["recurrence"] = q(
            "SELECT COUNT(*) n FROM port_incidents WHERE switch_id=? AND if_index=? AND opened_at>=? "
            "AND kind IN (?,?)", (sid, ifx, week_ago) + kinds, one=True)["n"]
        # Ровный поток или всплески: скорость потерь по последним интервалам (текущий замер ещё не записан).
        history = q("SELECT ts, in_discards, out_discards FROM port_counters WHERE switch_id=? AND if_index=? "
                    "ORDER BY ts DESC LIMIT 6", (sid, ifx))
        points = [(now(), (cur["in_disc"] or 0) + (cur["out_disc"] or 0))] + [
            (r["ts"], (r["in_discards"] or 0) + (r["out_discards"] or 0)) for r in history]
        rates = []
        for (new_ts, new_v), (old_ts, old_v) in zip(points, points[1:]):
            span = (datetime.strptime(new_ts, TS_FMT) - datetime.strptime(old_ts, TS_FMT)).total_seconds()
            if span > 0:
                rates.append(max(0, new_v - old_v) / span)
        ctx["steady"], ctx["burst"] = steadiness(rates)
        day_ago = (datetime.now() - timedelta(days=1)).strftime(TS_FMT)
        macs = q("SELECT p.mac, c.ip, c.name, c.comment FROM port_clients p LEFT JOIN clients c ON c.mac=p.mac "
                 "WHERE p.switch_id=? AND p.if_index=? AND p.last_seen>=? ORDER BY p.last_seen DESC LIMIT 3",
                 (sid, ifx, day_ago))
        ctx["clients"] = [" ".join(x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{r['mac']}]") if x)
                          for r in macs]
        ctx["clients_total"] = q("SELECT COUNT(*) n FROM port_clients WHERE switch_id=? AND if_index=? AND last_seen>=?",
                                 (sid, ifx, day_ago), one=True)["n"]
        link = q("SELECT l.a_switch_id, sa.name an, sb.name bn FROM topology_links l "
                 "JOIN switches sa ON sa.id=l.a_switch_id JOIN switches sb ON sb.id=l.b_switch_id "
                 "WHERE (l.a_switch_id=? AND l.a_if_index=?) OR (l.b_switch_id=? AND l.b_if_index=?) "
                 "ORDER BY l.confidence DESC LIMIT 1", (sid, ifx, sid, ifx), one=True)
        if link:
            ctx["neighbor"] = link["bn"] if link["a_switch_id"] == sid else link["an"]
        ctx["is_uplink"] = ifx in manual_uplinks(sid)
    except Exception as exc:  # noqa: BLE001
        print(f"[port-diagnosis] контекст порта {ifx}: {exc}", flush=True)
    return ctx


def _port_counter_alert(descr, ifx, label, dt, d_in_err, d_out_err, d_in_disc, d_out_disc,
                        d_in_packets=None, d_out_packets=None, load_pct=None, confirm_cycles=1,
                        report_errors=True, report_discards=True, ctx=None):
    """Различает физические ошибки и discards и объясняет вероятную причину (см. port_diagnosis)."""
    if not report_errors:
        d_in_err = d_out_err = 0
    if not report_discards:
        d_in_disc = d_out_disc = 0
    c = dict(ctx or {})
    c.update(dt=dt, d_in_err=d_in_err, d_out_err=d_out_err, d_in_disc=d_in_disc, d_out_disc=d_out_disc,
             d_in_packets=d_in_packets, d_out_packets=d_out_packets)
    if load_pct is not None:
        c.setdefault("in_load", load_pct)
        c.setdefault("out_load", load_pct)
    errors, discards = d_in_err + d_out_err, d_in_disc + d_out_disc
    kind = "errors" if errors and not discards else "discards" if discards and not errors else "mixed"
    return build_alert(kind, descr, ifx, label, c, confirm_cycles)


def apply_port_counters(sw, counters, threshold):
    """Пакетно пишет метрики, затем обновляет инциденты и отправляет уведомления."""
    s = get_settings()
    err_thr = max(1, int(s.get("port_err_threshold", "10") or 10))
    disc_thr = max(0, int(s.get("port_discard_threshold", "10") or 0))
    alert_cycles = max(1, min(20, int(s.get("port_alert_cycles", "2") or 2)))
    speed_alert_pct = max(50, min(99, int(s.get("port_speed_alert", "90") or 90)))
    quiet_background = s.get("port_discard_quiet_background") == "1"
    deep_enabled = s.get("port_deep_diag", "1") == "1"
    label = switch_title(sw['name'], sw['ip'])
    ts = now()
    sid = sw["id"]
    last = {}
    for r in q("SELECT if_index, in_octets, out_octets, in_errors, out_errors, "
               "in_discards, out_discards, in_packets, out_packets, ts, speed_bps, "
               "in_octets_bits, out_octets_bits FROM port_counters "
               "WHERE switch_id=? AND ts = (SELECT MAX(ts) FROM port_counters p2 "
               "WHERE p2.switch_id=? AND p2.if_index=port_counters.if_index)",
               (sid, sid)):
        last[int(r["if_index"])] = r
    states = {int(r["if_index"]): r for r in q(
        "SELECT * FROM port_counter_state WHERE switch_id=?", (sid,))}
    open_incidents = {(int(r["if_index"]), r["kind"]) for r in q(
        "SELECT if_index, kind FROM port_incidents "
        "WHERE switch_id=? AND status<>'resolved'", (sid,))}

    counter_rows = []
    state_deletes = []
    state_rows = []
    samples = []
    deferred = []
    bad_ports, alert_jobs, discard_ports = {}, {}, set()
    for ifx, cur in counters.items():
        ifx = int(ifx)
        prev = last.get(ifx)
        counter_rows.append((
            sid, ifx, ts, cur["in_oct"], cur["out_oct"], cur["in_err"], cur["out_err"],
            cur["in_disc"], cur["out_disc"], cur.get("in_packets"), cur.get("out_packets"),
            cur["speed"], int(cur.get("in_oct_bits", 32)), int(cur.get("out_oct_bits", 32))))
        if not prev:
            state_deletes.append((sid, ifx))
            continue
        try:
            dt = (datetime.strptime(ts, TS_FMT) - datetime.strptime(prev["ts"], TS_FMT)).total_seconds()
        except (ValueError, TypeError):
            dt = 0
        if dt <= 0:
            continue
        # Ошибки и discards обрабатываются независимо от достоверности дельты трафика.
        d_in_err = max(0, cur["in_err"] - prev["in_errors"])
        d_out_err = max(0, cur["out_err"] - prev["out_errors"])
        d_in_disc = max(0, cur["in_disc"] - prev["in_discards"])
        d_out_disc = max(0, cur["out_disc"] - prev["out_discards"])
        d_in_packets = _optional_counter_delta(cur.get("in_packets"), prev["in_packets"])
        d_out_packets = _optional_counter_delta(cur.get("out_packets"), prev["out_packets"])
        errors = d_in_err + d_out_err
        discards = d_in_disc + d_out_disc
        speed = cur["speed"] or prev["speed_bps"] or 0
        rates = traffic_rates(
            cur["in_oct"], prev["in_octets"], cur["out_oct"], prev["out_octets"], dt,
            speed, cur.get("in_oct_bits", 32), cur.get("out_oct_bits", 32),
            prev["in_octets_bits"], prev["out_octets_bits"])
        # Недостоверный интервал сохраняется с нулевым трафиком, но без потери
        # ошибок/discards; следующий замер начнётся с только что записанного baseline.
        in_bps, out_bps = rates if rates is not None else (0.0, 0.0)
        have_load = rates is not None and speed > 0
        in_load = in_bps * 100 / speed if have_load else None
        out_load = out_bps * 100 / speed if have_load else None
        load_pct = max(in_bps, out_bps) * 100 / speed if have_load else None
        state = states.get(ifx)
        error_streak = int(state["error_streak"]) if state else 0
        discard_streak = int(state["discard_streak"]) if state else 0
        combined_streak = int(state["combined_streak"]) if state else 0
        error_notified = int(state["error_notified"]) if state else 0
        discard_notified = int(state["discard_notified"]) if state else 0
        combined_notified = int(state["combined_notified"]) if state else 0
        report_errors = report_discards = False
        confirmed = 0
        if disc_thr > 0:
            error_bad = errors >= err_thr
            discard_bad = discards >= disc_thr
            if discard_bad and quiet_background and is_background({
                    "dt": dt, "d_in_err": d_in_err, "d_out_err": d_out_err, "d_in_disc": d_in_disc,
                    "d_out_disc": d_out_disc, "d_in_packets": d_in_packets, "in_load": in_load}):
                discard_bad = False               # фоновые потери: ни серии, ни инцидента, ни уведомления
            error_streak = error_streak + 1 if error_bad else 0
            discard_streak = discard_streak + 1 if discard_bad else 0
            if not error_bad:
                error_notified = 0
            if not discard_bad:
                discard_notified = 0
            if error_bad and error_streak >= alert_cycles and not error_notified:
                report_errors, error_notified, confirmed = True, 1, error_streak
            if discard_bad and discard_streak >= alert_cycles and not discard_notified:
                report_discards, discard_notified = True, 1
                confirmed = max(confirmed, discard_streak)
            combined_streak = combined_notified = 0
        else:
            # Режим совместимости: прежний общий порог errors+discards.
            combined_bad = errors + discards >= err_thr
            combined_streak = combined_streak + 1 if combined_bad else 0
            if not combined_bad:
                combined_notified = 0
            if combined_bad and combined_streak >= alert_cycles and not combined_notified:
                report_errors = report_discards = True
                combined_notified, confirmed = 1, combined_streak
            error_streak = discard_streak = error_notified = discard_notified = 0
        port_bad = (error_bad or discard_bad) if disc_thr > 0 else combined_bad
        if port_bad:
            bad_ports[ifx] = errors + discards
        if (discard_bad if disc_thr > 0 else combined_bad and discards > 0):
            discard_ports.add(ifx)
        state_rows.append((
            sid, ifx, error_streak, discard_streak, combined_streak,
            error_notified, discard_notified, combined_notified, ts))
        samples.append({"switch_id": sid, "if_index": ifx, "ts": ts,
                        "in_bps": in_bps, "out_bps": out_bps,
                        "errors": errors, "discards": discards, "speed_bps": speed})
        if report_errors or report_discards:
            # Текст собирается после точечного опроса проблемных портов: ему нужны доп. счётчики.
            alert_jobs[ifx] = {
                "dt": dt, "d_in_err": d_in_err, "d_out_err": d_out_err, "d_in_disc": d_in_disc,
                "d_out_disc": d_out_disc, "d_in_packets": d_in_packets, "d_out_packets": d_out_packets,
                "in_load": in_load, "out_load": out_load, "speed": speed, "load_pct": load_pct,
                "confirmed": confirmed, "report_errors": report_errors, "report_discards": report_discards}
        if disc_thr > 0:
            incident_specs = (
                ("port_errors", error_bad, error_streak, report_errors),
                ("port_discards", discard_bad, discard_streak, report_discards),
            )
        else:
            incident_specs = (("port_combined", combined_bad, combined_streak, bool(report_errors or report_discards)),)
        incident_jobs = []
        for incident_kind, incident_bad, incident_streak, include_details in incident_specs:
            # Нормальный или ещё не подтверждённый порт без открытого инцидента
            # не требует отдельного SQLite-подключения и транзакции.
            confirmed_bad = incident_bad and incident_streak >= alert_cycles
            if not confirmed_bad and (ifx, incident_kind) not in open_incidents:
                continue
            incident_jobs.append((incident_kind, incident_bad, incident_streak, include_details))
        deferred.append([ifx, cur, errors, discards, load_pct, None,
                         in_bps, out_bps, speed, incident_jobs])

    # Точечный опрос проблемных портов (только они, не более DEEP_DIAG_PORTS) и сборка текстов тревог.
    deep_delta, diag_rows = {}, []
    if deep_enabled and bad_ports:
        suspects = [i for i, _ in sorted(bad_ports.items(), key=lambda kv: -kv[1])[:DEEP_DIAG_PORTS]]
        try:
            fresh = fetch_port_diag(sw, suspects) or {}
        except Exception as exc:  # noqa: BLE001
            print(f"[port-diagnosis] доп. счётчики недоступны: {exc}", flush=True)
            fresh = {}
        for ifx, sample in fresh.items():
            previous = q("SELECT in_mcast, in_bcast, in_unknown, ts FROM port_diag "
                         "WHERE switch_id=? AND if_index=? ORDER BY ts DESC LIMIT 1", (sid, ifx), one=True)
            deep_delta[ifx] = _diag_delta(previous, sample, ts)
            diag_rows.append((sid, ifx, ts, sample.get("in_mcast"), sample.get("in_bcast"), sample.get("in_unknown")))
    for entry in deferred:
        job = alert_jobs.get(entry[0])
        if job:
            ctx = _port_context(sw, entry[0], entry[1], job, deep_delta.get(entry[0]),
                                len(discard_ports), len(counters))
            entry[5] = _port_counter_alert(
                entry[1]["descr"], entry[0], label, job["dt"], job["d_in_err"], job["d_out_err"],
                job["d_in_disc"], job["d_out_disc"], d_in_packets=job["d_in_packets"],
                d_out_packets=job["d_out_packets"], load_pct=job["load_pct"], confirm_cycles=job["confirmed"],
                report_errors=job["report_errors"], report_discards=job["report_discards"], ctx=ctx)

    # Один цикл устройства фиксируется атомарно: при сбое не остаётся части
    # счётчиков, состояния streak или часовой агрегации без остальных данных.
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        c.execute("BEGIN IMMEDIATE")
        c.executemany(
            "INSERT OR REPLACE INTO port_counters(switch_id, if_index, ts, "
            "in_octets, out_octets, in_errors, out_errors, in_discards, out_discards, "
            "in_packets, out_packets, speed_bps, in_octets_bits, out_octets_bits) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", counter_rows)
        c.executemany("DELETE FROM port_counter_state WHERE switch_id=? AND if_index=?",
                      state_deletes)
        c.executemany(
            "INSERT INTO port_counter_state(switch_id, if_index, error_streak, discard_streak, "
            "combined_streak, error_notified, discard_notified, combined_notified, updated) "
            "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(switch_id, if_index) DO UPDATE SET "
            "error_streak=excluded.error_streak, discard_streak=excluded.discard_streak, "
            "combined_streak=excluded.combined_streak, error_notified=excluded.error_notified, "
            "discard_notified=excluded.discard_notified, combined_notified=excluded.combined_notified, "
            "updated=excluded.updated", state_rows)
        record_port_samples(samples, c)
        if diag_rows:
            c.executemany("INSERT OR REPLACE INTO port_diag(switch_id, if_index, ts, in_mcast, in_bcast, in_unknown) "
                          "VALUES(?,?,?,?,?,?)", diag_rows)
            for row in diag_rows:                 # для сравнения хватает двух-трёх последних выборок
                c.execute("DELETE FROM port_diag WHERE switch_id=? AND if_index=? AND ts NOT IN ("
                          "SELECT ts FROM port_diag WHERE switch_id=? AND if_index=? ORDER BY ts DESC LIMIT 3)",
                          (row[0], row[1], row[0], row[1]))
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

    # Внешние уведомления и жизненный цикл инцидентов начинаются только после
    # успешного commit метрик. Порядок recovery → alert → high-load сохранён.
    for ifx, cur, errors, discards, load_pct, alert_text, in_bps, out_bps, speed, incident_jobs in deferred:
        for incident_kind, incident_bad, incident_streak, include_details in incident_jobs:
            incident = sync_port_incident(
                sw, ifx, cur, incident_kind, incident_bad, incident_streak, alert_cycles,
                errors=errors, discards=discards, load_pct=load_pct,
                details=alert_text if include_details else None, ts=ts)
            if incident["recovery"]:
                notify(incident["recovery"], send=s.get("notify_up") == "1")
        if alert_text:
            notify(alert_text)
        if load_pct is not None and load_pct >= speed_alert_pct:
            notify(f"📈 Высокая загрузка порта {cur['descr']} (#{ifx}) на {label}: "
                   f"{_fmt_rate(in_bps)} in / {_fmt_rate(out_bps)} out "
                   f"({load_pct:.0f}% от {speed / 1_000_000:.0f} Мбит/с). "
                   f"Возможно, узкое место.")


def check_switch(sw, strict=True):
    """Возвращает (доступен, данные SNMP | None, текст ошибки, snmp_не_ответил, latency_ms).
    SNMP-свич, у которого молчит SNMP, при strict=True считается недоступным; ping нужен лишь
    чтобы в причине написать, что именно не отвечает («свич лёг» или «закрыт SNMP/community»)."""
    if sw["check_type"] == "snmp":
        try:
            ok, extra = check_snmp(sw)
            return ok, extra, "", False, 0     # SNMP-запрос = собственная «задержка», отдельно не измеряем
        except Exception as e:  # noqa: BLE001
            err = str(e)[:200] or e.__class__.__name__
            ok, lat = _check_basic(sw)
            if ok:
                if not strict:
                    return True, None, err, True, lat
                return False, None, "SNMP не отвечает (ping проходит — проверьте SNMP/community на свиче): " + err, True, lat
            return False, None, "SNMP и ping не отвечают: " + err, True, 0
    ok, lat = _check_basic(sw)
    return ok, None, "", False, lat


def _check_basic(sw):
    """Возвращает (ok, latency_ms) — пинг/TCP с измерением задержки."""
    ip = sw["ip"]
    try:
        if sw["check_type"] == "tcp" and sw["port"]:
            t0 = time.time()
            with socket.create_connection((ip, int(sw["port"])), timeout=3):
                return True, int((time.time() - t0) * 1000)
        # ping: парсим вывод чтобы вытащить latency (Linux: «time=12.3 ms», Windows: «time=12ms»)
        cmd = (["ping", "-n", "1", "-w", "2000", ip] if IS_WIN
               else ["ping", "-c", "1", "-W", "2", ip])
        cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=6, text=True)
        if cp.returncode != 0:
            return False, 0
        m = re.search(r"time[=<]([\d.]+)\s*ms", cp.stdout or "")
        lat = int(float(m.group(1))) if m else 0
        return True, lat
    except Exception:  # noqa: BLE001
        return False, 0


def recent_downs(label, hours=1):
    since = (datetime.now() - timedelta(hours=hours)).strftime(TS_FMT)
    return q("SELECT COUNT(*) c FROM events WHERE ts>=? AND text LIKE ?",
             (since, f"🔴 Свич недоступен: {label}%"), one=True)["c"]


def apply_result(sw, ok, threshold, err="", snmp_failed=False, pend=None, latency_ms=0):
    ts = now()
    label = switch_title(sw['name'], sw['ip'])
    sid = sw["id"]
    # Зависимости и обслуживание: пишем в uptime_log всегда, но тревоги можем подавить
    in_maint = is_in_maintenance(sw)
    parent_down = is_parent_down(sid) if get_settings().get("parent_suppress") == "1" else False
    suppress_alerts = in_maint or parent_down
    # Записываем latency и uptime-точку
    if latency_ms is not None:
        q("UPDATE switches SET last_latency_ms=? WHERE id=?", (int(latency_ms), sid))
    try:
        record_uptime(sid, ok, latency_ms)
    except Exception:  # noqa: BLE001
        pass
    if ok:
        if sw["status"] == "down":
            try:
                delta = datetime.now() - datetime.strptime(sw["last_change"], TS_FMT)
                dur = f" Простой: {int(delta.total_seconds() // 60)} мин."
            except Exception:  # noqa: BLE001
                dur = ""
            if suppress_alerts:
                # свич поднялся, но мы его не алертили как упавший — не алертим и восстановление
                pass
            else:
                emit("up", f"✅ Свич снова доступен: {label}.{dur}", pend,
                     send=get_settings()["notify_up"] == "1")
        changed = ts if sw["status"] != "up" else sw["last_change"]
        q("UPDATE switches SET status='up', fail_count=0, last_check=?, last_change=?, last_error=? WHERE id=?",
          (ts, changed, err or None, sid))
        if sw["check_type"] == "snmp":        # свич жив по ping, но SNMP молчит — отдельное предупреждение
            warn = sw["snmp_warn"] or 0
            if snmp_failed:
                sf = (sw["snmp_fail"] or 0) + 1
                if sf >= threshold and not warn and not suppress_alerts:
                    notify(f"⚠️ SNMP не отвечает, хотя свич пингуется: {label}. {err}")
                    warn = 1
                q("UPDATE switches SET snmp_fail=?, snmp_warn=? WHERE id=?", (sf, warn, sid))
            elif warn or sw["snmp_fail"]:
                if warn and not suppress_alerts:
                    notify(f"✅ SNMP снова отвечает: {label}")
                q("UPDATE switches SET snmp_fail=0, snmp_warn=0 WHERE id=?", (sid,))
    else:
        fc = sw["fail_count"] + 1
        if fc >= threshold and sw["status"] != "down":
            if suppress_alerts:
                # Не алертим: свич в обслуживании, либо родитель уже упал и мы об этом сообщили
                # В журнал всё же пишем — для отчётов
                why = " (обслуживание)" if in_maint else " (родитель недоступен)"
                q("INSERT INTO events(ts, text) VALUES(?, ?)",
                  (ts, f"🔴 Свич недоступен: {label}{why}" + (f"\n{err}" if err else "")))
                q("UPDATE switches SET status='down', snmp_warn=0, snmp_fail=0, fail_count=?, "
                  "last_check=?, last_change=?, last_error=? WHERE id=?",
                  (fc, ts, ts, err or None, sid))
            else:
                flaps = recent_downs(label) + 1
                text = f"🔴 Свич недоступен: {label}"
                if err:
                    text += f"\n{err}"
                if flaps >= FLAP_N:
                    text += f"\n⚠️ Нестабильная связь: {flaps}-е падение за последний час"
                emit("down", text, pend)
                q("UPDATE switches SET status='down', snmp_warn=0, snmp_fail=0, fail_count=?, "
                  "last_check=?, last_change=?, last_error=? WHERE id=?",
                  (fc, ts, ts, err or None, sid))
        else:
            q("UPDATE switches SET fail_count=?, last_check=?, last_error=? WHERE id=?",
              (fc, ts, err or None, sid))


def run_checks():
    s = get_settings()
    threshold = max(1, int(s["threshold"] or 1))
    strict = s["snmp_strict"] != "0"
    switches = q("SELECT * FROM switches WHERE enabled=1")
    if not switches:
        return
    # Сортируем свичи по глубине в дереве зависимостей (родители вперёд).
    # Так при apply_result дочерних уже будет знать статус родителя.
    depth_cache = {}
    def _depth(sw):
        sid = sw["id"]
        if sid not in depth_cache:
            depth_cache[sid] = switch_depth(sid)
        return depth_cache[sid]
    switches = sorted(switches, key=_depth)
    with ThreadPoolExecutor(max_workers=min(32, len(switches))) as ex:
        results = list(ex.map(lambda sw: (sw, *check_switch(sw, strict)), switches))
    pend = {"down": [], "up": []}
    for sw, ok, extra, err, snmp_failed, lat in results:
        try:
            apply_result(sw, ok, threshold, err, snmp_failed, pend, latency_ms=lat)
            if ok and extra:
                apply_snmp_extra(sw, extra, threshold)
        except Exception as e:  # noqa: BLE001  — сбой по одному свичу не должен останавливать остальных
            print(f"apply error for {sw['ip']}:", e)
    flush_pending(pend)


CHECK_LOCK = threading.Lock()


MONITOR_PROCESS_STARTED = time.monotonic()


LAST_CYCLE = None


LAST_CYCLE_MONOTONIC = None


CYCLE_STARTED = ""


CYCLE_STARTED_MONOTONIC = None


LAST_CYCLE_ERROR = ""


CYCLES_TOTAL = 0


def cycle():
    """Один полный цикл: проверка всех свичей + отправка очереди в Telegram."""
    global LAST_CYCLE, LAST_CYCLE_MONOTONIC, CYCLE_STARTED, CYCLE_STARTED_MONOTONIC
    global LAST_CYCLE_ERROR, CYCLES_TOTAL
    with CHECK_LOCK:
        CYCLE_STARTED = now()
        CYCLE_STARTED_MONOTONIC = time.monotonic()
        try:
            run_checks()
            flush_outbox()
            LAST_CYCLE = time.time()
            LAST_CYCLE_MONOTONIC = time.monotonic()
            LAST_CYCLE_ERROR = ""
        except Exception as e:  # noqa: BLE001
            LAST_CYCLE_ERROR = f"{now()} — {e}"
            raise
        finally:
            CYCLE_STARTED = ""
            CYCLE_STARTED_MONOTONIC = None
            CYCLES_TOTAL += 1


def monitor_health():
    """Watchdog незавершённого опроса: LAST_CYCLE сам по себе зависший lock не замечает."""
    try:
        interval = max(5, int(get_settings()["interval"]))
    except (ValueError, TypeError):
        interval = 30
    limit = MONITOR_STALE_AFTER or interval * 3 + 60
    current_mono = time.monotonic()
    running = CYCLE_STARTED_MONOTONIC is not None
    if running:
        reference = CYCLE_STARTED_MONOTONIC
    elif LAST_CYCLE_MONOTONIC is not None:
        reference = LAST_CYCLE_MONOTONIC
    else:
        reference = MONITOR_PROCESS_STARTED
    age = max(0, int(current_mono - reference))
    last_age = (max(0, int(current_mono - LAST_CYCLE_MONOTONIC))
                if LAST_CYCLE_MONOTONIC is not None else None)
    primary = cluster_am_i_primary()
    grace = primary and current_mono - cluster_service._cluster_primary_since < max(15, interval + 10)
    stale = current_mono - reference > limit and not grace
    return {
        "ok": not stale,
        "stale": stale,
        "primary": primary,
        "running": running,
        "current_cycle_started": CYCLE_STARTED or None,
        "current_cycle_age_sec": age if running else None,
        "last_cycle": datetime.fromtimestamp(LAST_CYCLE).strftime(TS_FMT) if LAST_CYCLE else None,
        "last_cycle_age_sec": last_age,
        "age_sec": age,
        "limit_sec": limit,
        "starting_grace": grace,
        "last_error": LAST_CYCLE_ERROR,
        "cycles_total": CYCLES_TOTAL,
    }


def prune_events():
    cutoff = (datetime.now() - timedelta(days=EVENTS_KEEP_DAYS)).strftime(TS_FMT)
    q("DELETE FROM events WHERE ts<?", (cutoff,))
    q("DELETE FROM port_counters WHERE ts<?", ((datetime.now() - timedelta(days=2)).strftime(TS_FMT),))
    q("DELETE FROM port_diag WHERE ts<?", ((datetime.now() - timedelta(days=2)).strftime(TS_FMT),))
    cutoff30 = (datetime.now() - timedelta(days=30)).strftime(TS_FMT)
    q("DELETE FROM port_hourly WHERE hour<?", (cutoff30,))
    q("DELETE FROM port_link_history WHERE ts<?", (cutoff30,))
    q("DELETE FROM uptime_log WHERE ts<?", ((datetime.now() - timedelta(days=35)).strftime(TS_FMT),))
    q("DELETE FROM port_clients WHERE last_seen<?", ((datetime.now() - timedelta(days=HIST_KEEP_DAYS)).strftime(TS_FMT),))
    q("DELETE FROM port_clients WHERE switch_id NOT IN (SELECT id FROM switches)")
    q("DELETE FROM topology_ignored WHERE a_switch_id NOT IN (SELECT id FROM switches) "
      "OR b_switch_id NOT IN (SELECT id FROM switches)")
    q("DELETE FROM switch_uplinks WHERE switch_id NOT IN (SELECT id FROM switches) "
      "OR parent_id NOT IN (SELECT id FROM switches)")
    q("DELETE FROM clients WHERE updated<?", ((datetime.now() - timedelta(days=90)).strftime(TS_FMT),))
    from .syslog import prune_syslog
    prune_syslog()


def _file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def db_stats():
    """Размер файла/WAL и свободные страницы без тяжёлой проверки целостности."""
    stats = {
        "ok": True, "error": "", "path": DB_PATH,
        "db_bytes": _file_size(DB_PATH), "wal_bytes": _file_size(DB_PATH + "-wal"),
        "page_count": 0, "freelist_count": 0, "page_size": 0, "free_bytes": 0,
        "busy": _db_maintenance_lock.locked(),
    }
    c = None
    try:
        c = sqlite3.connect(DB_PATH, timeout=10)
        stats["page_count"] = int(c.execute("PRAGMA page_count").fetchone()[0])
        stats["freelist_count"] = int(c.execute("PRAGMA freelist_count").fetchone()[0])
        stats["page_size"] = int(c.execute("PRAGMA page_size").fetchone()[0])
        stats["free_bytes"] = stats["freelist_count"] * stats["page_size"]
    except Exception as e:  # noqa: BLE001 — карточка настроек должна показать ошибку, а не упасть
        stats.update(ok=False, error=str(e))
    finally:
        if c is not None:
            c.close()
    stats["total_bytes"] = stats["db_bytes"] + stats["wal_bytes"]
    for key in ("db_bytes", "wal_bytes", "total_bytes", "free_bytes"):
        stats[key.replace("_bytes", "_human")] = _format_bytes(stats[key])
    stats.update(_db_maintenance_state)
    return stats


def db_maintenance(vacuum=False):
    """Проверка, очистка, optimize и checkpoint; VACUUM только вручную после копии."""
    if CLUSTER_ENABLED and not cluster_am_i_primary():
        raise RuntimeError("обслуживание БД доступно только на primary")
    if not _db_maintenance_lock.acquire(blocking=False):
        raise RuntimeError("обслуживание БД уже выполняется")
    started = time.monotonic()
    _db_maintenance_state.update(last_attempt=now(), last_error="")
    c = None
    backup = None
    try:
        before = db_stats()
        if not before["ok"]:
            raise RuntimeError("не удалось прочитать состояние БД: " + before["error"])
        if vacuum:
            # До VACUUM обязателен независимый согласованный снимок.
            backup = create_backup("manual", "pre-vacuum")
        c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.execute("PRAGMA busy_timeout=30000")
        errors = [r[0] for r in c.execute("PRAGMA integrity_check")]
        if errors != ["ok"]:
            raise ValueError("integrity_check: " + "; ".join(errors[:3]))
        prune_events()
        c.execute("PRAGMA optimize").fetchall()
        if vacuum:
            c.execute("VACUUM")
            errors = [r[0] for r in c.execute("PRAGMA integrity_check")]
            if errors != ["ok"]:
                raise ValueError("integrity_check после VACUUM: " + "; ".join(errors[:3]))
        checkpoint = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint and checkpoint[0]:
            raise sqlite3.OperationalError("WAL checkpoint отложен: база занята другой транзакцией")
        after = db_stats()
        reclaimed = before["total_bytes"] - after["total_bytes"]
        result = {
            "vacuum": bool(vacuum), "before": before, "after": after,
            "reclaimed_bytes": reclaimed,
            "reclaimed_human": ("−" if reclaimed < 0 else "") + _format_bytes(abs(reclaimed)),
            "duration_sec": round(time.monotonic() - started, 2),
            "backup": backup,
        }
        _db_maintenance_state.update(
            last_success=now(), last_error="",
            last_duration_sec=result["duration_sec"],
            last_vacuum=now() if vacuum else _db_maintenance_state["last_vacuum"])
        print(f"db maintenance: {'VACUUM' if vacuum else 'optimize'} завершён за "
              f"{result['duration_sec']} с; изменение размера {result['reclaimed_human']}")
        return result
    except Exception as e:  # noqa: BLE001
        _db_maintenance_state["last_error"] = f"{now()} — {e}"
        raise
    finally:
        if c is not None:
            c.close()
        _db_maintenance_lock.release()


def cycle_age():
    """(секунд с последнего цикла | None, порог «монитор завис»)."""
    try:
        interval = max(5, int(get_settings()["interval"]))
    except (ValueError, TypeError):
        interval = 30
    age = None if LAST_CYCLE is None else int(time.time() - LAST_CYCLE)
    return age, interval * 3 + 60


def monitor_loop():
    last_prune = 0
    last_maintenance = 0.0
    while True:
        task_heartbeat("monitor")
        try:
            if cluster_am_i_primary():
                cycle()
                if time.time() - last_prune > 3600:
                    try:
                        prune_events()
                    except Exception as e:  # noqa: BLE001
                        print("prune error:", e)
                    last_prune = time.time()
                if not last_maintenance or time.monotonic() - last_maintenance >= DB_MAINTENANCE_INTERVAL:
                    try:
                        # Автоматически только лёгкое обслуживание, никогда не VACUUM.
                        db_maintenance(vacuum=False)
                    except Exception as e:  # noqa: BLE001
                        print("db maintenance error:", e)
                    last_maintenance = time.monotonic()
        except Exception as e:  # noqa: BLE001
            task_heartbeat("monitor", str(e))
            print("monitor error:", e)
        try:
            interval = max(5, int(get_settings()["interval"]))
        except Exception:  # noqa: BLE001
            interval = 30
        MONITOR_WAKE.wait(interval)      # повышение в MASTER будит цикл немедленно
        MONITOR_WAKE.clear()


def switch_list():
    """Данные для таблицы на главной и для автообновления."""
    n = datetime.now()

    def ago(ts):
        if not ts:
            return None
        try:
            return max(0, int((n - datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")).total_seconds()))
        except ValueError:
            return None

    out = []
    # Словарь parent_id -> name для подсказок
    sw_names = {r["id"]: r["name"] for r in q("SELECT id, name FROM switches")}
    # Переходы в down за сутки: видны даже после восстановления устройства.
    # Читаем журнал одним запросом, а не делаем отдельный запрос для каждого свича.
    down_24h_at = {}
    down_prefix = "🔴 Свич недоступен: "
    since_24h = (n - timedelta(hours=24)).strftime(TS_FMT)
    recent_down_events = q(
        "SELECT ts, text FROM events WHERE ts>=? AND text LIKE ? ORDER BY ts DESC",
        (since_24h, down_prefix + "%"))
    for event in recent_down_events:
        first_line = (event["text"] or "").split("\n", 1)[0]
        if not first_line.startswith(down_prefix):
            continue
        label = first_line[len(down_prefix):]
        for suffix in (" (обслуживание)", " (родитель недоступен)"):
            if label.endswith(suffix):
                label = label[:-len(suffix)]
                break
        down_24h_at.setdefault(label, event["ts"])
    manual_port_labels = {(r["switch_id"], str(r["if_index"])): r["label"]
                          for r in q("SELECT switch_id, if_index, label FROM port_labels")}
    for r in q("SELECT * FROM switches"):
        down_ports = []
        try:
            for idx, e in json.loads(r["port_state"] or "{}").items():
                if e.get("state") == "down":
                    down_ports.append(manual_port_labels.get((r["id"], str(idx)))
                                      or e.get("descr") or f"#{idx}")
        except (ValueError, AttributeError):
            pass
        # maintenance: True если сейчас активно
        maint_until = r["maintenance_until"]
        maint_active = False
        if maint_until:
            try:
                maint_active = datetime.strptime(maint_until, TS_FMT) > n
            except (ValueError, TypeError):
                maint_active = False
        label = switch_title(r['name'], r['ip'])
        currently_down = r["status"] == "down" and bool(r["enabled"])
        had_down_24h = currently_down or label in down_24h_at
        last_down = down_24h_at.get(label) or (r["last_change"] if currently_down else None)
        out.append({
            "id": r["id"], "name": r["name"], "ip": r["ip"], "type": r["check_type"],
            "port": r["port"], "enabled": bool(r["enabled"]), "status": r["status"],
            "watch": len([x for x in (r["watch_ports"] or "").split(",") if x.strip()]),
            "down_ports": down_ports,
            "check_ago": ago(r["last_check"]), "since": ago(r["last_change"]),
            "last_check": r["last_check"], "last_change": r["last_change"],
            "err": r["last_error"] or "", "snmp_warn": bool(r["snmp_warn"]),
            "parent_id": r["parent_id"], "parent_name": sw_names.get(r["parent_id"], "") if r["parent_id"] else "",
            "maintenance": maint_active, "maintenance_until": maint_until if maint_active else None,
            "latency_ms": r["last_latency_ms"] or 0,
            "down_24h": had_down_24h, "last_down": last_down,
            "ubnt": _parse_ubnt_for_list(r["ubnt_state"]),
        })
    return out


def _parse_ubnt_for_list(raw):
    """Извлекает wireless RSSI/CCQ из ubnt_state для краткого отображения в таблице."""
    if not raw:
        return None
    try:
        ubnt = json.loads(raw)
    except (ValueError, TypeError):
        return None
    radios = ubnt.get("radios", [])
    if not radios:
        return {"type": ubnt.get("type", ""), "radios": 0}
    # Краткая сводка — первый радио
    r = radios[0]
    return {
        "type": ubnt.get("type", ""),
        "radios": len(radios),
        "rssi": r.get("rssi_dbm", 0),
        "ccq": r.get("ccq_pct", 0),
        "noise": r.get("noise_dbm", 0),
        "tx": r.get("tx_rate_mbps", 0),
        "rx": r.get("rx_rate_mbps", 0),
        "essid": r.get("essid", ""),
        "mode": r.get("mode", ""),
        "freq": r.get("freq_mhz", 0),
    }
