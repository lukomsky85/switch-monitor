"""FDB, диагностика, SNMP traps, Ubiquiti и MikroTik."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from datetime import timedelta
import hashlib
import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import time
from .cluster import cluster_am_i_primary
from .config import DB_PATH, HIST_MAX_PER_PORT, MAX_IF_INDEX, TS_FMT
from .db import get_settings, now, q, set_setting
from .notifications import notify
from .oui import oui_lookup
from .state import task_heartbeat
from .snmp import OID_BPORT_IF, OID_DFDB_PORT, OID_DFDB_STATUS, OID_IFINDEX_PREFIX, OID_QFDB_PORT, OID_QFDB_STATUS, SNMP_TRAP_PORT, SnmpError, TRAP_OID_AUTHFAIL, TRAP_OID_COLDSTART, TRAP_OID_EGPNEIGHBORLOSS, TRAP_OID_LINKDOWN, TRAP_OID_LINKUP, TRAP_OID_SYSUPTIME, TRAP_OID_VAR, TRAP_OID_WARMSTART, UBNT_OID_AIRMAXAC, UBNT_OID_RADIO_CCQ, UBNT_OID_RADIO_ESSID, UBNT_OID_RADIO_FREQ, UBNT_OID_RADIO_MAC, UBNT_OID_RADIO_MODE, UBNT_OID_RADIO_NOISE, UBNT_OID_RADIO_RSSI, UBNT_OID_RADIO_RXRATE, UBNT_OID_RADIO_TABLE, UBNT_OID_RADIO_TXPOWER, UBNT_OID_RADIO_TXRATE, V1_GENERIC_TRAPS, _dec_oid, _decode_value, _read, decode_text, snmp_request_for, snmp_walk_cols_for
from .topology import is_in_maintenance, is_parent_down

FDB_CACHE = {}


FDB_SKIP = {}      # свичи, не отдающие таблицу MAC: не опрашиваем фоном час


MOVED_QUIET = {}   # {(sid, mac): last_notify_ts} — чтобы не спамить о переездах


LOOP_QUIET = {}    # {sid: last_notify_ts} — чтобы не спамить о петлях


def _client_label(mac):
    """Имя/IP/MAC + производитель (OUI) — для уведомлений."""
    r = q("SELECT ip, name, comment FROM clients WHERE mac=?", (mac,), one=True)
    parts = []
    if r:
        parts = [x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{mac}]") if x]
    else:
        parts = [mac]
    vendor = oui_lookup(mac)
    if vendor:
        parts.append(f"({vendor})")
    return " ".join(parts)


def switch_title(name, ip):
    """«имя (ip)»; если имя совпадает с адресом, адрес не повторяется («192.168.10.38», а не «… (192.168.10.38)»)."""
    name, ip = str(name or "").strip(), str(ip or "").strip()
    return ip if not name or name.lower() == ip.lower() else f"{name} ({ip})"


def _switch_label(sid):
    r = q("SELECT name, ip FROM switches WHERE id=?", (sid,), one=True)
    if not r:
        return f"#{sid}"
    return switch_title(r['name'], r['ip'])


def _port_descr(sid, ifx):
    """Пользовательская подпись важнее SNMP ifDescr/ifAlias; исходное описание сохраняется."""
    r = q("SELECT s.port_state, l.label FROM switches s "
          "LEFT JOIN port_labels l ON l.switch_id=s.id AND l.if_index=? "
          "WHERE s.id=?", (int(ifx), sid), one=True)
    if r and r["label"]:
        return r["label"]
    if r and r["port_state"]:
        try:
            st = json.loads(r["port_state"])
            e = st.get(str(ifx))
            if e and e.get("descr"):
                return e["descr"]
        except (ValueError, TypeError):
            pass
    return f"#{ifx}"


# Условие для запросов к port_clients p + switches s: строки с портов, назначенных аплинком вручную, — не клиенты.
NOT_UPLINK_SQL = "NOT (',' || COALESCE(s.uplink_ports,'') || ',' LIKE '%,' || p.if_index || ',%')"


def parse_port_list(value):
    """'3, 24,x' -> {3, 24}: ifIndex из текстового поля свича (watch_ports / uplink_ports)."""
    return {int(x) for x in str(value or "").split(",") if x.strip().isdigit() and 0 < int(x) <= MAX_IF_INDEX}


def manual_uplinks(sid):
    """Порты свича, которые оператор назначил аплинком/транком вручную."""
    row = q("SELECT uplink_ports FROM switches WHERE id=?", (sid,), one=True)
    return parse_port_list(row["uplink_ports"]) if row else set()


def record_fdb(sid, fdb):
    """Запоминает, какие MAC видны на каких портах. Аплинки пропускаем: назначенные вручную
    (если свич отдаёт неверную таблицу или у транка мало MAC) и определённые автоматически (много MAC).
    Заодно детектим новые MAC и переехавшие между портами — шлём уведомления."""
    s = get_settings()
    if s["mac_history"] != "1":
        return
    ts = now()
    notify_new = s.get("notify_new_device") == "1"
    notify_moved = s.get("notify_moved_device") == "1"
    new_quiet_h = max(1, int(s.get("new_device_quiet_h", "24") or 24))
    moved_quiet_m = max(5, int(s.get("moved_device_quiet_m", "30") or 30))
    since_new = (datetime.now() - timedelta(hours=new_quiet_h)).strftime(TS_FMT)
    moved_cutoff = time.time() - moved_quiet_m * 60
    sw_label = _switch_label(sid) if (notify_new or notify_moved) else ""
    manual = manual_uplinks(sid)
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for ifx, items in fdb["ports"].items():
            if len(items) > HIST_MAX_PER_PORT or int(ifx) in manual:
                continue
            for mac, vlan in items:
                # Текущее положение MAC в port_clients (последнее известное)
                cur = c.execute("SELECT if_index, last_seen FROM port_clients "
                                "WHERE switch_id=? AND mac=? ORDER BY last_seen DESC LIMIT 1",
                                (sid, mac)).fetchone()
                cur_ifx = cur[0] if cur else None
                is_new_port = (cur_ifx is None) or (int(cur_ifx) != int(ifx))
                # Записываем в историю
                c.execute("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) "
                          "VALUES(?,?,?,?,?,?) ON CONFLICT(switch_id, if_index, mac) "
                          "DO UPDATE SET last_seen=excluded.last_seen, vlan=excluded.vlan",
                          (sid, ifx, mac, vlan, ts, ts))
                # Записываем каждое появление в mac_moves — для детекции петель
                c.execute("INSERT INTO mac_moves(ts, switch_id, mac, if_index, vlan) VALUES(?,?,?,?,?)",
                          (ts, sid, mac, int(ifx), int(vlan)))
                # Уведомления
                if not is_new_port:
                    continue
                if notify_moved and cur_ifx is not None:
                    key = (sid, mac)
                    if time.time() > MOVED_QUIET.get(key, 0):
                        old_descr = _port_descr(sid, cur_ifx)
                        new_descr = _port_descr(sid, ifx)
                        who = _client_label(mac)
                        notify(f"🔀 Устройство переехало: {who}\n"
                               f"   {sw_label}: порт {old_descr} → порт {new_descr}")
                        MOVED_QUIET[key] = time.time() + moved_quiet_m * 60
                elif notify_new and cur_ifx is None:
                    # Новый MAC? Проверяем, не появлялся ли за последние N часов
                    seen = c.execute("SELECT 1 FROM port_clients WHERE mac=? AND last_seen >= ? LIMIT 1",
                                     (mac, since_new)).fetchone()
                    if not seen:
                        who = _client_label(mac)
                        new_descr = _port_descr(sid, ifx)
                        notify(f"🆕 Новый MAC на {sw_label}: {who} на порту {new_descr}")
        c.commit()
    finally:
        c.close()


def _short_ts(t):
    return f"{t[8:10]}.{t[5:7]} {t[11:16]}" if t and len(t) >= 16 else ""


def last_clients_text(sid, ifx, limit=5):
    """Для уведомления «порт упал»: кто был подключён к порту в последний раз."""
    rows = q("SELECT p.mac, p.last_seen, c.ip, c.name, c.comment FROM port_clients p "
             "LEFT JOIN clients c ON c.mac = p.mac WHERE p.switch_id=? AND p.if_index=? "
             "ORDER BY p.last_seen DESC LIMIT ?", (sid, ifx, limit))
    if not rows:
        return ""
    parts = []
    for r in rows:
        who = " ".join(x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{r['mac']}]") if x)
        parts.append(f"{who} (был до {_short_ts(r['last_seen'])})")
    return "\n👥 Были на порту: " + "; ".join(parts)


OID_IFPHYS = "1.3.6.1.2.1.2.2.1.6"      # ifPhysAddress: собственные MAC свича


SW_MACS = {}


def switch_macs(sw):
    """MAC-адреса самого свича (из ifPhysAddress) — по ним ищем свич в таблицах MikroTik."""
    hit = SW_MACS.get(sw["id"])
    if hit and time.time() - hit[0] < (3600 if hit[1] else 120):
        return hit[1]
    macs = set()
    try:
        rows, _ = snmp_walk_cols_for(sw, [OID_IFPHYS], max_rows=80, deadline=6)
        for vals in rows.values():
            raw = getattr(vals[0], "raw", b"")
            if len(raw) == 6 and any(raw):
                macs.add(":".join("%02X" % b for b in raw))
    except Exception:  # noqa: BLE001
        pass
    SW_MACS[sw["id"]] = (time.time(), macs)
    return macs


def switch_macs_guess(sw):
    """MAC свича из SNMP + вероятные соседние: у D-Link/многих Smart-свичей порты идут с base+1,
    а сам свич (CPU) отвечает с base — его в ifPhysAddress нет, но он «на 1 меньше» первого порта."""
    macs = set(switch_macs(sw))
    groups = {}
    for m in macs:
        groups.setdefault(m[:14], []).append(int(m[15:], 16))
    if groups:
        pre, vals = max(groups.items(), key=lambda kv: len(kv[1]))
        if len(vals) >= 2:
            if min(vals) > 0:
                macs.add("%s:%02X" % (pre, min(vals) - 1))
            if max(vals) < 255:
                macs.add("%s:%02X" % (pre, max(vals) + 1))
    return macs


def mt_ports_summary():
    """Порты MikroTik, на которых сейчас виден трафик: [{'port', 'count', 'sample'}] — для выбора вручную."""
    fetch_ts = get_settings().get("mt_fetch_ts", "")
    agg = {}
    for r in q("SELECT mt_port, comment, name, ip FROM clients WHERE mt_port IS NOT NULL AND mt_port != '' "
               "AND host_ts >= ?", (fetch_ts,)):
        d = agg.setdefault(r["mt_port"], [0, []])
        d[0] += 1
        who = r["comment"] or r["name"] or r["ip"] or ""
        if who and len(d[1]) < 3:
            d[1].append(who)
    return sorted(({"port": p, "count": c, "sample": ", ".join(w)} for p, (c, w) in agg.items()),
                  key=lambda x: (-x["count"], x["port"]))


def behind_switch(sw):
    """Для свичей без таблицы MAC: устройства, которые MikroTik видит за портом, куда включён этот свич.
    Порт ищется: вручную (поле в карточке свича) → по IP свича (ARP/аренда/LLDP) → по MAC свича из SNMP.
    Возвращает ({'port', 'mac', 'how', 'now': [строки clients]}, '') либо (None, причина)."""
    rows = q("SELECT * FROM clients")
    own = set(switch_macs_guess(sw)) if sw["check_type"] == "snmp" else set()
    port, mymac, how, why = None, "", "", ""
    if sw["mt_uplink"]:
        port, how = sw["mt_uplink"], "указан вручную"
    else:
        by_ip = next((r for r in rows if sw["ip"] in [x.strip() for x in (r["ip"] or "").split(",")]), None)
        if by_ip and by_ip["mt_port"]:
            port, mymac, how = by_ip["mt_port"], by_ip["mac"], "по IP свича (ARP/LLDP)"
        else:
            by_mac = {r["mac"]: r for r in rows}
            for m in sorted(own):
                if by_mac.get(m) and by_mac[m]["mt_port"]:
                    port, mymac, how = by_mac[m]["mt_port"], m, "по MAC свича из SNMP (включая базовый)"
                    break
        if not port:
            why = ("MikroTik не нашёл этот свич ни по IP (ARP/LLDP), ни по его MAC из SNMP"
                   + (f" ({', '.join(sorted(own)[:3])}…)" if own else "")
                   + ". Укажите порт MikroTik вручную: «Изменить» у свича → «Порт MikroTik».")
            return None, why
    if mymac:
        own.add(mymac)
    fetch_ts = get_settings().get("mt_fetch_ts", "")
    items = [r for r in rows if r["mt_port"] == port and r["mac"] not in own]
    return {"port": port, "mac": mymac, "how": how,
            "now": [r for r in items if (r["host_ts"] or "") >= fetch_ts]}, ""


def record_behind(sw):
    s = get_settings()
    if s["mac_history"] != "1" or s["mt_enabled"] != "1":
        return
    info, _why = behind_switch(sw)
    if not info or len(info["now"]) > HIST_MAX_PER_PORT:
        return
    ts = now()
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for r in info["now"]:                  # if_index=0 — «весь свич»
            c.execute("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) "
                      "VALUES(?,?,?,?,?,?) ON CONFLICT(switch_id, if_index, mac) "
                      "DO UPDATE SET last_seen=excluded.last_seen", (sw["id"], 0, r["mac"], 0, ts, ts))
        c.commit()
    finally:
        c.close()


def snmp_diag(sw, connection_only=False):
    """Проверка USM/SNMP и необязательная диагностика GETBULK/FDB/Ubiquiti."""
    ver = 1 if sw["snmp_version"] is None else int(sw["snmp_version"])
    out = []

    def add(key, name, oid, st, detail):
        out.append({"key": key, "name": name, "oid": oid, "st": st, "detail": detail})
    if ver == 3:
        from .snmpv3 import safe_v3_view
        v3 = safe_v3_view(sw)
        detail = f"USM {v3['level']}; пользователь: {v3['user'] or 'не задан'}"
        if v3["level"] != "noAuthNoPriv":
            detail += f"; auth: {v3['auth_protocol']}"
        if v3["level"] == "authPriv":
            detail += f"; priv: {v3['priv_protocol']}"
        add("security", "Параметры SNMPv3 (ключи скрыты)", "—", "ok", detail)
    try:
        vb = snmp_request_for(sw, ["1.3.6.1.2.1.1.1.0"])
        add("descr", "Модель (sysDescr)", "1.3.6.1.2.1.1.1.0", "ok", str(vb[0][1])[:140])
    except Exception as e:  # noqa: BLE001
        add("descr", "Модель (sysDescr)", "1.3.6.1.2.1.1.1.0", "err", str(e)[:160])
    if connection_only:
        try:
            from .snmp import OID_UPTIME
            vb = snmp_request_for(sw, [OID_UPTIME])
            value = dict(vb).get(OID_UPTIME)
            add("uptime", "Доступность (sysUpTime)", OID_UPTIME, "ok",
                f"ответ получен; uptime: {value} TimeTicks")
        except Exception as e:  # noqa: BLE001
            add("uptime", "Доступность (sysUpTime)", OID_UPTIME, "err", str(e)[:160])
        return out
    if ver in (1, 3):
        try:
            snmp_request_for(sw, [OID_QFDB_PORT], pdu=0xA5, bulk=3, timeout=2.0, retries=0)
            add("bulk", "GETBULK (быстрое чтение таблиц)", "—", "ok", "поддерживается")
        except Exception as e:  # noqa: BLE001
            add("bulk", "GETBULK (быстрое чтение таблиц)", "—", "empty", "не работает (" + str(e)[:80] + ") — читаю по одной строке")
    for key, name, oid in (("q", "Таблица MAC, Q-BRIDGE (dot1qTpFdbPort)", OID_QFDB_PORT),
                           ("d", "Таблица MAC, BRIDGE (dot1dTpFdbPort)", OID_DFDB_PORT),
                           ("m", "Порты моста → ifIndex", OID_BPORT_IF),
                           ("v", "Ветка D-Link (enterprises.171)", "1.3.6.1.4.1.171")):
        try:
            rows, partial = snmp_walk_cols_for(sw, [oid], max_rows=50, deadline=8)
            if rows:
                add(key, name, oid, "ok", f"записей: {len(rows)}{'+' if partial else ''}; пример индекса: {next(iter(rows))}")
            else:
                add(key, name, oid, "empty", "пусто — свич не публикует эту таблицу")
        except Exception as e:  # noqa: BLE001
            add(key, name, oid, "empty", "нет данных: " + str(e)[:100])
    # Ubiquiti private MIB (enterprises.41112) — airMAX wireless stats
    by = {p["key"]: p for p in out}
    if "ubiquiti" in str(by.get("descr", {}).get("detail", "")).lower() or \
       "airos" in str(by.get("descr", {}).get("detail", "")).lower() or \
       "edgeos" in str(by.get("descr", {}).get("detail", "")).lower():
        for key, name, oid in (("u1", "Ubiquiti airMAX radio table (ubntRadioEntry)", UBNT_OID_RADIO_TABLE),
                               ("u2", "Ubiquiti airMAX AC sub-tree", UBNT_OID_AIRMAXAC)):
            try:
                rows, partial = snmp_walk_cols_for(sw, [oid], max_rows=20, deadline=8)
                if rows:
                    sample = "; ".join(f"{k}={v}" for k, v in list(rows.items())[:3])
                    add(key, name, oid, "ok", f"записей: {len(rows)}{'+' if partial else ''}; пример: {sample[:120]}")
                else:
                    add(key, name, oid, "empty", "пусто — устройство не airMAX или SNMP отключён")
            except Exception as e:  # noqa: BLE001
                add(key, name, oid, "empty", "нет данных: " + str(e)[:100])
        # Читаем wireless stats
        try:
            ubnt = read_ubnt_wireless(sw)
            if ubnt and ubnt.get("radios"):
                for r in ubnt["radios"]:
                    add(f"uw{r['index']}", f"airMAX радио #{r['index']} ({r['mode']}, {r.get('essid','')})",
                        UBNT_OID_RADIO_TABLE, "ok",
                        f"RSSI={r['rssi_dbm']} dBm, CCQ={r['ccq_pct']}%, noise={r['noise_dbm']} dBm, "
                        f"tx={r['tx_rate_mbps']}/rx={r['rx_rate_mbps']} Мбит, freq={r['freq_mhz']} МГц")
            elif ubnt:
                add("uw", "Ubiquiti wireless", UBNT_OID_RADIO_TABLE, "empty",
                    f"тип: {ubnt.get('type')}, радио не найдены")
        except Exception as e:  # noqa: BLE001
            add("uw", "Ubiquiti wireless", UBNT_OID_RADIO_TABLE, "empty", "ошибка: " + str(e)[:100])
    return out


def diag_verdict(probes, mt_on, info=None, why=""):
    by = {p["key"]: p for p in probes}
    if by["descr"]["st"] != "ok":
        ver = 1 if sw["snmp_version"] is None else sw["snmp_version"]
    if ver == 3:
        return "Свич не отвечает по SNMPv3: проверьте USM-пользователя, security level, алгоритмы и ключи, context, порт и разрешённые адреса."
    return "Свич не отвечает по SNMP: проверьте community, версию (v1/v2c), порт и разрешённые адреса на самом свиче."
    if by["q"]["st"] == "ok" or by["d"]["st"] == "ok":
        return "Таблица MAC по SNMP доступна. Если на странице её нет — нажмите «Обновить MAC» и проверьте, что в настройках включена история/интеграция."
    t = ("Свич отвечает по SNMP, но не публикует таблицу MAC ни в Q-BRIDGE, ни в BRIDGE-MIB. "
         "Привязать MAC к конкретным портам по SNMP на нём нельзя. Ручные подписи портов при этом работают.")
    if "DGS-1100" in by["descr"]["detail"]:
        t += " Так бывает у D-Link DGS-1100: по отзывам пользователей, SNMP у этой серии сильно урезан."
    if not mt_on:
        t += (" Подключите MikroTik в настройках — тогда будут видны клиенты за свичем целиком (без привязки к портам). "
              "Точная таблица есть в веб-интерфейсе свича (L2 Features → FDB → MAC Address Table).")
    elif info:
        t += (f" Запасной режим работает: показаны устройства за портом MikroTik «{info['port']}» "
              f"({info['how']}), без привязки к портам свича.")
    else:
        t += " Запасной режим через MikroTik не сработал: " + why
    return t


def fdb_pass():
    """Один проход: читаем таблицу MAC у всех доступных SNMP-свичей (история копится и без открытой страницы)."""
    sws = [sw for sw in q("SELECT * FROM switches WHERE enabled=1 AND check_type='snmp' AND status!='down'")
           if time.time() > FDB_SKIP.get(sw["id"], 0)]

    def one(sw):
        if time.time() > FDB_SKIP.get(sw["id"], 0):
            try:
                get_fdb(sw, force=True)
                return
            except Exception:  # noqa: BLE001  — свич без таблицы MAC: не шумим, SNMP-опрос повторим через 15 мин
                FDB_SKIP[sw["id"]] = time.time() + 900
        try:
            record_behind(sw)                  # запасной вариант: клиенты за свичем по данным MikroTik
        except Exception as e:  # noqa: BLE001
            print("behind error:", e)
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(one, sws))


def fdb_loop():
    time.sleep(15)
    while True:
        task_heartbeat("fdb")
        wait = 60
        try:
            s = get_settings()
            wait = max(30, int(s["mac_refresh"]))
            if s["mac_history"] == "1" and cluster_am_i_primary():
                fdb_pass()
                if s.get("loop_detect") == "1":
                    # Локальный импорт разрывает цикл: reports использует network.
                    from .reports import detect_loops
                    detect_loops()
        except Exception as e:  # noqa: BLE001
            task_heartbeat("fdb", str(e))
            print("fdb error:", e)
        time.sleep(wait)


def _fmt_mac(nums):
    return ":".join("%02X" % x for x in nums)


def get_fdb(sw, force=False):
    """MAC-адреса, изученные свичем, по портам: {'ports': {ifIndex: [(mac, vlan)]}, 'total': N, ...}."""
    hit = FDB_CACHE.get(sw["id"])
    if hit and not force and time.time() - hit[0] < 20:
        return hit[1]
    rows, partial, last_err = {}, False, None
    # Q-BRIDGE (с VLAN) → BRIDGE-MIB; если нет колонки статуса — только порты
    for bases in ([OID_QFDB_PORT, OID_QFDB_STATUS], [OID_QFDB_PORT],
                  [OID_DFDB_PORT, OID_DFDB_STATUS], [OID_DFDB_PORT]):
        try:
            rows, partial = snmp_walk_cols_for(sw, bases)
        except SnmpError as e:
            last_err = e
            continue
        if rows:
            break
    try:
        ifmap = {int(k): v[0] for k, v in snmp_walk_cols_for(sw, [OID_BPORT_IF])[0].items()
                 if isinstance(v[0], int)}
    except (SnmpError, ValueError):
        ifmap = {}                            # нет таблицы — считаем, что номер порта моста = ifIndex
    if not rows:
        if last_err:
            raise SnmpError("свич не отдаёт таблицу MAC по SNMP (BRIDGE-MIB/Q-BRIDGE-MIB): " + str(last_err))
        if not ifmap:                         # таблицы пусты и моста нет — свич просто не публикует MAC
            raise SnmpError("свич не публикует таблицу MAC по SNMP (BRIDGE-MIB и Q-BRIDGE-MIB пусты)")
    ports, total = {}, 0
    for sfx, vals in rows.items():
        try:
            nums = [int(x) for x in sfx.split(".")]
        except ValueError:
            continue
        if len(nums) < 6 or not isinstance(vals[0], int) or vals[0] == 0:
            continue
        if len(vals) > 1 and vals[1] in (2, 4, 5):   # invalid / self / mgmt — собственные MAC свича
            continue
        vlan = nums[0] if len(nums) == 7 else 0
        ports.setdefault(ifmap.get(vals[0], vals[0]), []).append((_fmt_mac(nums[-6:]), vlan))
        total += 1
    res = {"ports": ports, "total": total, "partial": partial}
    FDB_CACHE[sw["id"]] = (time.time(), res)
    try:
        if cluster_am_i_primary():
            record_fdb(sw["id"], res)
    except Exception as e:  # noqa: BLE001  — история не должна ломать показ текущих данных
        print("mac history error:", e)
    return res


def _parse_ubnt_model(sysdescr):
    """Извлекает модель устройства из sysDescr Ubiquiti.
    Примеры: 'EdgeOS v1.10.11 (EdgeRouter X)', 'airOS AC.V8.7.4.42175.200316.1558 (Rocket 5AC Lite)',
    'UniFi 6.1.66 (USW-24-PoE)', 'EdgeSwitch 1.8.2 (ES-24-250W)'."""
    if not sysdescr:
        return ""
    s = sysdescr
    # Ищем модель в скобках
    m = re.search(r"\(([^\)]+)\)", s)
    if m:
        return m.group(1).strip()
    # Если скобок нет — берём первое слово после airOS/EdgeOS/UniFi
    m = re.match(r"^(airOS|EdgeOS|UniFi|EdgeSwitch|airMAX)[\s.]*(\S+)", s, re.I)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return s[:40]


def _is_ubnt_device(sysdescr):
    """True, если sysDescr указывает на устройство Ubiquiti."""
    if not sysdescr:
        return False
    s = sysdescr.lower()
    return any(k in s for k in ("ubiquiti", "airos", "airmax", "edgeos", "edgeswitch",
                                "unifi", "udm", "rocket", "nano", "powerbeam", "aircube"))


def read_ubnt_wireless(sw):
    """Читает беспроводные статистики airMAX (RSSI, CCQ, noise, tx/rx rate, ESSID).
    Возвращает dict {'type': 'airmax'|'airmax-ac', 'radios': [...]} или None.
    Вызывается только если устройство — airMAX (по sysDescr)."""
    bases = [UBNT_OID_RADIO_MODE, UBNT_OID_RADIO_FREQ, UBNT_OID_RADIO_ESSID,
             UBNT_OID_RADIO_RSSI, UBNT_OID_RADIO_CCQ, UBNT_OID_RADIO_TXPOWER,
             UBNT_OID_RADIO_NOISE, UBNT_OID_RADIO_TXRATE, UBNT_OID_RADIO_RXRATE,
             UBNT_OID_RADIO_MAC]
    try:
        rows, _ = snmp_walk_cols_for(sw, bases, max_rows=10, deadline=10)
    except SnmpError:
        return None
    if not rows:
        # Возможно airMAX AC — там другая структура OIDs. Пробуем обходом ветки 1.3
        try:
            rows_ac, _ = snmp_walk_cols_for(sw, [UBNT_OID_AIRMAXAC],
                                            max_rows=50, deadline=10)
        except SnmpError:
            rows_ac = {}
        if rows_ac:
            # У airMAX AC OIDs не задокументированы стабильно — просто отмечаем наличие
            return {"type": "airmax-ac", "radios": [], "raw_oids": len(rows_ac)}
        return None
    # Парсим таблицу радиомодулей
    radios = []
    for sfx, vals in rows.items():
        try:
            def _i(idx, default=0):
                v = vals[idx] if idx < len(vals) else None
                return v if isinstance(v, int) else default
            def _s(idx, default=""):
                v = vals[idx] if idx < len(vals) else None
                return str(v) if v else default
            mode = _i(0)
            radio = {
                "index": sfx,
                "mode": "AP" if mode == 1 else "station" if mode == 2 else str(mode),
                "freq_mhz": _i(1),
                "essid": _s(2),
                "rssi_dbm": _i(3),
                "ccq_pct": _i(4),
                "txpower_dbm": _i(5),
                "noise_dbm": _i(6),
                "tx_rate_mbps": _i(7),
                "rx_rate_mbps": _i(8),
                "mac": _s(9),
            }
            radios.append(radio)
        except (IndexError, TypeError, ValueError):
            continue
    if not radios:
        return None
    return {"type": "airmax", "radios": radios}


def _parse_varbinds(vbl):
    """Разбирает VarBindList → dict {oid: value}."""
    out = {}
    j = 0
    while j < len(vbl):
        try:
            _, vb, j = _read(vbl, j)
            _, o_b, k = _read(vb, 0)
            vt, vv, _ = _read(vb, k)
            oid = _dec_oid(o_b)
            out[oid] = _decode_value(vt, vv)
        except Exception:  # noqa: BLE001
            break
    return out


def parse_trap(data, src_ip):
    """Разбирает SNMP v1/v2c trap-PDU. Возвращает dict или None."""
    try:
        tag, body, _ = _read(data, 0)
        if tag != 0x30:
            return None
        _, ver_b, i = _read(body, 0)
        version = int.from_bytes(ver_b, "big", signed=True)
        _, comm_b, i = _read(body, i)
        community = decode_text(comm_b)
        pdu_tag, pdu, _ = _read(body, i)
        if pdu_tag == 0xA4:          # v1 Trap-PDU
            return _parse_v1_trap(pdu, version, community, src_ip)
        if pdu_tag == 0xA7:          # v2c SNMPv2-Trap-PDU
            return _parse_v2c_trap(pdu, version, community, src_ip)
        return None
    except Exception:  # noqa: BLE001
        return None


def _parse_v1_trap(pdu, version, community, src_ip):
    _, ent_b, i = _read(pdu, 0)
    enterprise = _dec_oid(ent_b)
    _, agent_b, i = _read(pdu, i)
    agent_addr = ".".join(str(b) for b in agent_b) if len(agent_b) == 4 else src_ip
    _, gt_b, i = _read(pdu, i)
    generic_trap = int.from_bytes(gt_b, "big", signed=True)
    _, st_b, i = _read(pdu, i)
    specific_trap = int.from_bytes(st_b, "big", signed=True)
    _, ts_b, i = _read(pdu, i)
    uptime = int.from_bytes(ts_b, "big")
    _, vbl, _ = _read(pdu, i)
    varbinds = _parse_varbinds(vbl)
    kind, std_oid = V1_GENERIC_TRAPS.get(generic_trap, ("unknown", None))
    return {
        "version": "v1", "community": community, "src": src_ip,
        "agent_addr": agent_addr, "enterprise": enterprise,
        "generic_trap": generic_trap, "specific_trap": specific_trap,
        "uptime": uptime, "varbinds": varbinds,
        "trap_oid": std_oid or f"{enterprise}.0.{specific_trap}",
        "kind": kind,
    }


def _parse_v2c_trap(pdu, version, community, src_ip):
    _, _rid_b, i = _read(pdu, 0)         # request-id (не нужен)
    _, _es_b, i = _read(pdu, i)          # error-status
    _, _ei_b, i = _read(pdu, i)          # error-index
    _, vbl, _ = _read(pdu, i)
    varbinds = _parse_varbinds(vbl)
    trap_oid = varbinds.get(TRAP_OID_VAR, "")
    if isinstance(trap_oid, str):
        trap_oid = trap_oid.strip()
    uptime = varbinds.get(TRAP_OID_SYSUPTIME, 0) or 0
    kind = "unknown"
    if trap_oid == TRAP_OID_COLDSTART:
        kind = "coldStart"
    elif trap_oid == TRAP_OID_WARMSTART:
        kind = "warmStart"
    elif trap_oid == TRAP_OID_LINKDOWN:
        kind = "linkDown"
    elif trap_oid == TRAP_OID_LINKUP:
        kind = "linkUp"
    elif trap_oid == TRAP_OID_AUTHFAIL:
        kind = "authenticationFailure"
    elif trap_oid == TRAP_OID_EGPNEIGHBORLOSS:
        kind = "egpNeighborLoss"
    return {
        "version": "v2c", "community": community, "src": src_ip,
        "agent_addr": src_ip, "uptime": uptime, "varbinds": varbinds,
        "trap_oid": trap_oid, "kind": kind,
    }


def _extract_ifindex_from_varbinds(varbinds):
    """Извлекает ifIndex из varbinds linkUp/linkDown trap'а.
    Ищет OID вида 1.3.6.1.2.1.2.2.1.1.N со значением int — это и есть ifIndex.
    Некоторые свичи кладут ifIndex.N (1.3.6.1.2.1.2.2.1.1.<ifx>) со значением = ifx."""
    for oid, val in varbinds.items():
        if oid.startswith(OID_IFINDEX_PREFIX) and isinstance(val, int):
            try:
                # OID оканчивается на номер индекса, значение часто совпадает
                suffix = int(oid[len(OID_IFINDEX_PREFIX):].split(".")[0])
                return suffix if suffix > 0 else val
            except (ValueError, IndexError):
                return val
    return None


TRAP_STATS = {"count": 0, "last_ts": "", "last_src": "", "last_kind": "", "started": ""}


def handle_trap(data, src_ip):
    """Сопоставляет trap со свичом по IP и генерирует событие."""
    parsed = parse_trap(data, src_ip)
    if not parsed:
        return
    TRAP_STATS["count"] += 1
    TRAP_STATS["last_ts"] = now()
    TRAP_STATS["last_src"] = src_ip
    TRAP_STATS["last_kind"] = parsed["kind"]
    # Ищем свич по IP отправителя
    sw = q("SELECT * FROM switches WHERE ip=?", (src_ip,), one=True)
    if not sw:
        # Может быть свич с этим адресом как маршрутизатор trap'а (agent_addr отличается) — попробуем agent_addr
        agent = parsed.get("agent_addr")
        if agent and agent != src_ip:
            sw = q("SELECT * FROM switches WHERE ip=?", (agent,), one=True)
    if not sw:
        return   # trap от неизвестного устройства — игнорируем
    label = switch_title(sw['name'], sw['ip'])
    kind = parsed["kind"]
    # Подавление если свич в обслуживании или родитель упал
    in_maint = is_in_maintenance(sw)
    parent_down = is_parent_down(sw["id"]) if get_settings().get("parent_suppress") == "1" else False
    suppress = in_maint or parent_down
    if kind in ("coldStart", "warmStart"):
        notify(f"🔄 Свич {label}: {kind} (trap, uptime={parsed.get('uptime', 0)} с)")
        return
    if kind == "authenticationFailure":
        notify(f"⚠️ SNMP auth failure на {label} (trap от {parsed.get('agent_addr', src_ip)})")
        return
    if kind in ("linkDown", "linkUp"):
        ifx = _extract_ifindex_from_varbinds(parsed["varbinds"])
        descr = _port_descr(sw["id"], ifx) if ifx else "?"
        # Обновляем port_state, чтобы последующий poll не алертил повторно
        try:
            state = json.loads(sw["port_state"] or "{}")
        except (ValueError, TypeError):
            state = {}
        idx = str(ifx) if ifx else "0"
        e = state.get(idx) or {"state": "up", "pending": None, "cnt": 0}
        new_state = "up" if kind == "linkUp" else "down"
        e["state"] = new_state
        e["pending"] = None
        e["cnt"] = 0
        if descr and descr != f"#{ifx}":
            e["descr"] = descr
        state[idx] = e
        ts = now()
        q("UPDATE switches SET port_state=?, last_check=?, last_change=? WHERE id=?",
          (json.dumps(state), ts, ts, sw["id"]))
        if suppress:
            why = " (обслуживание)" if in_maint else " (родитель недоступен)"
            q("INSERT INTO events(ts, text) VALUES(?, ?)",
              (ts, f"🔌 Порт {descr} (#{ifx}) на {label}: " +
               ("🟢 поднялся" if kind == "linkUp" else "🔴 упал") + f" (trap){why}"))
            return
        msg = f"🔌 Порт {descr} (#{ifx}) на {label}: " + ("🟢 поднялся" if kind == "linkUp" else "🔴 упал")
        msg += " (trap, мгновенно)"
        if kind == "linkDown":
            try:
                msg += last_clients_text(sw["id"], int(ifx)) if ifx else ""
            except Exception:  # noqa: BLE001
                pass
        notify(msg)
        return
    # enterpriseSpecific или неизвестный — просто логируем
    notify(f"ℹ️ Enterprise trap от {label}: {parsed.get('trap_oid', '?')} "
           f"(generic={parsed.get('generic_trap')}, specific={parsed.get('specific_trap')})")


def trap_loop():
    """Слушает UDP-порт SNMP traps — только если узел primary.
    Standby держит сокет закрытым, чтобы при failover новый primary мог забиндить порт."""
    time.sleep(15)
    sock = None
    last_primary_check = 0
    while True:
        task_heartbeat("snmp_traps")
        try:
            # Проверяем primary-статус каждые 5 секунд
            if time.time() - last_primary_check > 5:
                last_primary_check = time.time()
                is_prim = cluster_am_i_primary()
                if is_prim and sock is None:
                    fam, typ, proto, _, _ = socket.getaddrinfo("0.0.0.0", SNMP_TRAP_PORT,
                                                                type=socket.SOCK_DGRAM)[0]
                    sock = socket.socket(fam, typ, proto)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("0.0.0.0", SNMP_TRAP_PORT))
                    sock.settimeout(1)   # короткий таймаут для частых проверок primary-статуса
                    TRAP_STATS["started"] = now()
                    print(f"trap listener: primary, listening UDP/{SNMP_TRAP_PORT}")
                elif not is_prim and sock is not None:
                    try: sock.close()
                    except Exception: pass
                    sock = None
                    TRAP_STATS["started"] = ""
                    print("trap listener: lost primary, socket closed")
            if sock is not None:
                try:
                    data, src = sock.recvfrom(65535)
                    try:
                        handle_trap(data, src[0])
                    except Exception as e:  # noqa: BLE001
                        print(f"trap handle error from {src[0]}:", e)
                except socket.timeout:
                    pass
            else:
                time.sleep(1)
        except OSError as e:
            task_heartbeat("snmp_traps", str(e))
            if sock is None:
                # Вероятно: нет прав на порт < 1024 (CAP_NET_BIND_SERVICE) или порт занят
                if not TRAP_STATS.get("started"):
                    print(f"trap listener: не удалось bind UDP/{SNMP_TRAP_PORT}: {e}. "
                          f"Добавьте CAP_NET_BIND_SERVICE в systemd или SNMP_TRAP_PORT=1162 + iptables redirect.")
            time.sleep(60)
            if sock:
                try: sock.close()
                except Exception: pass
                sock = None
        except Exception as e:  # noqa: BLE001
            task_heartbeat("snmp_traps", str(e))
            print("trap listener error:", e)
            time.sleep(30)
            if sock:
                try: sock.close()
                except Exception: pass
                sock = None


class MtError(Exception):
    pass


def _mt_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return (n | 0x8000).to_bytes(2, "big")
    if n < 0x200000:
        return (n | 0xC00000).to_bytes(3, "big")
    if n < 0x10000000:
        return (n | 0xE0000000).to_bytes(4, "big")
    return b"\xF0" + n.to_bytes(4, "big")


class MtApi:
    """Минимальный клиент RouterOS API (порт 8728 / 8729 TLS), без внешних библиотек."""

    def __init__(self, host, port=8728, tls=False, timeout=6, enc="auto"):
        self.enc = enc
        raw = socket.create_connection((host, int(port)), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE            # у роутера обычно самоподписанный сертификат
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        self.sock = raw

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise MtError("MikroTik закрыл соединение")
            buf += chunk
        return buf

    def _read_len(self):
        b = self._recv(1)[0]
        if b < 0x80:
            return b
        if b < 0xC0:
            return ((b & 0x3F) << 8) | self._recv(1)[0]
        if b < 0xE0:
            return ((b & 0x1F) << 16) | int.from_bytes(self._recv(2), "big")
        if b < 0xF0:
            return ((b & 0x0F) << 24) | int.from_bytes(self._recv(3), "big")
        return int.from_bytes(self._recv(4), "big")

    def _sentence(self):
        words = []
        while True:
            n = self._read_len()
            if n == 0:
                return words
            words.append(decode_text(self._recv(n), self.enc))

    def talk(self, words):
        """Отправляет команду, возвращает ([строки !re как dict], атрибуты !done)."""
        data = b""
        for w in words:
            wb = w.encode("utf-8")
            data += _mt_len(len(wb)) + wb
        self.sock.sendall(data + b"\x00")
        rows = []
        while True:
            sent = self._sentence()
            if not sent:
                continue
            attrs = {}
            for w in sent[1:]:
                if w.startswith("=") and "=" in w[1:]:
                    k, _, v = w[1:].partition("=")
                    attrs[k] = v
            if sent[0] == "!re":
                rows.append(attrs)
            elif sent[0] == "!done":
                return rows, attrs
            elif sent[0] in ("!trap", "!fatal"):
                raise MtError(attrs.get("message") or (sent[1] if len(sent) > 1 else "ошибка RouterOS"))

    def login(self, user, pw):
        _rows, done = self.talk(["/login", "=name=" + user, "=password=" + pw])
        if "ret" in done:                      # RouterOS < 6.43: ответ на challenge
            chal = bytes.fromhex(done["ret"])
            resp = "00" + hashlib.md5(b"\x00" + pw.encode() + chal).hexdigest()
            self.talk(["/login", "=name=" + user, "=response=" + resp])


def norm_mac(x):
    h = re.sub(r"[^0-9A-Fa-f]", "", x or "")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper() if len(h) == 12 else ""


def mikrotik_fetch(s):
    """{MAC: {ip, name, comment, iface}} из DHCP-аренд и ARP-таблицы MikroTik."""
    host = s["mt_host"].strip()
    api = MtApi(host, int(s["mt_port"] or 8728), s["mt_tls"] == "1", enc=s["mt_encoding"])
    try:
        api.login(s["mt_user"].strip(), s["mt_pass"])
        arp, _ = api.talk(["/ip/arp/print", "=.proplist=address,mac-address,interface"])
        try:
            leases, _ = api.talk(["/ip/dhcp-server/lease/print", "=.proplist=address,active-address,"
                                  "mac-address,active-mac-address,host-name,comment"])
        except MtError:
            leases = []                        # DHCP-сервера на роутере может не быть
        try:
            hosts, _ = api.talk(["/interface/bridge/host/print", "=.proplist=mac-address,on-interface,local"])
        except MtError:
            hosts = []                         # нет моста / нет прав — не критично
        try:
            neigh, _ = api.talk(["/ip/neighbor/print", "=.proplist=address,mac-address,interface,identity"])
        except MtError:
            neigh = []
    finally:
        api.close()
    clients = {}
    for lease in leases:
        mac = norm_mac(lease.get("active-mac-address") or lease.get("mac-address"))
        if mac:
            clients[mac] = {"ip": lease.get("active-address") or lease.get("address") or "",
                            "name": lease.get("host-name", ""), "comment": lease.get("comment", ""), "iface": "", "port": ""}
    arp_ips = {}
    for a in arp:
        mac = norm_mac(a.get("mac-address"))
        if not mac:
            continue
        c = clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})
        if a.get("address"):
            arp_ips.setdefault(mac, []).append(a["address"])
        c["iface"] = a.get("interface", "")
    for mac, ips in arp_ips.items():           # ARP — текущая правда; несколько адресов на один MAC перечисляем
        clients[mac]["ip"] = ", ".join(dict.fromkeys(ips))
    for h in hosts:                            # на каком физическом порту MikroTik виден MAC
        mac = norm_mac(h.get("mac-address"))
        if mac and h.get("local") != "true" and h.get("on-interface"):
            clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})["port"] = h["on-interface"]
    for n in neigh:                            # соседи по LLDP/MNDP: точный физический порт роутера
        mac = norm_mac(n.get("mac-address"))
        ports = [t for t in (n.get("interface") or "").split(",") if t and not t.lower().startswith("bridge")]
        if not mac or not ports:
            continue
        c = clients.setdefault(mac, {"ip": "", "name": "", "comment": "", "iface": "", "port": ""})
        c["port"] = ports[0]
        addr = n.get("address") or ""
        if not c["ip"] and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", addr):
            c["ip"] = addr
        if not c["name"]:
            c["name"] = n.get("identity", "")
    return clients


def mt_error_text(e):
    if isinstance(e, MtError):
        return str(e)
    if isinstance(e, socket.timeout):
        return "таймаут подключения к MikroTik — проверьте адрес и порт API"
    if isinstance(e, ConnectionRefusedError):
        return "порт закрыт — включите службу: /ip service enable api (или api-ssl)"
    if isinstance(e, socket.gaierror):
        return "не удалось определить адрес MikroTik"
    if isinstance(e, ssl.SSLError):
        return "ошибка TLS (api-ssl): " + str(e)[:120]
    return str(e)[:200] or e.__class__.__name__


def update_clients(force=False):
    """Обновляет таблицу clients из MikroTik. Возвращает (кол-во, ошибка)."""
    s = get_settings()
    if not s["mt_host"].strip() or (s["mt_enabled"] != "1" and not force):
        return 0, ""
    try:
        found = mikrotik_fetch(s)
    except Exception as e:  # noqa: BLE001
        msg = mt_error_text(e)
        set_setting("mt_last_error", f"{now()} — {msg}")
        return 0, msg
    ts = now()
    c = sqlite3.connect(DB_PATH, timeout=10)
    try:
        for mac, d in found.items():
            c.execute(
                "INSERT INTO clients(mac, ip, name, comment, iface, updated, mt_port, host_ts) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, iface=excluded.iface, updated=excluded.updated, "
                "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE clients.name END, "
                "comment=CASE WHEN excluded.comment!='' THEN excluded.comment ELSE clients.comment END, "
                "mt_port=CASE WHEN excluded.mt_port!='' THEN excluded.mt_port ELSE clients.mt_port END, "
                "host_ts=CASE WHEN excluded.mt_port!='' THEN excluded.host_ts ELSE clients.host_ts END",
                (mac, d["ip"], d["name"], d["comment"], d["iface"], ts, d["port"], ts if d["port"] else ""))
        c.commit()
    finally:
        c.close()
    set_setting("mt_fetch_ts", ts)
    set_setting("mt_last", f"{ts} — клиентов: {len(found)}")
    set_setting("mt_last_error", "")
    return len(found), ""


def clients_loop():
    while True:
        task_heartbeat("clients")
        try:
            if cluster_am_i_primary():
                update_clients()
        except Exception as e:  # noqa: BLE001
            task_heartbeat("clients", str(e))
            print("mikrotik error:", e)
        try:
            time.sleep(max(15, int(get_settings()["mt_refresh"])))
        except (ValueError, TypeError):
            time.sleep(60)


def _ip_key(ip):
    try:
        return (0, int(ipaddress.ip_address((ip or "").split(",")[0].strip())))
    except ValueError:
        return (1, 0)


def _fmt_ticks(t):
    s = int(t) // 100
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    return f"{d} д {h} ч {s // 60} мин"
