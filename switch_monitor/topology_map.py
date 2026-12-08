"""Физическая топология: LLDP/CDP, осторожный MAC-инференс, ручные связи и связи из назначенных аплинков.

Существующий topology.py отвечает за parent-зависимости тревог. Этот модуль не
меняет их смысл и не считает parent_id/mt_uplink доказательством физического линка.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from itertools import combinations
import json
import re
import sqlite3
import threading
import time

from . import db
from .cluster import cluster_am_i_primary
from .config import MAX_IF_INDEX, TOPOLOGY_REFRESH, TS_FMT
from .network import FDB_CACHE, SW_MACS, parse_port_list, switch_macs
from .snmp import SnmpError, snmp_walk_cols_for
from .state import task_heartbeat
from .topology import is_parent_down

LLDP_REMOTE = "1.0.8802.1.1.2.1.4.1.1"
CDP_CACHE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
TOPOLOGY_SOURCES = {"manual", "lldp", "cdp", "mac", "uplink"}
_DISCOVERY_LOCK = threading.Lock()
_DISCOVERY = {
    "running": False, "last_run": "", "last_error": "", "duration_ms": 0,
    "neighbors": 0, "links": 0, "unknown": 0, "devices": 0,
    "errors": 0, "skipped": 0, "fdb_cached": 0, "details": [],
}


def _clean(value, limit=160):
    return " ".join(str(value or "").split())[:limit]


def normalize_mac(value):
    """Возвращает AA:BB:CC:DD:EE:FF для текстового или шестибайтового MAC."""
    raw = getattr(value, "raw", None)
    if raw is not None and len(raw) == 6:
        return ":".join(f"{x:02X}" for x in raw)
    text = str(value or "").strip()
    compact = re.sub(r"[^0-9A-Fa-f]", "", text)
    if len(compact) != 12:
        return ""
    return ":".join(compact[i:i + 2].upper() for i in range(0, 12, 2))


def _remote_identity(value, subtype=0):
    mac = normalize_mac(value)
    if mac:
        return mac
    raw = getattr(value, "raw", None)
    # LLDP networkAddress: первый октет обычно задаёт AddressFamilyNumber.
    if int(subtype or 0) == 5 and raw is not None and len(raw) in (4, 5):
        address = raw[-4:]
        return ".".join(str(x) for x in address)
    return _clean(value, 200)


def parse_lldp(rows):
    """Разбирает один обход lldpRemTable в независимые наблюдения соседей."""
    records = {}
    for suffix, values in rows.items():
        parts = suffix.split(".")
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        column = int(parts[0])
        index = ".".join(parts[1:])
        records.setdefault(index, {})[column] = values[0] if values else None
    result = []
    for index, item in records.items():
        parts = index.split(".")
        if len(parts) < 3 or not parts[-2].isdigit():
            continue
        local_if = int(parts[-2])
        if not 0 < local_if <= MAX_IF_INDEX:
            continue
        chassis = _remote_identity(item.get(5), item.get(4, 0))
        remote_port = _remote_identity(item.get(7), item.get(6, 0))
        if not chassis and not item.get(9) and not remote_port:
            continue
        result.append({
            "if_index": local_if, "local_port": f"LLDP #{local_if}",
            "source": "lldp", "remote_id": chassis or _clean(item.get(9), 200),
            "remote_name": _clean(item.get(9)), "remote_port": remote_port,
            "remote_platform": _clean(item.get(10), 240),
        })
    return result


def parse_cdp(rows):
    """Разбирает cdpCacheTable; DeviceId и DevicePort не считаются ifIndex."""
    records = {}
    for suffix, values in rows.items():
        parts = suffix.split(".")
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        records.setdefault(".".join(parts[1:]), {})[int(parts[0])] = values[0] if values else None
    result = []
    for index, item in records.items():
        parts = index.split(".")
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        local_if = int(parts[0])
        if not 0 < local_if <= MAX_IF_INDEX:
            continue
        device_id = _clean(item.get(6), 200)
        remote_port = _clean(item.get(7), 200)
        if not device_id and not remote_port:
            continue
        result.append({
            "if_index": local_if, "local_port": f"CDP #{local_if}",
            "source": "cdp", "remote_id": device_id, "remote_name": device_id,
            "remote_port": remote_port, "remote_platform": _clean(item.get(8), 240),
        })
    return result


def _unique_identities(identities):
    owners = {}
    for sid, macs in identities.items():
        for mac in macs:
            normalized = normalize_mac(mac)
            if normalized:
                owners.setdefault(normalized, set()).add(int(sid))
    return {mac: next(iter(sids)) for mac, sids in owners.items() if len(sids) == 1}


def infer_mac_links(snapshots, identities):
    """Только взаимное однозначное совпадение собственных MAC на двух свичах.

    Несколько портов с MAC соседа, неполный FDB и MAC, принадлежащий нескольким
    записям, не становятся линком: такие случаи требуют LLDP/CDP или ручной связи.
    """
    unique_owner = _unique_identities(identities)
    target_macs = {}
    for mac, sid in unique_owner.items():
        target_macs.setdefault(sid, set()).add(mac)
    result = []
    for a_sid, b_sid in combinations(sorted(snapshots), 2):
        a_fdb, b_fdb = snapshots[a_sid], snapshots[b_sid]
        if a_fdb.get("partial") or b_fdb.get("partial"):
            continue
        wanted_b, wanted_a = target_macs.get(b_sid, set()), target_macs.get(a_sid, set())
        if not wanted_b or not wanted_a:
            continue
        a_hits, b_hits = {}, {}
        for ifx, items in (a_fdb.get("ports") or {}).items():
            hits = {normalize_mac(mac) for mac, _vlan in items} & wanted_b
            if hits and int(ifx) > 0:
                a_hits[int(ifx)] = hits
        for ifx, items in (b_fdb.get("ports") or {}).items():
            hits = {normalize_mac(mac) for mac, _vlan in items} & wanted_a
            if hits and int(ifx) > 0:
                b_hits[int(ifx)] = hits
        if len(a_hits) != 1 or len(b_hits) != 1:
            continue
        a_if, b_if = next(iter(a_hits)), next(iter(b_hits))
        result.append({
            "a_switch_id": a_sid, "a_if_index": a_if, "a_port": f"#{a_if}",
            "b_switch_id": b_sid, "b_if_index": b_if, "b_port": f"#{b_if}",
            "source": "mac", "status": "candidate", "confidence": 75,
            "evidence": (f"Взаимно: {a_sid} видит MAC соседа на #{a_if} "
                         f"({len(a_hits[a_if])}); {b_sid} — на #{b_if} ({len(b_hits[b_if])})."),
        })
    return result


def _identity_keys(value):
    """Полное имя/IP и первый DNS-label: CDP часто сообщает FQDN устройства."""
    key = _clean(value, 200).casefold().rstrip(".")
    if not key:
        return set()
    result = {key}
    if "." in key and not key.replace(".", "").isdigit():
        result.add(key.split(".", 1)[0])
    return result


def _resolver(switches, identities):
    names, macs = {}, {}
    for sw in switches:
        for value in (sw["name"], sw["ip"]):
            for key in _identity_keys(value):
                names.setdefault(key, set()).add(sw["id"])
    for mac, sid in _unique_identities(identities).items():
        macs[mac] = sid
    return names, macs


def _resolve_remote(observation, names, macs):
    remote_id = observation.get("remote_id", "")
    mac = normalize_mac(remote_id)
    if mac in macs and macs[mac] != observation["switch_id"]:
        return macs[mac]
    candidates = set()
    for value in (observation.get("remote_name"), remote_id):
        for key in _identity_keys(value):
            candidates.update(names.get(key, set()))
    candidates.discard(observation["switch_id"])
    return next(iter(candidates)) if len(candidates) == 1 else None


def _canonical(a_sid, a_if, a_port, b_sid, b_if, b_port):
    a_sid, b_sid = int(a_sid), int(b_sid)
    if a_sid == b_sid:
        raise ValueError("Связь должна соединять два разных устройства")
    if a_sid > b_sid:
        return b_sid, int(b_if), _clean(b_port), a_sid, int(a_if), _clean(a_port)
    return a_sid, int(a_if), _clean(a_port), b_sid, int(b_if), _clean(b_port)


def _dedup_key(source, a_sid, a_if, a_port, b_sid, b_if, b_port):
    if source in ("lldp", "cdp"):
        # Протокол не всегда сообщает удалённый ifIndex. Одна линия на пару
        # устройств; все параллельные наблюдения остаются в topology_neighbors.
        return f"{source}:{a_sid}:{b_sid}"
    if a_if > 0 and b_if > 0:
        return f"{source}:{a_sid}:{a_if}:{b_sid}:{b_if}"
    left = f"{a_if}:{a_port.casefold()}"
    right = f"{b_if}:{b_port.casefold()}"
    return f"{source}:{a_sid}:{left}:{b_sid}:{right}"


def _upsert_link(connection, item, ts):
    a_sid, a_if, a_port, b_sid, b_if, b_port = _canonical(
        item["a_switch_id"], item.get("a_if_index", 0), item.get("a_port", ""),
        item["b_switch_id"], item.get("b_if_index", 0), item.get("b_port", ""))
    source = item["source"]
    key = _dedup_key(source, a_sid, a_if, a_port, b_sid, b_if, b_port)
    if connection.execute("SELECT 1 FROM topology_ignored WHERE dedup_key=?", (key,)).fetchone():
        return                                   # оператор скрыл эту связь: повторный опрос её не возвращает
    status = item.get("status", "candidate")
    confirmed_by = _clean(item.get("confirmed_by"), 64) if status == "confirmed" else ""
    confirmed_at = ts if status == "confirmed" else None
    connection.execute("""
        INSERT INTO topology_links(a_switch_id,a_if_index,a_port,b_switch_id,b_if_index,b_port,
            source,status,confidence,evidence,dedup_key,first_seen,last_seen,confirmed_by,confirmed_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(dedup_key) DO UPDATE SET
            last_seen=excluded.last_seen,
            evidence=CASE WHEN topology_links.source='manual' THEN topology_links.evidence
                          ELSE excluded.evidence END,
            confidence=MAX(topology_links.confidence,excluded.confidence),
            status=CASE WHEN topology_links.status='confirmed' OR topology_links.source='manual'
                        THEN 'confirmed' ELSE excluded.status END,
            confirmed_by=CASE WHEN topology_links.confirmed_by<>'' THEN topology_links.confirmed_by
                              ELSE excluded.confirmed_by END,
            confirmed_at=COALESCE(topology_links.confirmed_at,excluded.confirmed_at)
    """, (a_sid, a_if, a_port, b_sid, b_if, b_port, source, status,
          max(0, min(100, int(item.get("confidence", 0)))), _clean(item.get("evidence"), 800),
          key, ts, ts, confirmed_by, confirmed_at))


def _store_discovery(observations, mac_links, ts):
    connection = sqlite3.connect(db.DB_PATH, timeout=15)
    try:
        connection.execute("BEGIN IMMEDIATE")
        for item in observations:
            connection.execute("""
                INSERT INTO topology_neighbors(switch_id,if_index,local_port,source,remote_id,
                    remote_name,remote_port,remote_platform,remote_switch_id,first_seen,last_seen)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(switch_id,if_index,source,remote_id,remote_port) DO UPDATE SET
                    local_port=excluded.local_port,remote_name=excluded.remote_name,
                    remote_platform=excluded.remote_platform,remote_switch_id=excluded.remote_switch_id,
                    last_seen=excluded.last_seen
            """, (item["switch_id"], item["if_index"], item["local_port"], item["source"],
                  item["remote_id"], item["remote_name"], item["remote_port"],
                  item["remote_platform"], item.get("remote_switch_id"), ts, ts))
            if item.get("remote_switch_id") and item["remote_switch_id"] != item["switch_id"]:
                _upsert_link(connection, {
                    "a_switch_id": item["switch_id"], "a_if_index": item["if_index"],
                    "a_port": item["local_port"], "b_switch_id": item["remote_switch_id"],
                    "b_if_index": 0, "b_port": item["remote_port"], "source": item["source"],
                    "status": "confirmed", "confidence": 100,
                    "confirmed_by": item["source"].upper(),
                    "evidence": (f"{item['source'].upper()}: {item['remote_name'] or item['remote_id']}; "
                                 f"удалённый порт {item['remote_port'] or 'не указан'}."),
                }, ts)
        for item in mac_links:
            _upsert_link(connection, item, ts)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def uplink_links_wanted():
    """Какие связи следуют из назначенных аплинков.

    * Порт отмечен аплинком и для него явно выбран родительский свич — связь подтверждена (решение оператора).
    * Родитель явно не выбран, но вышестоящий свич задан в карточке (parent_id): единственный аплинк даёт подтверждённую
      связь, несколько аплинков — кандидатов (какой из портов к какому родителю, неизвестно).
    * Нет родителя — связь не строится: у аплинка неизвестен второй конец.
    """
    switches = {r["id"]: r for r in db.q("SELECT id, name, parent_id, uplink_ports FROM switches")}
    explicit = {(r["switch_id"], r["if_index"]): r for r in db.q("SELECT * FROM switch_uplinks")}
    wanted = []
    for sid, sw in switches.items():
        ports = sorted(parse_port_list(sw["uplink_ports"]))
        if not ports:
            continue
        card_parent = sw["parent_id"] if sw["parent_id"] in switches and sw["parent_id"] != sid else None
        for ifx in ports:
            chosen = explicit.get((sid, ifx))
            if chosen and chosen["parent_id"] in switches and chosen["parent_id"] != sid:
                parent = switches[chosen["parent_id"]]
                wanted.append({
                    "a_switch_id": sid, "a_if_index": ifx, "a_port": "",
                    "b_switch_id": parent["id"], "b_if_index": chosen["parent_if_index"],
                    "b_port": chosen["parent_port"], "source": "uplink", "status": "confirmed",
                    "confidence": 100, "confirmed_by": "uplink",
                    "evidence": (f"Аплинк задан вручную: порт #{ifx} свича «{sw['name']}» ведёт к "
                                 f"родительскому «{parent['name']}»."),
                })
            elif card_parent:
                parent = switches[card_parent]
                single = len(ports) == 1
                wanted.append({
                    "a_switch_id": sid, "a_if_index": ifx, "a_port": "",
                    "b_switch_id": parent["id"], "b_if_index": 0, "b_port": "",
                    "source": "uplink", "status": "confirmed" if single else "candidate",
                    "confidence": 90 if single else 70, "confirmed_by": "uplink" if single else "",
                    "evidence": (f"Порт #{ifx} свича «{sw['name']}» отмечен аплинком, вышестоящий из карточки — "
                                 f"«{parent['name']}»" + ("." if single else
                                 f"; у свича {len(ports)} аплинков, соответствие порта родителю не задано.")),
                })
    return wanted


def sync_uplink_links():
    """Приводит связи source='uplink' в соответствие с назначенными аплинками. Возвращает число связей.

    Идемпотентно: лишние связи удаляются, подтверждение человеком (confirmed_by — имя пользователя) не сбрасывается,
    а автоматическое повышение до confirmed снимается, если связь снова стала неоднозначной."""
    wanted = uplink_links_wanted()
    ts = db.now()
    connection = sqlite3.connect(db.DB_PATH, timeout=15)
    try:
        connection.execute("BEGIN IMMEDIATE")
        keys = set()
        for item in wanted:
            a_sid, a_if, a_port, b_sid, b_if, b_port = _canonical(
                item["a_switch_id"], item["a_if_index"], item["a_port"],
                item["b_switch_id"], item["b_if_index"], item["b_port"])
            key = _dedup_key("uplink", a_sid, a_if, a_port, b_sid, b_if, b_port)
            if connection.execute("SELECT 1 FROM topology_ignored WHERE dedup_key=?", (key,)).fetchone():
                continue                          # скрыта оператором; stale-очистка ниже её не воссоздаёт
            keys.add(key)
            confirmed = item["status"] == "confirmed"
            row = connection.execute("SELECT id, confirmed_by FROM topology_links WHERE dedup_key=?", (key,)).fetchone()
            if row is None:
                connection.execute("""
                    INSERT INTO topology_links(a_switch_id,a_if_index,a_port,b_switch_id,b_if_index,b_port,
                        source,status,confidence,evidence,dedup_key,first_seen,last_seen,confirmed_by,confirmed_at)
                    VALUES(?,?,?,?,?,?,'uplink',?,?,?,?,?,?,?,?)
                """, (a_sid, a_if, a_port, b_sid, b_if, b_port, item["status"], item["confidence"],
                      _clean(item["evidence"], 800), key, ts, ts,
                      item["confirmed_by"] if confirmed else "", ts if confirmed else None))
            elif row[1] not in ("", "uplink"):         # подтверждено человеком — статус не трогаем
                connection.execute("UPDATE topology_links SET evidence=?, last_seen=? WHERE id=?",
                                   (_clean(item["evidence"], 800), ts, row[0]))
            else:
                connection.execute("""
                    UPDATE topology_links SET status=?, confidence=?, evidence=?, last_seen=?,
                        confirmed_by=?, confirmed_at=? WHERE id=?
                """, (item["status"], item["confidence"], _clean(item["evidence"], 800), ts,
                      item["confirmed_by"] if confirmed else "", ts if confirmed else None, row[0]))
        for (stale_key,) in connection.execute(
                "SELECT dedup_key FROM topology_links WHERE source='uplink'").fetchall():
            if stale_key not in keys:
                connection.execute("DELETE FROM topology_links WHERE dedup_key=?", (stale_key,))
        connection.commit()
        return len(wanted)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _validate_switch_ids(switch_ids):
    if switch_ids is None:
        return None
    if not isinstance(switch_ids, (list, tuple, set, frozenset)) or not switch_ids or len(switch_ids) > 500:
        raise ValueError("Выберите от 1 до 500 устройств для опроса")
    try:
        selected = {int(value) for value in switch_ids}
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Некорректный список устройств") from exc
    if any(value <= 0 for value in selected):
        raise ValueError("Некорректный список устройств")
    known = {r["id"] for r in db.q("SELECT id FROM switches")}
    if not selected <= known:
        raise ValueError("Одно или несколько выбранных устройств не найдены")
    return selected


def discover_topology(switch_ids=None, lock_acquired=False):
    """Один primary-only проход; ручной HTTP-запуск выполняется в отдельном потоке."""
    try:
        selected = _validate_switch_ids(switch_ids)
        if not cluster_am_i_primary():
            raise RuntimeError("Обнаружение топологии выполняется только на primary")
    except Exception:
        if lock_acquired:
            _DISCOVERY["running"] = False
            _DISCOVERY_LOCK.release()
        raise
    if not lock_acquired and not _DISCOVERY_LOCK.acquire(blocking=False):
        raise RuntimeError("Обнаружение топологии уже выполняется")
    started = time.monotonic()
    _DISCOVERY.update(running=True, last_error="", details=[], errors=0, skipped=0)
    observations, errors, details = [], [], []
    try:
        all_switches = [dict(r) for r in db.q("SELECT * FROM switches ORDER BY id")]
        candidates = [sw for sw in all_switches
                      if selected is None or sw["id"] in selected]
        switches = [sw for sw in candidates
                    if sw["enabled"] and sw["check_type"] == "snmp" and sw["status"] != "down"]
        for sw in candidates:
            if sw in switches:
                continue
            reason = ("на паузе" if not sw["enabled"] else
                      "не SNMP-устройство" if sw["check_type"] != "snmp" else "недоступно")
            details.append({"switch_id": sw["id"], "name": sw["name"], "skipped": reason,
                            "neighbors": 0, "resolved": 0, "macs": 0, "errors": []})

        identities = {}
        for sw in all_switches:
            hit = SW_MACS.get(sw["id"])
            # network.switch_macs хранит (timestamp, set), а не сам set.
            identities[sw["id"]] = set(hit[1]) if hit and isinstance(hit[1], (set, list, tuple)) else set()
        labels = {(r["switch_id"], r["if_index"]): r["label"] for r in db.q(
            "SELECT switch_id,if_index,label FROM port_labels")}
        states = {}
        for sw in all_switches:
            try:
                states[sw["id"]] = json.loads(sw.get("port_state") or "{}")
            except (TypeError, ValueError):
                states[sw["id"]] = {}

        def one(sw):
            found = []
            detail = {"switch_id": sw["id"], "name": sw["name"], "skipped": "",
                      "neighbors": 0, "resolved": 0, "macs": 0, "errors": []}
            try:
                own = set(switch_macs(sw))
                identities[sw["id"]] = own
                detail["macs"] = len(own)
            except Exception as exc:  # noqa: BLE001 — диагностика не должна прерывать LLDP/CDP
                message = f"MAC устройства: {_clean(exc, 180)}"
                detail["errors"].append(message)
                errors.append(f"{sw['name']}: {message}")
            for source, base, parser in (("lldp", LLDP_REMOTE, parse_lldp), ("cdp", CDP_CACHE, parse_cdp)):
                try:
                    rows, partial = snmp_walk_cols_for(sw, [base], max_rows=1500, deadline=6)
                    if partial:
                        message = f"{source.upper()} обрезан по лимиту/времени"
                        detail["errors"].append(message)
                        errors.append(f"{sw['name']}: {message}")
                    for item in parser(rows):
                        item["switch_id"] = sw["id"]
                        state = states.get(sw["id"], {}).get(str(item["if_index"]), {})
                        item["local_port"] = (labels.get((sw["id"], item["if_index"]))
                                               or state.get("descr") or f"#{item['if_index']}")
                        found.append(item)
                except (SnmpError, ValueError, TypeError) as exc:
                    message = f"{source.upper()}: {_clean(exc, 180)}"
                    detail["errors"].append(message)
                    errors.append(f"{sw['name']}: {message}")
            detail["neighbors"] = len(found)
            return found, detail

        with ThreadPoolExecutor(max_workers=2) as pool:
            for found, detail in pool.map(one, switches):
                observations.extend(found)
                details.append(detail)

        # Резолвер строится после обновления собственных MAC всех опрошенных устройств.
        names, macs = _resolver(all_switches, identities)
        by_device = {item["switch_id"]: item for item in details}
        for item in observations:
            item["remote_switch_id"] = _resolve_remote(item, names, macs)
            if item["remote_switch_id"] is not None:
                by_device[item["switch_id"]]["resolved"] += 1

        snapshots = {sid: hit[1] for sid, hit in list(FDB_CACHE.items())
                     if hit and isinstance(hit[1], dict)
                     and (selected is None or sid in selected)}
        mac_links = infer_mac_links(snapshots, identities)
        ts = db.now()
        _store_discovery(observations, mac_links, ts)
        try:
            sync_uplink_links()
        except Exception as exc:  # noqa: BLE001 — связи из аплинков не должны ломать LLDP/CDP-обнаружение
            errors.append(f"аплинки: {_clean(exc, 160)}")
        unknown = sum(item.get("remote_switch_id") is None for item in observations)
        _DISCOVERY.update(
            running=False, last_run=ts, last_error="; ".join(errors[-4:])[:800],
            duration_ms=round((time.monotonic() - started) * 1000),
            neighbors=len(observations), links=len(mac_links) + sum(
                item.get("remote_switch_id") is not None for item in observations),
            unknown=unknown, devices=len(switches), errors=len(errors),
            skipped=len(details) - len(switches), fdb_cached=len(snapshots),
            details=details[:500])
        return discovery_status()
    except Exception as exc:
        _DISCOVERY.update(running=False, last_error=_clean(exc, 800),
                          duration_ms=round((time.monotonic() - started) * 1000))
        raise
    finally:
        _DISCOVERY["running"] = False
        _DISCOVERY_LOCK.release()


def start_discovery(switch_ids=None):
    """Возвращает HTTP сразу; SNMP-таймауты не удерживают запрос и Gunicorn-таймер."""
    selected = _validate_switch_ids(switch_ids)
    if not cluster_am_i_primary():
        raise RuntimeError("Обнаружение топологии выполняется только на primary")
    if not _DISCOVERY_LOCK.acquire(blocking=False):
        raise RuntimeError("Обнаружение топологии уже выполняется")
    _DISCOVERY.update(running=True, last_error="", details=[], errors=0, skipped=0)

    def worker():
        try:
            discover_topology(selected, lock_acquired=True)
        except Exception:  # noqa: BLE001 — текст уже сохранён в discovery_status
            pass

    thread = threading.Thread(target=worker, name="topology-discovery", daemon=True)
    try:
        thread.start()
    except Exception as exc:
        _DISCOVERY.update(running=False, last_error=_clean(exc, 800))
        _DISCOVERY_LOCK.release()
        raise RuntimeError("Не удалось запустить фоновое обнаружение") from exc
    return discovery_status()


def discovery_status():
    result = dict(_DISCOVERY)
    result["details"] = [dict(item) for item in _DISCOVERY.get("details", [])]
    result.setdefault("errors", 0)
    result.setdefault("skipped", 0)
    result.setdefault("fdb_cached", 0)
    return result


def _validate_endpoint(switch_id, if_index=0, port=""):
    switch_id, if_index = int(switch_id), int(if_index or 0)
    if switch_id <= 0 or not 0 <= if_index <= MAX_IF_INDEX:
        raise ValueError("Некорректное устройство или ifIndex")
    if not db.q("SELECT id FROM switches WHERE id=?", (switch_id,), one=True):
        raise ValueError(f"Устройство #{switch_id} не найдено")
    port = _clean(port, 160)
    if if_index == 0 and not port:
        raise ValueError("Для устройства без ifIndex укажите подпись порта")
    return switch_id, if_index, port


def add_manual_link(a_switch_id, a_if_index, a_port, b_switch_id, b_if_index, b_port, actor):
    a_switch_id, a_if_index, a_port = _validate_endpoint(a_switch_id, a_if_index, a_port)
    b_switch_id, b_if_index, b_port = _validate_endpoint(b_switch_id, b_if_index, b_port)
    values = _canonical(a_switch_id, a_if_index, a_port, b_switch_id, b_if_index, b_port)
    ts = db.now()
    connection = sqlite3.connect(db.DB_PATH, timeout=10)
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute("""
            SELECT id FROM topology_links
            WHERE a_switch_id=? AND a_if_index=? AND b_switch_id=? AND b_if_index=?
            ORDER BY id LIMIT 1
        """, (values[0], values[1], values[3], values[4])).fetchone()
        if existing:
            connection.execute("""
                UPDATE topology_links SET a_port=?,b_port=?,source='manual',status='confirmed',
                    confidence=100,evidence='Связь добавлена или подтверждена вручную.',
                    last_seen=?,confirmed_by=?,confirmed_at=? WHERE id=?
            """, (values[2], values[5], ts, _clean(actor, 64), ts, existing[0]))
            link_id = existing[0]
        else:
            item = dict(zip(("a_switch_id", "a_if_index", "a_port", "b_switch_id",
                             "b_if_index", "b_port"), values))
            item.update(source="manual", status="confirmed", confidence=100,
                        confirmed_by=actor, evidence="Связь добавлена вручную.")
            _upsert_link(connection, item, ts)
            link_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
        connection.commit()
        return int(link_id)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def confirm_link(link_id, actor):
    db.q("UPDATE topology_links SET status='confirmed',confirmed_by=?,confirmed_at=?,"
         "confidence=MAX(confidence,90) WHERE id=?", (_clean(actor, 64), db.now(), int(link_id)))
    return db.q("SELECT id FROM topology_links WHERE id=? AND status='confirmed'",
                (int(link_id),), one=True) is not None


def _hide_link(connection, row, actor, ts):
    connection.execute("""
        INSERT OR IGNORE INTO topology_ignored(dedup_key,a_switch_id,a_if_index,a_port,b_switch_id,b_if_index,
            b_port,source,evidence,ignored_by,ignored_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
    """, (row["dedup_key"], row["a_switch_id"], row["a_if_index"], row["a_port"], row["b_switch_id"],
          row["b_if_index"], row["b_port"], row["source"], row["evidence"], _clean(actor, 64), ts))
    connection.execute("DELETE FROM topology_links WHERE id=?", (row["id"],))


def dismiss_link(link_id, actor):
    """Скрывает неподтверждённую связь (кандидата). None — нет такой связи, False — она уже подтверждена."""
    connection = sqlite3.connect(db.DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT * FROM topology_links WHERE id=?", (int(link_id),)).fetchone()
        if row is None:
            connection.rollback()
            return None
        if row["status"] != "candidate":
            connection.rollback()
            return False
        _hide_link(connection, row, actor, db.now())
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def dismiss_all_candidates(actor):
    """Скрывает все неподтверждённые связи сразу; возвращает их число."""
    connection = sqlite3.connect(db.DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute("SELECT * FROM topology_links WHERE status='candidate'").fetchall()
        ts = db.now()
        for row in rows:
            _hide_link(connection, row, actor, ts)
        connection.commit()
        return len(rows)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def restore_ignored(ignored_id):
    """Возвращает скрытую связь. Связи из аплинков появляются сразу, MAC-кандидаты — при следующем обнаружении."""
    row = db.q("SELECT id, source FROM topology_ignored WHERE id=?", (int(ignored_id),), one=True)
    if not row:
        return None
    db.q("DELETE FROM topology_ignored WHERE id=?", (int(ignored_id),))
    if row["source"] == "uplink":
        sync_uplink_links()
    return True


def remove_link(link_id, actor):
    """Единая точка «удалить» на карте: ручную связь удаляем, кандидата скрываем.

    Возвращает None (не найдена), "deleted", "dismissed", "uplink" (подтверждённая связь из аплинка)
    или False (подтверждённая автоматическая связь: LLDP/CDP, подтверждённый MAC)."""
    item = db.q("SELECT id,source,status FROM topology_links WHERE id=?", (int(link_id),), one=True)
    if not item:
        return None
    if item["source"] == "manual":
        db.q("DELETE FROM topology_links WHERE id=?", (int(link_id),))
        return "deleted"
    if item["status"] == "candidate":
        done = dismiss_link(link_id, actor)
        return "dismissed" if done else None
    if item["source"] == "uplink":
        return "uplink"
    return False


def delete_manual_link(link_id):
    item = db.q("SELECT id,source FROM topology_links WHERE id=?", (int(link_id),), one=True)
    if not item:
        return None
    if item["source"] == "uplink":
        return "uplink"
    if item["source"] != "manual":
        return False
    db.q("DELETE FROM topology_links WHERE id=?", (int(link_id),))
    return True


def save_positions(positions, limit=500):
    if not isinstance(positions, list) or len(positions) > limit:
        raise ValueError("Некорректный список координат")
    known = {r["id"] for r in db.q("SELECT id FROM switches")}
    values, ts = [], db.now()
    for item in positions:
        try:
            sid, x, y = int(item["switch_id"]), float(item["x"]), float(item["y"])
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Некорректные координаты узла") from exc
        if sid not in known or not (0 <= x <= 1200 and 0 <= y <= 10000):
            raise ValueError("Координаты вне поля карты или устройство не найдено")
        values.append((sid, x, y, ts))
    connection = sqlite3.connect(db.DB_PATH, timeout=10)
    try:
        connection.executemany("""
            INSERT INTO topology_positions(switch_id,x,y,updated) VALUES(?,?,?,?)
            ON CONFLICT(switch_id) DO UPDATE SET x=excluded.x,y=excluded.y,updated=excluded.updated
        """, values)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return len(values)


def _port_metadata(switches):
    labels = {(r["switch_id"], r["if_index"]): r["label"] for r in db.q(
        "SELECT switch_id,if_index,label FROM port_labels")}
    states = {}
    for sw in switches:
        try:
            states[sw["id"]] = json.loads(sw["port_state"] or "{}")
        except (TypeError, ValueError):
            states[sw["id"]] = {}
    return labels, states


def _current_loads():
    """Один запрос к текущему часовому агрегату вместо N+1 по линиям."""
    hour = datetime.now().replace(minute=0, second=0, microsecond=0).strftime(TS_FMT)
    rows = db.q("SELECT * FROM port_hourly WHERE hour=?", (hour,))
    result = {}
    for row in rows:
        samples, speed = int(row["samples"] or 0), int(row["speed_bps"] or 0)
        if not samples or speed <= 0 or max(row["in_bps_max"], row["out_bps_max"]) > speed * 1.10:
            continue
        in_avg, out_avg = row["in_bps_sum"] / samples, row["out_bps_sum"] / samples
        result[(row["switch_id"], row["if_index"])] = {
            "load_pct": round(max(in_avg, out_avg) * 100 / speed, 1),
            "in_bps": round(in_avg, 1), "out_bps": round(out_avg, 1), "speed_bps": speed,
        }
    return result


def _loop_switches():
    settings = db.get_settings()
    if settings.get("loop_detect") != "1":
        return set()
    try:
        window = max(5, int(settings.get("loop_window_min", "60") or 60))
        jumps = max(2, int(settings.get("loop_jumps", "4") or 4))
    except (TypeError, ValueError):
        window, jumps = 60, 4
    since = (datetime.now() - timedelta(minutes=window)).strftime(TS_FMT)
    return {r["switch_id"] for r in db.q("""
        SELECT switch_id FROM mac_moves WHERE ts>=?
        GROUP BY switch_id,mac HAVING COUNT(DISTINCT if_index)>=2 AND COUNT(*)>=?
    """, (since, jumps))}


def topology_snapshot():
    switches = [dict(r) for r in db.q("""
        SELECT id,name,ip,check_type,enabled,status,last_check,last_latency_ms,
               maintenance_until,watch_ports,port_state FROM switches ORDER BY name,id
    """)]
    positions = {r["switch_id"]: (r["x"], r["y"]) for r in db.q("SELECT * FROM topology_positions")}
    incidents = {r["switch_id"]: r["n"] for r in db.q(
        "SELECT switch_id,COUNT(*) n FROM port_incidents WHERE status<>'resolved' GROUP BY switch_id")}
    loops = _loop_switches()
    suppress = db.get_settings().get("parent_suppress") == "1"
    nodes = []
    for sw in switches:
        nodes.append({
            "id": sw["id"], "name": sw["name"], "ip": sw["ip"], "check_type": sw["check_type"],
            "enabled": bool(sw["enabled"]), "status": sw["status"],
            "last_check": sw["last_check"], "latency_ms": sw["last_latency_ms"],
            "maintenance": bool(sw["maintenance_until"] and sw["maintenance_until"] > db.now()),
            # Упал из-за вышестоящего: как и тревоги, карта не выделяет его отдельно от первопричины.
            "parent_down": bool(suppress and sw["status"] == "down" and is_parent_down(sw["id"])),
            "incidents": incidents.get(sw["id"], 0), "loop": sw["id"] in loops,
            "x": positions.get(sw["id"], (None, None))[0],
            "y": positions.get(sw["id"], (None, None))[1],
        })
    labels, states = _port_metadata(switches)
    loads = _current_loads()
    uplink_ports = {r["id"]: (parse_port_list(r["uplink_ports"]), r["parent_id"])
                    for r in db.q("SELECT id, parent_id, uplink_ports FROM switches")}
    explicit = {(r["switch_id"], r["if_index"]): r["parent_id"] for r in db.q("SELECT * FROM switch_uplinks")}
    links = []
    for row in db.q("SELECT * FROM topology_links ORDER BY id"):
        item = dict(row)
        if item["source"] == "uplink":
            # Владелец — сторона, у которой этот порт назначен аплинком к другой стороне.
            item["owner_switch_id"] = None
            for mine, other in (("a", "b"), ("b", "a")):
                sid, ifx, peer = item[f"{mine}_switch_id"], item[f"{mine}_if_index"], item[f"{other}_switch_id"]
                ports, card_parent = uplink_ports.get(sid, (set(), None))
                if ifx in ports and explicit.get((sid, ifx), card_parent) == peer:
                    item["owner_switch_id"] = sid
                    break
        for prefix in ("a", "b"):
            sid, ifx = item[f"{prefix}_switch_id"], item[f"{prefix}_if_index"]
            state = states.get(sid, {}).get(str(ifx), {}) if ifx else {}
            item[f"{prefix}_port"] = (labels.get((sid, ifx)) or item[f"{prefix}_port"]
                                      or state.get("descr") or (f"#{ifx}" if ifx else "Не указан"))
            item[f"{prefix}_state"] = state.get("state", "unknown")
            item[f"{prefix}_traffic"] = loads.get((sid, ifx))
        links.append(item)
    names = {s["id"]: s["name"] for s in switches}
    ignored = []
    for row in db.q("SELECT * FROM topology_ignored ORDER BY ignored_at DESC, id DESC LIMIT 200"):
        item = dict(row)
        item["a_name"] = names.get(item["a_switch_id"], f"#{item['a_switch_id']}")
        item["b_name"] = names.get(item["b_switch_id"], f"#{item['b_switch_id']}")
        item["a_port"] = item["a_port"] or (f"#{item['a_if_index']}" if item["a_if_index"] else "Не указан")
        item["b_port"] = item["b_port"] or (f"#{item['b_if_index']}" if item["b_if_index"] else "Не указан")
        ignored.append(item)
    neighbors = [dict(r) for r in db.q("""
        SELECT n.*,s.name observer_name,s.ip observer_ip,t.name remote_switch_name
        FROM topology_neighbors n
        JOIN switches s ON s.id=n.switch_id
        LEFT JOIN switches t ON t.id=n.remote_switch_id
        ORDER BY n.last_seen DESC,n.id DESC LIMIT 500
    """)]
    counts = {
        "devices": len(nodes), "down": sum(n["status"] == "down" and n["enabled"] for n in nodes),
        "links": len(links), "confirmed": sum(x["status"] == "confirmed" for x in links),
        "candidates": sum(x["status"] == "candidate" for x in links),
        "unknown": sum(n["remote_switch_id"] is None for n in neighbors), "loops": len(loops),
        "ignored": len(ignored),
    }
    return {"nodes": nodes, "links": links, "ignored": ignored, "neighbors": neighbors,
            "counts": counts, "discovery": discovery_status(), "generated": db.now()}


def topology_loop():
    """Независимый редкий SNMP-цикл, чтобы LLDP/CDP не тормозили FDB и мониторинг."""
    time.sleep(20)
    while True:
        task_heartbeat("topology")
        try:
            if cluster_am_i_primary():
                discover_topology()
        except Exception as exc:  # noqa: BLE001 — heartbeat сохраняет ошибку, цикл продолжается
            task_heartbeat("topology", str(exc))
            print("topology error:", exc)
        time.sleep(TOPOLOGY_REFRESH)
