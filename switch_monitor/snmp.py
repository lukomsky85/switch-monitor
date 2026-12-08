"""SNMP v1/v2c BER и SNMPv3 USM: запросы и обход таблиц."""
import os
import random
import socket
import time

def decode_text(b, enc="auto"):
    """Текст от устройств приходит байтами: WinBox пишет русские комментарии в Windows-1251, а не в UTF-8.
    «auto»: корректный UTF-8 берём как есть, иначе считаем Windows-1251."""
    if enc in ("", "auto", None):
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return b.decode("cp1251", "replace")
    return b.decode(enc, "replace")


OID_UPTIME = "1.3.6.1.2.1.1.3.0"


OID_SYSNAME = "1.3.6.1.2.1.1.5.0"


OID_IFDESCR = "1.3.6.1.2.1.2.2.1.2"


OID_IFSTATUS = "1.3.6.1.2.1.2.2.1.8"


OID_IFINOCT = "1.3.6.1.2.1.2.2.1.10"      # ifInOctets (32-bit)


OID_IFOUTOCT = "1.3.6.1.2.1.2.2.1.16"     # ifOutOctets


OID_IFINUCAST = "1.3.6.1.2.1.2.2.1.11"    # ifInUcastPkts


OID_IFINNUCAST = "1.3.6.1.2.1.2.2.1.12"   # ifInNUcastPkts


OID_IFOUTUCAST = "1.3.6.1.2.1.2.2.1.17"   # ifOutUcastPkts


OID_IFOUTNUCAST = "1.3.6.1.2.1.2.2.1.18"  # ifOutNUcastPkts


OID_IFINERR = "1.3.6.1.2.1.2.2.1.14"      # ifInErrors


OID_IFOUTERR = "1.3.6.1.2.1.2.2.1.20"     # ifOutErrors


OID_IFINDISC = "1.3.6.1.2.1.2.2.1.13"     # ifInDiscards


OID_IFOUTDISC = "1.3.6.1.2.1.2.2.1.19"    # ifOutDiscards


OID_IFSPEED = "1.3.6.1.2.1.2.2.1.5"       # ifSpeed (bps)


# Дополнительные счётчики: читаются точечно, только для портов с проблемой (диагностика причины).
OID_IFINUNKNOWN = "1.3.6.1.2.1.2.2.1.15"      # ifInUnknownProtos
OID_IFINMCAST = "1.3.6.1.2.1.31.1.1.1.2"      # ifInMulticastPkts
OID_IFINBCAST = "1.3.6.1.2.1.31.1.1.1.3"      # ifInBroadcastPkts
OID_IFHCINMCAST = "1.3.6.1.2.1.31.1.1.1.8"    # ifHCInMulticastPkts
OID_IFHCINBCAST = "1.3.6.1.2.1.31.1.1.1.9"    # ifHCInBroadcastPkts


OID_IFHCINOCT = "1.3.6.1.2.1.31.1.1.1.6"


OID_IFHCOUTOCT = "1.3.6.1.2.1.31.1.1.1.10"


OID_IFHIGHSPEED = "1.3.6.1.2.1.31.1.1.1.15"  # Mbps


OID_ALIAS = "1.3.6.1.2.1.31.1.1.1.1"        # ifAlias: описание порта (Cisco/D-Link/MikroTik)


SNMP_TRAP_PORT = int(os.environ.get("SNMP_TRAP_PORT", "162"))


TRAP_OID_VAR = "1.3.6.1.6.3.1.1.4.1.0"          # snmpTrapOID.0 (в v2c trap)


TRAP_OID_SYSUPTIME = "1.3.6.1.6.3.1.1.4.2.0"    # sysUpTime.0 (в v2c trap)


TRAP_OID_COLDSTART = "1.3.6.1.6.3.1.1.5.1"


TRAP_OID_WARMSTART = "1.3.6.1.6.3.1.1.5.2"


TRAP_OID_LINKDOWN = "1.3.6.1.6.3.1.1.5.3"


TRAP_OID_LINKUP = "1.3.6.1.6.3.1.1.5.4"


TRAP_OID_AUTHFAIL = "1.3.6.1.6.3.1.1.5.5"


TRAP_OID_EGPNEIGHBORLOSS = "1.3.6.1.6.3.1.1.5.6"


V1_GENERIC_TRAPS = {
    0: ("coldStart", TRAP_OID_COLDSTART),
    1: ("warmStart", TRAP_OID_WARMSTART),
    2: ("linkDown", TRAP_OID_LINKDOWN),
    3: ("linkUp", TRAP_OID_LINKUP),
    4: ("authenticationFailure", TRAP_OID_AUTHFAIL),
    5: ("egpNeighborLoss", TRAP_OID_EGPNEIGHBORLOSS),
    6: ("enterpriseSpecific", None),
}


OID_IFINDEX_PREFIX = "1.3.6.1.2.1.2.2.1.1."     # ifIndex.N — индекс интерфейса в trap'ах linkUp/linkDown


UBNT_OID_RADIO_TABLE = "1.3.6.1.4.1.41112.1.2.1"    # ubntRadioEntry (таблица радиомодулей)


UBNT_OID_RADIO_MODE    = f"{UBNT_OID_RADIO_TABLE}.1"   # ap(1)/sta(2)


UBNT_OID_RADIO_FREQ    = f"{UBNT_OID_RADIO_TABLE}.2"   # MHz


UBNT_OID_RADIO_ESSID   = f"{UBNT_OID_RADIO_TABLE}.3"   # SSID


UBNT_OID_RADIO_RSSI    = f"{UBNT_OID_RADIO_TABLE}.4"   # dBm (отрицательное)


UBNT_OID_RADIO_CCQ     = f"{UBNT_OID_RADIO_TABLE}.5"   # 0-100 %


UBNT_OID_RADIO_TXPOWER = f"{UBNT_OID_RADIO_TABLE}.6"   # dBm


UBNT_OID_RADIO_NOISE   = f"{UBNT_OID_RADIO_TABLE}.7"   # dBm (отрицательное)


UBNT_OID_RADIO_TXRATE  = f"{UBNT_OID_RADIO_TABLE}.8"   # Mbps


UBNT_OID_RADIO_RXRATE  = f"{UBNT_OID_RADIO_TABLE}.9"   # Mbps


UBNT_OID_RADIO_WDS     = f"{UBNT_OID_RADIO_TABLE}.10"  # 0/1


UBNT_OID_RADIO_MAC     = f"{UBNT_OID_RADIO_TABLE}.11"  # MAC-адрес радиомодуля


UBNT_OID_AIRMAXAC      = "1.3.6.1.4.1.41112.1.3"       # airMAX AC sub-tree


UBNT_OID_AIRMAX        = "1.3.6.1.4.1.41112.1.5"       # airMAX sub-tree


UBNT_OID_SYSDESCR      = "1.3.6.1.2.1.1.1.0"            # sysDescr — для определения модели


class SnmpError(Exception):
    pass


def counter_delta(current, previous, bits=32, previous_bits=None):
    """Дельта одного источника; Counter32 учитывает wrap, смена разрядности — baseline."""
    if current is None or previous is None:
        return None
    bits = 64 if int(bits or 32) == 64 else 32
    previous_bits = bits if previous_bits is None else (
        64 if int(previous_bits or 32) == 64 else 32)
    if bits != previous_bits:
        return None
    current, previous = int(current), int(previous)
    modulus = 1 << bits
    if not (0 <= current < modulus and 0 <= previous < modulus):
        return None
    if current >= previous:
        return current - previous
    # 64-битный счётчик за время эксплуатации практически не переполняется:
    # уменьшение значения означает reboot/reset, а не реальный трафик.
    return current + modulus - previous if bits == 32 else None


def traffic_rates(cur_in, prev_in, cur_out, prev_out, dt, speed_bps=0,
                  in_bits=32, out_bits=32, prev_in_bits=32, prev_out_bits=32):
    """Возвращает достоверные bps либо None для смены источника/reset/ошибочного скачка."""
    if dt <= 0:
        return None
    d_in = counter_delta(cur_in, prev_in, in_bits, prev_in_bits)
    d_out = counter_delta(cur_out, prev_out, out_bits, prev_out_bits)
    if d_in is None or d_out is None:
        return None
    rates = (d_in * 8.0 / dt, d_out * 8.0 / dt)
    # Небольшой допуск компенсирует разницу между временем SNMP-запросов и ts в БД.
    if speed_bps and max(rates) > float(speed_bps) * 1.10:
        return None
    return rates


def _blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _blen(len(body)) + body


def _int(n):
    if n == 0:
        return _tlv(0x02, b"\x00")
    return _tlv(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


def _oid(s):
    p = [int(x) for x in s.strip(".").split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _read(buf, i):
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[i:i + k], "big")
        i += k
    if i + ln > len(buf):
        raise ValueError("обрезанный пакет")
    return tag, buf[i:i + ln], i + ln


def _dec_oid(b):
    parts, n = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


class SnmpStr(str):
    """Строка из OCTET STRING; в .raw лежат исходные байты (для бинарных значений, например MAC)."""
    raw = b""


def _decode_value(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):      # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(body, "big")
    if tag == 0x04:
        v = SnmpStr(decode_text(body))
        v.raw = body
        return v
    if tag == 0x06:
        return _dec_oid(body)
    if tag == 0x40 and len(body) == 4:        # IpAddress
        return ".".join(str(x) for x in body)
    return None                               # NULL, noSuchObject, noSuchInstance, endOfMibView


def _build(rid, community, oids, version=1, pdu=0xA0, bulk=0):
    vbs = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    # у GETBULK (0xA5) вместо error-status/error-index идут non-repeaters и max-repetitions
    body = _tlv(pdu, _int(rid) + _int(0) + _int(bulk if pdu == 0xA5 else 0) + _tlv(0x30, vbs))
    return _tlv(0x30, _int(int(version)) + _tlv(0x04, community.encode()) + body)


def _parse_response(data, rid):
    tag, body, _ = _read(data, 0)
    if tag != 0x30:
        raise ValueError("не SNMP")
    _, _, i = _read(body, 0)                  # версия
    _, _, i = _read(body, i)                  # community
    tag, pdu, _ = _read(body, i)
    if tag != 0xA2:
        raise ValueError("не ответ")
    _, r, i = _read(pdu, 0)
    if int.from_bytes(r, "big") != rid:
        return None                           # чужой/устаревший ответ
    _, es, i = _read(pdu, i)
    _, _, i = _read(pdu, i)
    status = int.from_bytes(es, "big")
    if status:
        raise SnmpError(f"агент вернул ошибку {status}")
    _, vbl, _ = _read(pdu, i)
    out, j = [], 0
    while j < len(vbl):
        _, vb, j = _read(vbl, j)
        _, o, k = _read(vb, 0)
        vt, vv, _ = _read(vb, k)
        out.append((_dec_oid(o), _decode_value(vt, vv)))
    return out


def _is_v3(version):
    return str(version) == "3"


def snmp_request(host, community, oids, port=161, version=1, pdu=0xA0, timeout=2.0, retries=1, bulk=0, v3=None):
    """GET, GETNEXT или GETBULK. Для v3 передаётся словарь USM в ``v3``."""
    if _is_v3(version):
        if not v3:
            raise SnmpError("не задана конфигурация SNMPv3")
        from .snmp_v3 import SnmpV3Error, request as request_v3
        try:
            return request_v3(host, port, oids, v3, pdu, timeout, retries, bulk)
        except SnmpV3Error as exc:
            raise SnmpError(str(exc)) from exc
    rid = random.randint(1, 0x7FFFFFFF)
    msg = _build(rid, community, oids, version, pdu, bulk)
    fam, typ, proto, _canon, addr = socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM)[0]
    sock = socket.socket(fam, typ, proto)
    try:
        for _attempt in range(retries + 1):
            sock.sendto(msg, addr)
            end = time.time() + timeout
            while time.time() < end:
                sock.settimeout(max(0.05, end - time.time()))
                try:
                    data, _src = sock.recvfrom(65535)
                except socket.timeout:
                    break
                try:
                    res = _parse_response(data, rid)
                except SnmpError:
                    raise
                except Exception:  # noqa: BLE001  — мусорный пакет, ждём дальше
                    continue
                if res is not None:
                    return res
        raise SnmpError("нет ответа (таймаут) — проверьте адрес, community и доступ по SNMP")
    finally:
        sock.close()


def snmp_walk_ifaces(host, community, port=161, version=1, v3=None):
    """Список интерфейсов: {ifIndex: {'descr': ..., 'status': 1|2|...}}."""
    bases = [OID_IFDESCR, OID_IFSTATUS]
    cur, rows = list(bases), {}
    for _ in range(400):
        try:
            vb = snmp_request(host, community, cur, port, version, pdu=0xA1, v3=v3)
        except SnmpError:
            if rows:
                break                         # SNMP v1: конец таблицы = ошибка noSuchName
            raise
        done = False
        for k, (oid, val) in enumerate(vb):
            if val is None or not oid.startswith(bases[k] + "."):
                done = True
                break
            rows.setdefault(int(oid.rsplit(".", 1)[1]), {})["descr" if k == 0 else "status"] = val
            cur[k] = oid
        if done:
            break
    return rows


OID_QFDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"      # dot1qTpFdbPort  (индекс: vlan.mac)


OID_QFDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"


OID_DFDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"          # dot1dTpFdbPort  (индекс: mac)


OID_DFDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"


OID_BPORT_IF = "1.3.6.1.2.1.17.1.4.1.2"           # dot1dBasePortIfIndex: номер порта моста → ifIndex


def snmp_walk_cols(host, community, bases, port=161, version=1, max_rows=4000, deadline=25, v3=None):
    """Параллельный обход колонок (v2c/v3 — GETBULK, v1 — GETNEXT).
    Возвращает ({суффикс_индекса: [значения по колонкам]}, обрезано_ли)."""
    n = len(bases)
    cur, rows, partial = list(bases), {}, False
    use_bulk = int(version) in (1, 3)         # GETBULK есть в v2c и v3
    t_end = time.time() + deadline
    if use_bulk and n > 1:
        # GETBULK возвращает повторения каждой запрошенной колонки отдельно, а не
        # гарантированные пары «порт, статус». Обходим колонки независимо и затем
        # соединяем их по одинаковому суффиксу индекса (VLAN + MAC для Q-BRIDGE).
        cols = []
        for base in bases:
            remaining = t_end - time.time()
            if remaining <= 0:
                return {}, True
            col, col_partial = snmp_walk_cols(
                host, community, [base], port, version, max_rows=max_rows,
                deadline=remaining, v3=v3)
            cols.append(col)
            if col_partial:
                partial = True
        for sfx in cols[0]:
            rows[sfx] = [col.get(sfx, [None])[0] for col in cols]
        return rows, partial
    while True:
        if len(rows) >= max_rows or time.time() > t_end:
            partial = True
            break
        try:
            if use_bulk:
                vb = snmp_request(host, community, cur, port, int(version), pdu=0xA5, bulk=10, v3=v3)
            else:
                vb = snmp_request(host, community, cur, port, int(version), pdu=0xA1, v3=v3)
        except SnmpError:
            if use_bulk and not rows:
                use_bulk = False              # простой свич не умеет/глючит с GETBULK — идём по одной строке
                continue
            if rows:
                break                         # SNMP v1: конец таблицы = ошибка noSuchName
            raise
        progressed = done = False
        for r in range(0, len(vb) - n + 1, n):
            grp = vb[r:r + n]
            if any(v is None or not o.startswith(bases[k] + ".") for k, (o, v) in enumerate(grp)):
                done = True
                break
            sfx = [o[len(bases[k]) + 1:] for k, (o, _v) in enumerate(grp)]
            if len(set(sfx)) != 1:
                done = True
                break
            rows[sfx[0]] = [v for _o, v in grp]
            cur = [o for o, _v in grp]
            progressed = True
        if done or not progressed:
            break
    return rows, partial


def _switch_target(sw):
    """Старые записи без v3-полей остаются валидными sqlite.Row/dict."""
    def get(key, default=None):
        if isinstance(sw, dict):
            return sw.get(key, default)
        try:
            return sw[key]
        except (IndexError, KeyError):
            return default

    version = 1 if get("snmp_version") is None else int(get("snmp_version"))
    credentials = None
    community = get("snmp_community") or "public"
    if version == 3:
        from .snmpv3 import SnmpCredentialError, credentials_for_switch
        try:
            credentials = credentials_for_switch(sw)
        except SnmpCredentialError as exc:
            raise SnmpError(str(exc)) from exc
        community = ""
    return get("ip"), community, int(get("port") or 161), version, credentials


def snmp_request_for(sw, oids, **kwargs):
    host, community, port, version, credentials = _switch_target(sw)
    return snmp_request(host, community, oids, port, version, v3=credentials, **kwargs)


def snmp_walk_ifaces_for(sw):
    host, community, port, version, credentials = _switch_target(sw)
    return snmp_walk_ifaces(host, community, port, version, v3=credentials)


def snmp_walk_cols_for(sw, bases, **kwargs):
    host, community, port, version, credentials = _switch_target(sw)
    return snmp_walk_cols(host, community, bases, port, version, v3=credentials, **kwargs)
