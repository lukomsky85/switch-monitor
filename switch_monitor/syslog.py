"""Syslog RFC 3164/5424: разбор, UDP/TCP-приём, пакетная запись и журнал."""
from collections import deque
from datetime import datetime, timedelta
import re
import selectors
import socket
import sqlite3
import threading
import time

from .cluster import cluster_am_i_primary
from .config import DB_PATH, TS_FMT
from .db import get_settings, now, q
from .notifications import notify
from .state import task_heartbeat

MAX_SYSLOG_MESSAGE = 4096
MAX_SYSLOG_RAW = 8192
MAX_SYSLOG_FRAME = 65535
SYSLOG_BATCH_SIZE = 200
SYSLOG_QUEUE_MAX = 5000
SYSLOG_MAX_CLIENTS = 128
SYSLOG_NOTIFY_DEDUP_SEC = 300

SEVERITY_LABELS = {
    0: "Emergency", 1: "Alert", 2: "Critical", 3: "Error",
    4: "Warning", 5: "Notice", 6: "Info", 7: "Debug",
}
FACILITY_LABELS = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth", 5: "syslog",
    6: "lpr", 7: "news", 8: "uucp", 9: "cron", 10: "authpriv", 11: "ftp",
    12: "ntp", 13: "audit", 14: "alert", 15: "clock", 16: "local0",
    17: "local1", 18: "local2", 19: "local3", 20: "local4", 21: "local5",
    22: "local6", 23: "local7",
}
PERIODS = {"1h": 1 / 24, "24h": 1, "7d": 7, "30d": 30, "all": 0}

_PRI_RE = re.compile(r"^<(\d{1,3})>")
_RFC3164_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+)(?: (?P<body>.*))?$", re.S)
_RFC3164_TAG_RE = re.compile(
    r"^(?P<app>[^\s:\[]{1,48})(?:\[(?P<pid>\d{1,10})\])?:\s?(?P<msg>.*)$", re.S)
_OCTET_COUNT_RE = re.compile(rb"^(\d{1,8}) ")

_STATS_LOCK = threading.Lock()
_STATS_DEFAULTS = {
    "started": "", "last_error": "", "received": 0, "stored": 0,
    "parse_errors": 0, "dropped": 0, "last_ts": "", "last_src": "",
    "last_protocol": "", "bind": "", "port": 0, "protocol": "",
    "active_clients": 0, "notifications_queued": 0, "notifications_suppressed": 0,
}
SYSLOG_STATS = dict(_STATS_DEFAULTS)
_NOTIFY_LOCK = threading.Lock()
_NOTIFY_TIMES = deque()
_NOTIFY_DEDUP = {}


def _stats_update(**values):
    with _STATS_LOCK:
        SYSLOG_STATS.update(values)


def reset_syslog_state():
    """Изоляция тестов; production-состояние живёт только внутри процесса."""
    with _STATS_LOCK:
        SYSLOG_STATS.clear()
        SYSLOG_STATS.update(_STATS_DEFAULTS)
    with _NOTIFY_LOCK:
        _NOTIFY_TIMES.clear()
        _NOTIFY_DEDUP.clear()


def _clean_text(value, limit):
    value = str(value or "")
    cleaned = "".join(
        ch if ch >= " " or ch in "\t\n\r" else " " for ch in value)
    return cleaned[:limit], len(cleaned) > limit


def _field(value, limit=255):
    if value == "-":
        return ""
    return _clean_text(value, limit)[0]


def _structured_data_and_message(rest):
    if rest == "-" or rest.startswith("- "):
        return "", rest[2:] if len(rest) > 1 else ""
    if not rest.startswith("["):
        raise ValueError("RFC 5424: ожидались structured data или NILVALUE")
    depth = 0
    quoted = False
    escaped = False
    end = None
    for index, char in enumerate(rest):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quoted:
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
            continue
        if not quoted:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth < 0:
                    raise ValueError("RFC 5424: некорректные structured data")
                if depth == 0:
                    end = index + 1
                    if len(rest) == end or rest[end] == " ":
                        break
                    if rest[end] == "[":
                        continue
                    raise ValueError("RFC 5424: символ после structured data")
    if end is None or depth != 0 or quoted:
        raise ValueError("RFC 5424: незавершённые structured data")
    message = rest[end + 1:] if len(rest) > end else ""
    return rest[:end], message


def parse_syslog(data, source_ip, protocol="udp", received_at=None):
    """Нормализует одно сообщение; received_at — время сервера, не источника."""
    raw_bytes = bytes(data)
    if not raw_bytes:
        raise ValueError("пустое Syslog-сообщение")
    if len(raw_bytes) > MAX_SYSLOG_FRAME:
        raise ValueError("Syslog-сообщение превышает 65535 байт")
    text = raw_bytes.decode("utf-8-sig", "replace")
    match = _PRI_RE.match(text)
    if not match:
        raise ValueError("Syslog: отсутствует PRI")
    pri = int(match.group(1))
    if pri > 191:
        raise ValueError("Syslog: PRI должен быть в диапазоне 0..191")
    rest = text[match.end():]
    if protocol not in ("udp", "tcp"):
        protocol = "udp"

    if re.match(r"^[1-9]\d{0,2} ", rest):
        parts = rest.split(" ", 6)
        if len(parts) != 7:
            raise ValueError("RFC 5424: неполный заголовок")
        version, device_ts, hostname, app_name, procid, msgid, tail = parts
        int(version)  # формат версии уже проверен регулярным выражением
        structured, message = _structured_data_and_message(tail)
        fmt = "rfc5424"
    else:
        match3164 = _RFC3164_RE.match(rest)
        if not match3164:
            raise ValueError("не распознан формат RFC 3164 или RFC 5424")
        device_ts = match3164.group("ts")
        hostname = match3164.group("hostname")
        body = match3164.group("body") or ""
        tag = _RFC3164_TAG_RE.match(body)
        if tag:
            app_name = tag.group("app")
            procid = tag.group("pid") or ""
            message = tag.group("msg")
        else:
            app_name, procid, message = "", "", body
        structured, msgid, fmt = "", "", "rfc3164"

    message, message_truncated = _clean_text(message, MAX_SYSLOG_MESSAGE)
    if fmt == "rfc5424" and message.startswith("\ufeff"):
        message = message[1:]
    raw, raw_truncated = _clean_text(text, MAX_SYSLOG_RAW)
    source, _ = _clean_text(source_ip, 64)
    return {
        "received_at": received_at or now(),
        "device_ts": _field(device_ts, 64),
        "source_ip": source,
        "switch_id": None,
        "switch_name": "",
        "hostname": _field(hostname),
        "format": fmt,
        "facility": pri >> 3,
        "severity": pri & 7,
        "app_name": _field(app_name, 128),
        "procid": _field(procid, 128),
        "msgid": _field(msgid, 64),
        "structured_data": _clean_text(structured, 2048)[0],
        "message": message,
        "raw": raw,
        "protocol": protocol,
        "truncated": int(message_truncated or raw_truncated),
    }


def parse_tcp_frames(buffer):
    """RFC 6587: octet-counting либо newline-delimited; возвращает (frames, rest)."""
    frames = []
    buffer = bytes(buffer)
    while buffer:
        if buffer[:1].isdigit():
            match = _OCTET_COUNT_RE.match(buffer)
            if not match:
                if len(buffer) <= 16 and b"\n" not in buffer[:16]:
                    break
                raise ValueError("некорректный RFC 6587 octet-counting заголовок")
            size = int(match.group(1))
            if size < 1 or size > MAX_SYSLOG_FRAME:
                raise ValueError("недопустимый размер Syslog-кадра")
            start = match.end()
            if len(buffer) < start + size:
                break
            frames.append(buffer[start:start + size])
            buffer = buffer[start + size:]
            continue
        end = buffer.find(b"\n")
        if end < 0:
            if len(buffer) > MAX_SYSLOG_FRAME:
                raise ValueError("Syslog TCP-кадр без перевода строки слишком велик")
            break
        frame = buffer[:end].rstrip(b"\r")
        if frame:
            frames.append(frame)
        buffer = buffer[end + 1:]
    return frames, buffer


def resolve_devices(records):
    """Одна выборка на batch: source IP приоритетнее hostname/name."""
    devices = q("SELECT id,name,ip FROM switches ORDER BY id")
    by_ip = {row["ip"]: row for row in devices}
    by_name = {row["name"].lower(): row for row in devices}
    for record in records:
        device = by_ip.get(record["source_ip"])
        if device is None:
            hostname = record["hostname"].lower()
            device = by_ip.get(hostname) or by_name.get(hostname)
        if device is not None:
            record["switch_id"] = device["id"]
            record["switch_name"] = device["name"]
    return records


def _record_values(record):
    return (
        record["received_at"], record["device_ts"], record["source_ip"],
        record["switch_id"], record["hostname"], record["format"],
        record["facility"], record["severity"], record["app_name"],
        record["procid"], record["msgid"], record["structured_data"],
        record["message"], record["raw"], record["protocol"], record["truncated"],
    )


def store_messages(records):
    """Атомарный batch; соединение и транзакция одни на всю группу."""
    if not records:
        return 0
    resolve_devices(records)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.executemany("""
            INSERT INTO syslog_messages(
                received_at,device_ts,source_ip,switch_id,hostname,format,
                facility,severity,app_name,procid,msgid,structured_data,
                message,raw,protocol,truncated)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, [_record_values(record) for record in records])
        connection.commit()
        return len(records)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _setting_int(settings, key, default, low, high):
    try:
        return max(low, min(high, int(settings.get(key, default))))
    except (TypeError, ValueError):
        return default


def dispatch_notifications(records, settings=None, notify_func=notify):
    """После commit: threshold + known-only + dedup 5 мин + общий rate limit."""
    settings = settings or get_settings()
    if settings.get("syslog_notify", "0") != "1":
        return 0
    threshold = _setting_int(settings, "syslog_notify_level", 4, 0, 7)
    per_minute = _setting_int(settings, "syslog_notify_per_min", 5, 1, 60)
    allow_unknown = settings.get("syslog_notify_unknown", "0") == "1"
    queued = 0
    suppressed = 0
    current = time.monotonic()
    with _NOTIFY_LOCK:
        while _NOTIFY_TIMES and _NOTIFY_TIMES[0] <= current - 60:
            _NOTIFY_TIMES.popleft()
        for signature, timestamp in list(_NOTIFY_DEDUP.items()):
            if timestamp <= current - SYSLOG_NOTIFY_DEDUP_SEC:
                _NOTIFY_DEDUP.pop(signature, None)
        for record in records:
            if record["severity"] > threshold:
                continue
            if record["switch_id"] is None and not allow_unknown:
                suppressed += 1
                continue
            signature = (
                record["switch_id"], record["source_ip"], record["app_name"],
                record["severity"], record["message"][:500],
            )
            last_notification = _NOTIFY_DEDUP.get(signature)
            if (last_notification is not None
                    and last_notification > current - SYSLOG_NOTIFY_DEDUP_SEC):
                suppressed += 1
                continue
            if len(_NOTIFY_TIMES) >= per_minute:
                suppressed += 1
                continue
            device = record["switch_name"] or record["hostname"] or record["source_ip"]
            label = SEVERITY_LABELS[record["severity"]]
            app = f" · {record['app_name']}" if record["app_name"] else ""
            text = (f"🚨 Syslog {label}: {device} ({record['source_ip']}){app}\n"
                    f"{record['message'][:500]}\n🕒 {record['received_at']}")
            # Сетевой ввод попадает в уведомление только после успешного commit.
            try:
                notify_func(text)
            except Exception as exc:  # noqa: BLE001 — сохранённый журнал важнее доставки
                suppressed += 1
                _NOTIFY_TIMES.append(current)
                _stats_update(last_error=f"Постановка Syslog-уведомления: {exc}"[:500])
                continue
            _NOTIFY_DEDUP[signature] = current
            _NOTIFY_TIMES.append(current)
            queued += 1
    _stats_update(
        notifications_queued=SYSLOG_STATS["notifications_queued"] + queued,
        notifications_suppressed=SYSLOG_STATS["notifications_suppressed"] + suppressed,
    )
    return queued


def ingest_messages(records, settings=None, notify_func=notify):
    count = store_messages(records)
    dispatch_notifications(records, settings=settings, notify_func=notify_func)
    _stats_update(
        stored=SYSLOG_STATS["stored"] + count,
        last_ts=records[-1]["received_at"] if records else SYSLOG_STATS["last_ts"],
        last_src=records[-1]["source_ip"] if records else SYSLOG_STATS["last_src"],
        last_protocol=records[-1]["protocol"] if records else SYSLOG_STATS["last_protocol"],
    )
    return count


def syslog_status(settings=None):
    settings = settings or get_settings()
    primary = cluster_am_i_primary()
    with _STATS_LOCK:
        result = dict(SYSLOG_STATS)
    enabled = settings.get("syslog_enabled", "0") == "1"
    result.update(
        enabled=enabled, primary=primary,
        configured_bind=settings.get("syslog_bind", "0.0.0.0"),
        configured_port=_setting_int(settings, "syslog_port", 1514, 1, 65535),
        configured_protocol=settings.get("syslog_protocol", "udp"),
        keep_days=_setting_int(settings, "syslog_keep_days", 30, 1, 365),
        max_rows=_setting_int(settings, "syslog_max_rows", 100000, 1000, 1000000),
    )
    if not enabled:
        result["state"] = "disabled"
    elif not primary:
        result["state"] = "standby"
    elif result["started"]:
        result["state"] = "listening"
    elif result["last_error"]:
        result["state"] = "error"
    else:
        result["state"] = "starting"
    return result


def normalize_filters(args):
    switch_id = args.get("switch_id", "")
    if switch_id != "unknown":
        try:
            switch_id = str(max(1, int(switch_id))) if switch_id else ""
        except (TypeError, ValueError):
            switch_id = ""
    severity = args.get("severity", "")
    if severity != "":
        try:
            severity = str(int(severity))
            if not 0 <= int(severity) <= 7:
                severity = ""
        except (TypeError, ValueError):
            severity = ""
    protocol = args.get("protocol", "")
    if protocol not in ("udp", "tcp"):
        protocol = ""
    period = args.get("period", "24h")
    if period not in PERIODS:
        period = "24h"
    try:
        page = max(1, int(args.get("page", "1")))
    except (TypeError, ValueError):
        page = 1
    return {
        "switch_id": switch_id, "severity": severity, "protocol": protocol,
        "period": period, "q": args.get("q", "").strip()[:200], "page": page,
    }


def query_messages(filters, per_page=100):
    clauses, values = [], []
    if filters["switch_id"] == "unknown":
        clauses.append("m.switch_id IS NULL")
    elif filters["switch_id"]:
        clauses.append("m.switch_id=?")
        values.append(int(filters["switch_id"]))
    if filters["severity"] != "":
        clauses.append("m.severity=?")
        values.append(int(filters["severity"]))
    if filters["protocol"]:
        clauses.append("m.protocol=?")
        values.append(filters["protocol"])
    if filters["period"] != "all":
        cutoff = (datetime.now() - timedelta(days=PERIODS[filters["period"]])).strftime(TS_FMT)
        clauses.append("m.received_at>=?")
        values.append(cutoff)
    if filters["q"]:
        pattern = "%" + filters["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        clauses.append("(m.message LIKE ? ESCAPE '\\' OR m.hostname LIKE ? ESCAPE '\\' "
                       "OR m.app_name LIKE ? ESCAPE '\\' OR m.source_ip LIKE ? ESCAPE '\\')")
        values.extend([pattern] * 4)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    total = q("SELECT COUNT(*) n FROM syslog_messages m" + where, tuple(values), one=True)["n"]
    offset = (filters["page"] - 1) * per_page
    rows = q("""
        SELECT m.*,s.name switch_name,s.ip switch_ip
        FROM syslog_messages m LEFT JOIN switches s ON s.id=m.switch_id
    """ + where + " ORDER BY m.id DESC LIMIT ? OFFSET ?", (*values, per_page + 1, offset))
    has_next = len(rows) > per_page
    return list(rows[:per_page]), total, has_next


def syslog_counts():
    since = (datetime.now() - timedelta(hours=24)).strftime(TS_FMT)
    row = q("""
        SELECT COUNT(*) total,
               SUM(CASE WHEN switch_id IS NULL THEN 1 ELSE 0 END) unknown,
               SUM(CASE WHEN received_at>=? AND severity<=3 THEN 1 ELSE 0 END) critical_24h
        FROM syslog_messages
    """, (since,), one=True)
    return {key: int(row[key] or 0) for key in ("total", "unknown", "critical_24h")}


def prune_syslog(settings=None):
    """Retention по времени и жёсткий предел строк; вызывается из общего maintenance."""
    settings = settings or get_settings()
    days = _setting_int(settings, "syslog_keep_days", 30, 1, 365)
    maximum = _setting_int(settings, "syslog_max_rows", 100000, 1000, 1000000)
    cutoff = (datetime.now() - timedelta(days=days)).strftime(TS_FMT)
    before = q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"]
    q("DELETE FROM syslog_messages WHERE received_at<?", (cutoff,))
    boundary = q("SELECT id FROM syslog_messages ORDER BY id DESC LIMIT 1 OFFSET ?",
                 (maximum,), one=True)
    if boundary:
        q("DELETE FROM syslog_messages WHERE id<=?", (boundary["id"],))
    after = q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"]
    return before - after


class _SocketRuntime:
    """Неблокирующие UDP/TCP sockets и RFC 6587 buffers в одном selector."""

    def __init__(self, bind, port, protocol):
        self.selector = selectors.DefaultSelector()
        self.udp_socket = None
        self.tcp_socket = None
        self.clients = {}
        self.protocol = protocol
        self.bind = bind
        self.port = port
        try:
            if protocol in ("udp", "both"):
                self.udp_socket = self._open(socket.SOCK_DGRAM)
                self.port = self.udp_socket.getsockname()[1]
                self.selector.register(self.udp_socket, selectors.EVENT_READ, ("udp", None))
            if protocol in ("tcp", "both"):
                self.tcp_socket = self._open(socket.SOCK_STREAM)
                self.tcp_socket.listen(64)
                self.port = self.tcp_socket.getsockname()[1]
                self.selector.register(self.tcp_socket, selectors.EVENT_READ, ("listener", None))
        except Exception:
            self.close()
            raise

    def _open(self, kind):
        family = socket.AF_INET6 if ":" in self.bind else socket.AF_INET
        sock = socket.socket(family, kind)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.bind, self.port))
            sock.setblocking(False)
            return sock
        except Exception:
            sock.close()
            raise

    def _close_client(self, sock):
        state = self.clients.pop(sock, None)
        if state is not None:
            try:
                self.selector.unregister(sock)
            except (KeyError, ValueError):
                pass
        sock.close()
        _stats_update(active_clients=len(self.clients))

    def _accept_clients(self):
        while True:
            try:
                client, address = self.tcp_socket.accept()
            except BlockingIOError:
                return
            if len(self.clients) >= SYSLOG_MAX_CLIENTS:
                client.close()
                _stats_update(dropped=SYSLOG_STATS["dropped"] + 1)
                continue
            client.setblocking(False)
            self.clients[client] = {"buffer": b"", "source": address[0]}
            self.selector.register(client, selectors.EVENT_READ, ("client", None))
            _stats_update(active_clients=len(self.clients))

    def _read_client(self, client, on_message):
        state = self.clients.get(client)
        if state is None:
            return
        try:
            while True:
                chunk = client.recv(65535)
                if not chunk:
                    self._close_client(client)
                    return
                state["buffer"] += chunk
                if len(state["buffer"]) > MAX_SYSLOG_FRAME * 2 + 32:
                    raise ValueError("превышен буфер Syslog TCP-клиента")
                frames, state["buffer"] = parse_tcp_frames(state["buffer"])
                for frame in frames:
                    on_message(frame, state["source"], "tcp")
                if len(chunk) < 65535:
                    return
        except BlockingIOError:
            return
        except (OSError, ValueError):
            self._close_client(client)
            _stats_update(parse_errors=SYSLOG_STATS["parse_errors"] + 1)

    def poll(self, on_message, timeout=0.25):
        events = self.selector.select(timeout)
        for key, _mask in events:
            kind = key.data[0]
            if kind == "udp":
                try:
                    data, address = self.udp_socket.recvfrom(MAX_SYSLOG_FRAME)
                except BlockingIOError:
                    continue
                on_message(data, address[0], "udp")
            elif kind == "listener":
                self._accept_clients()
            else:
                self._read_client(key.fileobj, on_message)
        return len(events)

    def close(self):
        for client in list(self.clients):
            self._close_client(client)
        for sock in (self.udp_socket, self.tcp_socket):
            if sock is not None:
                try:
                    self.selector.unregister(sock)
                except (KeyError, ValueError):
                    pass
                sock.close()
        self.udp_socket = self.tcp_socket = None
        self.selector.close()


class SyslogReceiver:
    """HA-aware lifecycle: primary-only bind, live reconfigure и bounded queue."""

    def __init__(self):
        self.runtime = None
        self.signature = None
        self.pending = []
        self.last_flush = time.monotonic()
        self.primary = False

    def _settings_signature(self, settings):
        protocol = settings.get("syslog_protocol", "udp")
        if protocol not in ("udp", "tcp", "both"):
            protocol = "udp"
        return (
            settings.get("syslog_bind", "0.0.0.0").strip() or "0.0.0.0",
            _setting_int(settings, "syslog_port", 1514, 0, 65535),
            protocol,
        )

    def reconcile(self, settings, primary):
        enabled = settings.get("syslog_enabled", "0") == "1" and primary
        signature = self._settings_signature(settings) if enabled else None
        if enabled and self.runtime is not None and signature == self.signature:
            return
        self.close(flush=self.primary and primary)
        self.primary = primary
        if not enabled:
            self.signature = None
            _stats_update(started="", active_clients=0, last_error="")
            return
        try:
            self.runtime = _SocketRuntime(*signature)
        except OSError as exc:
            self.runtime = None
            self.signature = None
            message = f"Syslog bind {signature[0]}:{signature[1]} ({signature[2]}): {exc}"
            _stats_update(started="", last_error=message)
            raise RuntimeError(message) from exc
        self.signature = signature
        _stats_update(
            started=now(), last_error="", bind=self.runtime.bind,
            port=self.runtime.port, protocol=self.runtime.protocol,
            active_clients=0,
        )

    def _accept(self, data, source, protocol):
        received_at = now()
        _stats_update(
            received=SYSLOG_STATS["received"] + 1,
            last_ts=received_at, last_src=source, last_protocol=protocol,
        )
        try:
            record = parse_syslog(data, source, protocol, received_at=received_at)
        except ValueError:
            _stats_update(parse_errors=SYSLOG_STATS["parse_errors"] + 1)
            return
        if len(self.pending) >= SYSLOG_QUEUE_MAX:
            _stats_update(dropped=SYSLOG_STATS["dropped"] + 1)
            return
        self.pending.append(record)

    def flush(self, drain=False):
        if not self.pending:
            return True
        while self.pending:
            batch = self.pending[:SYSLOG_BATCH_SIZE]
            try:
                # Отдельный batch commit; уведомления строго после фиксации.
                store_messages(batch)
            except Exception as exc:  # noqa: BLE001 — сохранить pending для следующей попытки
                _stats_update(last_error=f"Запись Syslog в SQLite: {exc}"[:500])
                return False
            del self.pending[:len(batch)]
            _stats_update(stored=SYSLOG_STATS["stored"] + len(batch), last_error="")
            dispatch_notifications(batch)
            self.last_flush = time.monotonic()
            if not drain:
                break
        return True

    def poll(self):
        if self.runtime is None:
            return 0
        events = self.runtime.poll(self._accept)
        if len(self.pending) >= SYSLOG_BATCH_SIZE or time.monotonic() - self.last_flush >= 0.25:
            self.flush()
        return events

    def close(self, flush=True):
        if flush and self.pending:
            self.flush(drain=True)
        elif self.pending:
            _stats_update(dropped=SYSLOG_STATS["dropped"] + len(self.pending))
            self.pending.clear()
        if self.runtime is not None:
            self.runtime.close()
            self.runtime = None
        self.signature = None
        _stats_update(started="", active_clients=0)


def syslog_loop():
    """Зарегистрированный runtime task; порт не открывается без enabled + primary."""
    receiver = SyslogReceiver()
    time.sleep(1)
    next_config = 0.0
    retry_after = 0.0
    last_heartbeat = 0.0
    while True:
        current = time.monotonic()
        if current - last_heartbeat >= 5:
            task_heartbeat("syslog", SYSLOG_STATS["last_error"])
            last_heartbeat = current
        if current >= next_config:
            settings = get_settings()
            primary = cluster_am_i_primary()
            receiver.primary = primary
            if current >= retry_after:
                try:
                    receiver.reconcile(settings, primary)
                    retry_after = 0.0
                except RuntimeError as exc:
                    task_heartbeat("syslog", str(exc))
                    retry_after = current + 5
            next_config = current + 1
        try:
            if receiver.runtime is not None:
                receiver.poll()
            else:
                time.sleep(0.25)
        except OSError as exc:
            _stats_update(last_error=f"Syslog socket: {exc}"[:500])
            task_heartbeat("syslog", SYSLOG_STATS["last_error"])
            receiver.close(flush=False)
            retry_after = time.monotonic() + 5
            time.sleep(0.25)
