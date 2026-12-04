"""Syslog: parser, UDP/TCP, batch SQLite, mapping, HA, RBAC и retention."""
import socket
import sqlite3
import time

import pytest

from switch_monitor import syslog as service
from switch_monitor.db import get_settings, q
from switch_monitor.users import create_user


RFC3164 = b"<34>Oct 11 22:14:15 core-sw su[42]: link down"
RFC5424 = (b"<165>1 2026-12-04T10:00:00.123Z edge-sw app 42 ID47 "
           b"[exampleSDID@32473 iut=\"3\" eventSource=\"Network\"] Interface 8 is up")


def _settings(**overrides):
    values = dict(get_settings())
    values.update({key: str(value) for key, value in overrides.items()})
    return values


def test_rfc3164_normalizes_pri_timestamp_hostname_tag_pid_and_message():
    record = service.parse_syslog(RFC3164, "192.0.2.10", received_at="2026-12-04 12:00:00")
    assert record["format"] == "rfc3164"
    assert record["facility"] == 4
    assert record["severity"] == 2
    assert record["device_ts"] == "Oct 11 22:14:15"
    assert record["hostname"] == "core-sw"
    assert record["app_name"] == "su"
    assert record["procid"] == "42"
    assert record["message"] == "link down"
    assert record["received_at"] == "2026-12-04 12:00:00"


def test_rfc5424_normalizes_structured_data_nilvalues_and_utf8_bom():
    record = service.parse_syslog(RFC5424, "192.0.2.11", "tcp")
    assert record["format"] == "rfc5424"
    assert record["facility"] == 20 and record["severity"] == 5
    assert record["hostname"] == "edge-sw"
    assert record["app_name"] == "app" and record["procid"] == "42"
    assert record["msgid"] == "ID47"
    assert record["structured_data"].startswith("[exampleSDID@32473")
    assert record["message"] == "Interface 8 is up"

    nil = service.parse_syslog(
        b"<11>1 - - - - - - \xef\xbb\xbfFailure \xd0\xbf\xd0\xbe\xd1\x80\xd1\x82\xd0\xb0",
        "192.0.2.12")
    assert nil["severity"] == 3
    assert nil["hostname"] == nil["app_name"] == nil["msgid"] == ""
    assert nil["structured_data"] == ""
    assert nil["message"] == "Failure порта"

    multiple = service.parse_syslog(
        b"<11>1 2026-12-04T10:00:00Z host app 1 ID [a x=\"1\"][b y=\"2\"] message",
        "192.0.2.12")
    assert multiple["structured_data"] == '[a x="1"][b y="2"]'
    assert multiple["message"] == "message"


@pytest.mark.parametrize("payload", [
    b"no priority", b"<999>Oct 11 22:14:15 host app: bad", b"<12>broken",
    b"<12>1 2026-12-04T10:00:00Z host app 1 ID [broken message",
])
def test_malformed_syslog_is_rejected(payload):
    with pytest.raises(ValueError):
        service.parse_syslog(payload, "192.0.2.20")


def test_oversized_message_is_truncated_and_controls_are_neutralized():
    payload = b"<13>Oct 11 22:14:15 host app: " + b"A" * 5000
    record = service.parse_syslog(payload, "192.0.2.21")
    assert len(record["message"]) == service.MAX_SYSLOG_MESSAGE
    assert record["truncated"] == 1
    assert len(record["raw"]) <= service.MAX_SYSLOG_RAW
    with pytest.raises(ValueError):
        service.parse_syslog(b"<13>" + b"A" * 65536, "192.0.2.21")
    control = service.parse_syslog(b"<13>Oct 11 22:14:15 host app: bad\x00text", "192.0.2.21")
    assert "\x00" not in control["message"]


def test_rfc6587_octet_counting_newline_and_partial_frames():
    first = b"<13>Oct 11 22:14:15 host app: one"
    second = b"<13>Oct 11 22:14:15 host app: two"
    stream = str(len(first)).encode() + b" " + first + second + b"\r\n"
    frames, rest = service.parse_tcp_frames(stream)
    assert frames == [first, second] and rest == b""
    frames, rest = service.parse_tcp_frames(stream[:-3])
    assert frames == [first] and rest == second[:-1]
    frames, rest = service.parse_tcp_frames(b"9999 " + first)
    assert frames == [] and rest
    with pytest.raises(ValueError):
        service.parse_tcp_frames(b"99999999 " + first)


def test_batch_mapping_prefers_source_ip_and_keeps_unknown_sources(switch_factory):
    by_ip = switch_factory(name="IP match", ip="192.0.2.30")
    by_name = switch_factory(name="core-sw", ip="192.0.2.31")
    source_match = service.parse_syslog(RFC3164, by_ip["ip"])
    hostname_match = service.parse_syslog(RFC3164, "198.51.100.8")
    unknown = service.parse_syslog(RFC5424, "198.51.100.99")
    service.ingest_messages([source_match, hostname_match, unknown], settings=_settings())
    rows = q("SELECT * FROM syslog_messages ORDER BY id")
    assert rows[0]["switch_id"] == by_ip["id"]       # source IP важнее hostname core-sw
    assert rows[1]["switch_id"] == by_name["id"]
    assert rows[2]["switch_id"] is None
    assert rows[2]["source_ip"] == "198.51.100.99"


def test_query_filters_unknown_device_severity_protocol_text_and_pagination(switch_factory):
    sw = switch_factory(name="Filtered switch", ip="192.0.2.40")
    known = service.parse_syslog(RFC3164, sw["ip"])
    known["message"] = "needle known"
    unknown = service.parse_syslog(RFC5424, "198.51.100.40", "tcp")
    service.store_messages([known, unknown])
    filters = service.normalize_filters({"period": "all", "q": "needle"})
    rows, total, has_next = service.query_messages(filters)
    assert total == 1 and rows[0]["switch_name"] == sw["name"] and not has_next
    filters = service.normalize_filters({"period": "all", "switch_id": "unknown", "protocol": "tcp"})
    rows, total, _ = service.query_messages(filters)
    assert total == 1 and rows[0]["id"]
    filters = service.normalize_filters({"period": "all", "severity": "5", "page": "1"})
    rows, total, has_next = service.query_messages(filters, per_page=1)
    assert total == 1 and rows[0]["severity"] == 5 and not has_next
    invalid = service.normalize_filters({"severity": "bad", "protocol": "bad", "period": "bad"})
    assert invalid["severity"] == invalid["protocol"] == ""
    assert invalid["period"] == "24h"


def test_first_notification_is_not_suppressed_below_dedup_window(
        switch_factory, monkeypatch):
    """monotonic() может быть меньше 300 сразу после загрузки хоста."""
    sw = switch_factory(name="Early boot", ip="192.0.2.49")
    record = service.parse_syslog(
        b"<11>Oct 11 22:14:15 host daemon: early boot failure", sw["ip"])
    sent = []
    monkeypatch.setattr(service.time, "monotonic", lambda: 100.0)

    assert service.ingest_messages(
        [record], _settings(syslog_notify=1, syslog_notify_level=4),
        sent.append) == 1
    assert len(sent) == 1
    assert "early boot failure" in sent[0]


def test_notifications_follow_threshold_known_only_dedup_and_rate_limit(switch_factory):
    sw = switch_factory(name="Notify switch", ip="192.0.2.50")
    first = service.parse_syslog(b"<11>Oct 11 22:14:15 host daemon: link failure", sw["ip"])
    duplicate = service.parse_syslog(b"<11>Oct 11 22:14:15 host daemon: link failure", sw["ip"])
    distinct = service.parse_syslog(b"<12>Oct 11 22:14:15 host daemon: second warning", sw["ip"])
    unknown = service.parse_syslog(b"<8>Oct 11 22:14:15 host daemon: unknown emergency", "198.51.100.50")
    sent = []
    settings = _settings(
        syslog_notify=1, syslog_notify_level=4, syslog_notify_unknown=0,
        syslog_notify_per_min=1)
    service.ingest_messages([first, duplicate, distinct, unknown], settings, sent.append)
    assert len(sent) == 1
    assert "Syslog Error" in sent[0] and "Notify switch" in sent[0]
    assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 4
    assert service.SYSLOG_STATS["notifications_suppressed"] == 3


def test_notification_is_not_dispatched_when_batch_commit_fails(monkeypatch):
    record = service.parse_syslog(RFC3164, "192.0.2.60")
    called = []

    def fail_store(_records):
        raise sqlite3.OperationalError("injected write failure")

    monkeypatch.setattr(service, "store_messages", fail_store)
    monkeypatch.setattr(service, "dispatch_notifications", lambda *args, **kwargs: called.append(True))
    with pytest.raises(sqlite3.OperationalError):
        service.ingest_messages([record], _settings(syslog_notify=1))
    assert called == []


def test_outbox_failure_does_not_lose_committed_syslog_or_stop_ingest(switch_factory):
    sw = switch_factory(name="Outbox failure", ip="192.0.2.55")
    record = service.parse_syslog(b"<11>Oct 11 22:14:15 host daemon: link failure", sw["ip"])

    def fail_notify(_text):
        raise sqlite3.OperationalError("injected outbox failure")

    assert service.ingest_messages(
        [record], _settings(syslog_notify=1, syslog_notify_level=4), fail_notify) == 1
    assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 1
    assert "injected outbox failure" in service.SYSLOG_STATS["last_error"]


def test_batch_store_uses_one_transaction_and_one_executemany(monkeypatch):
    records = [service.parse_syslog(RFC3164, f"198.51.100.{i % 250 + 1}") for i in range(500)]
    monkeypatch.setattr(service, "resolve_devices", lambda rows: rows)
    events = []
    original = sqlite3.connect

    class TracedConnection:
        def __init__(self, connection):
            self.connection = connection

        def execute(self, sql, *args):
            events.append(("execute", sql))
            return self.connection.execute(sql, *args)

        def executemany(self, sql, values):
            events.append(("executemany", sql))
            return self.connection.executemany(sql, values)

        def __getattr__(self, name):
            return getattr(self.connection, name)

    def connect(*args, **kwargs):
        return TracedConnection(original(*args, **kwargs))

    monkeypatch.setattr(service.sqlite3, "connect", connect)
    assert service.store_messages(records) == 500
    assert sum(sql == "BEGIN IMMEDIATE" for _kind, sql in events) == 1
    inserts = [sql for kind, sql in events if kind == "executemany" and "INSERT INTO syslog_messages" in sql]
    assert len(inserts) == 1


def test_invalid_record_rolls_back_entire_syslog_batch():
    valid = service.parse_syslog(RFC3164, "192.0.2.61")
    invalid = dict(valid)
    invalid["severity"] = 8
    with pytest.raises(sqlite3.IntegrityError):
        service.store_messages([valid, invalid])
    assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 0


def test_receiver_is_disabled_by_default_and_primary_only_ha_closes_socket():
    receiver = service.SyslogReceiver()
    try:
        receiver.reconcile(get_settings(), primary=True)
        assert receiver.runtime is None
        enabled = _settings(
            syslog_enabled=1, syslog_bind="127.0.0.1", syslog_port=0, syslog_protocol="udp")
        receiver.reconcile(enabled, primary=True)
        port = receiver.runtime.port
        assert port > 0 and service.SYSLOG_STATS["started"]
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.sendto(RFC3164, ("127.0.0.1", port))
        sender.close()
        deadline = time.monotonic() + 2
        while not receiver.pending and time.monotonic() < deadline:
            receiver.poll()
        assert len(receiver.pending) == 1
        assert receiver.flush(drain=True)
        assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 1

        receiver.reconcile(enabled, primary=False)
        assert receiver.runtime is None and receiver.signature is None
        assert service.SYSLOG_STATS["started"] == ""
        receiver.reconcile(enabled, primary=False)
        assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 1
    finally:
        receiver.close(flush=False)


def test_real_tcp_receiver_accepts_rfc6587_octet_and_newline_frames():
    receiver = service.SyslogReceiver()
    try:
        settings = _settings(
            syslog_enabled=1, syslog_bind="127.0.0.1", syslog_port=0, syslog_protocol="tcp")
        receiver.reconcile(settings, primary=True)
        first = RFC3164
        second = RFC5424
        stream = str(len(first)).encode() + b" " + first + second + b"\n"
        client = socket.create_connection(("127.0.0.1", receiver.runtime.port), timeout=2)
        client.sendall(stream[:11])
        time.sleep(0.02)
        client.sendall(stream[11:])
        client.close()
        deadline = time.monotonic() + 2
        while len(receiver.pending) < 2 and time.monotonic() < deadline:
            receiver.poll()
        assert len(receiver.pending) == 2
        assert receiver.flush(drain=True)
        rows = q("SELECT protocol,format FROM syslog_messages ORDER BY id")
        assert [(r["protocol"], r["format"]) for r in rows] == [
            ("tcp", "rfc3164"), ("tcp", "rfc5424")]
    finally:
        receiver.close(flush=False)


def test_bounded_pending_queue_drops_new_input_instead_of_growing(monkeypatch):
    monkeypatch.setattr(service, "SYSLOG_QUEUE_MAX", 2)
    receiver = service.SyslogReceiver()
    for index in range(3):
        receiver._accept(RFC3164, f"192.0.2.{70 + index}", "udp")
    assert len(receiver.pending) == 2
    assert service.SYSLOG_STATS["dropped"] == 1
    assert service.SYSLOG_STATS["received"] == 3


def test_retention_applies_age_and_maximum_row_limit():
    old = service.parse_syslog(RFC3164, "192.0.2.80", received_at="2000-01-01 00:00:00")
    current = [service.parse_syslog(RFC3164, "192.0.2.80") for _ in range(1004)]
    service.store_messages([old] + current)
    deleted = service.prune_syslog(_settings(syslog_keep_days=30, syslog_max_rows=1000))
    assert deleted == 5
    assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 1000
    assert q("SELECT COUNT(*) n FROM syslog_messages WHERE received_at='2000-01-01 00:00:00'", one=True)["n"] == 0


def test_syslog_page_status_rbac_no_store_escaping_and_clear(client, auth_headers):
    create_user("syslog-viewer", "viewer-password", "viewer")
    record = service.parse_syslog(RFC3164, "192.0.2.90")
    record["message"] = "<script>alert('syslog')</script>"
    service.store_messages([record])
    response = client.get("/syslog?period=all", headers=auth_headers)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert b"<script>alert('syslog')</script>" not in response.data
    assert b"&lt;script&gt;" in response.data
    status = client.get("/api/syslog/status", headers=auth_headers)
    assert status.status_code == 200 and status.headers["Cache-Control"] == "no-store"
    assert status.get_json()["syslog"]["state"] == "disabled"

    import base64
    viewer = {"Authorization": "Basic " + base64.b64encode(
        b"syslog-viewer:viewer-password").decode()}
    assert client.get("/syslog", headers=viewer).status_code == 200
    assert client.post("/syslog/clear", headers=viewer).status_code == 403
    cleared = client.post("/syslog/clear", headers=auth_headers)
    assert cleared.status_code == 302
    assert q("SELECT COUNT(*) n FROM syslog_messages", one=True)["n"] == 0
    assert q("SELECT 1 FROM audit_log WHERE action='syslog.clear'", one=True)


def test_settings_validate_bind_and_save_syslog_rules(client, auth_headers):
    invalid = client.post("/settings", headers=auth_headers, data={"syslog_bind": "not an ip"})
    assert invalid.status_code == 302
    assert get_settings()["syslog_enabled"] == "0"
    response = client.post("/settings", headers=auth_headers, data={
        "syslog_enabled": "1", "syslog_bind": "127.0.0.1", "syslog_port": "15140",
        "syslog_protocol": "both", "syslog_keep_days": "14", "syslog_max_rows": "50000",
        "syslog_notify": "1", "syslog_notify_level": "3",
        "syslog_notify_unknown": "1", "syslog_notify_per_min": "7",
    })
    assert response.status_code == 302
    settings = get_settings()
    assert settings["syslog_enabled"] == "1" and settings["syslog_protocol"] == "both"
    assert settings["syslog_port"] == "15140" and settings["syslog_keep_days"] == "14"
    assert settings["syslog_notify_level"] == "3" and settings["syslog_notify_per_min"] == "7"
