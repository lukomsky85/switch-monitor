"""SNMP counter deltas, подтверждение серий и отсутствие повторных тревог."""
from switch_monitor import monitoring
from switch_monitor.db import q, set_setting


def _counter(in_oct=1_000_000, out_oct=2_000_000, in_err=100, out_err=100,
             in_disc=200, out_disc=200, in_packets=10_000, out_packets=20_000):
    return {
        "descr": "GigabitEthernet1/0/8", "label": "Uplink",
        "in_oct": in_oct, "out_oct": out_oct,
        "in_err": in_err, "out_err": out_err,
        "in_disc": in_disc, "out_disc": out_disc,
        "in_packets": in_packets, "out_packets": out_packets,
        "speed": 1_000_000_000,
    }


def _configure_cycles():
    set_setting("port_err_threshold", "10")
    set_setting("port_discard_threshold", "10")
    set_setting("port_alert_cycles", "2")
    set_setting("port_speed_alert", "99")


def test_optional_delta_and_discard_percentage_handle_missing_or_reset_values():
    assert monitoring._optional_counter_delta(120, 100) == 20
    assert monitoring._optional_counter_delta(90, 100) is None
    assert monitoring._optional_counter_delta(None, 100) is None
    assert monitoring._optional_counter_delta(100, None) is None
    assert monitoring._discard_pct(20, 980) == 2
    assert monitoring._discard_pct(0, 1000) is None
    assert monitoring._discard_pct(10, None) is None


def test_counter_reset_produces_zero_deltas_and_no_false_incident(
        switch_factory, monkeypatch):
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter()}, 3)

    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    monitoring.apply_port_counters(
        sw, {8: _counter(in_oct=10, out_oct=20, in_err=1, out_err=1,
                         in_disc=1, out_disc=1, in_packets=1, out_packets=1)}, 3)

    assert alerts == []
    hourly = q("SELECT * FROM port_hourly WHERE switch_id=? AND if_index=8", (sw["id"],), one=True)
    assert hourly["in_bps_sum"] == 0
    assert hourly["out_bps_sum"] == 0
    assert hourly["errors"] == 0
    assert hourly["discards"] == 0
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 0


def test_error_series_requires_two_cycles_and_notifies_only_once(
        switch_factory, monkeypatch):
    _configure_cycles()
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter()}, 3)

    for minute in (1, 2, 3):
        monkeypatch.setattr(
            monitoring, "now", lambda minute=minute: f"2026-01-01 10:0{minute}:00")
        monitoring.apply_port_counters(
            sw, {8: _counter(in_err=100 + 6 * minute, out_err=100 + 5 * minute)}, 3)

    assert len(alerts) == 1
    assert "Ошибки приёма/передачи" in alerts[0]
    assert "+11 за 60 с" in alerts[0]
    incident = q("SELECT * FROM port_incidents WHERE switch_id=?", (sw["id"],), one=True)
    assert incident["kind"] == "port_errors"
    assert incident["status"] == "active"
    assert incident["bad_cycles"] == 3
    assert incident["recurrence"] == 1

    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:04:00")
    monitoring.apply_port_counters(sw, {8: _counter()}, 3)
    incident = q("SELECT * FROM port_incidents WHERE id=?", (incident["id"],), one=True)
    assert incident["status"] == "resolved"
    assert incident["resolve_reason"] == "normal_cycle"
    assert any("завершён" in text for text in alerts[1:])


def test_discard_alert_has_direction_rate_percentage_and_no_error_wording(
        switch_factory, monkeypatch):
    _configure_cycles()
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter()}, 3)

    for minute in (1, 2):
        monkeypatch.setattr(
            monitoring, "now", lambda minute=minute: f"2026-01-01 10:0{minute}:00")
        monitoring.apply_port_counters(
            sw, {8: _counter(in_disc=200 + 20 * minute,
                             in_packets=10_000 + 980 * minute)}, 3)

    assert len(alerts) == 1
    assert "отбрасывает входящие кадры" in alerts[0]
    assert "in 2,00%" in alerts[0]
    assert "Отдельная тревога по ошибкам" in alerts[0]
    kinds = {r["kind"] for r in q("SELECT kind FROM port_incidents")}
    assert kinds == {"port_discards"}
