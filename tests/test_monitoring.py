"""SNMP counter deltas, подтверждение серий и отсутствие повторных тревог."""
from datetime import datetime

import pytest

from switch_monitor import monitoring
from switch_monitor.analytics import port_series
from switch_monitor.db import q, set_setting
from switch_monitor.snmp import counter_delta, traffic_rates


def _counter(in_oct=1_000_000, out_oct=2_000_000, in_err=100, out_err=100,
             in_disc=200, out_disc=200, in_packets=10_000, out_packets=20_000,
             bits=64):
    return {
        "descr": "GigabitEthernet1/0/8", "label": "Uplink",
        "in_oct": in_oct, "out_oct": out_oct,
        "in_oct_bits": bits, "out_oct_bits": bits,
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


def test_counter_math_handles_wrap_reset_source_change_and_impossible_speed():
    assert counter_delta(20, 2**32 - 10, 32, 32) == 30
    assert counter_delta(10, 100, 64, 64) is None
    assert counter_delta(5_000_000_000, 100, 64, 32) is None
    wrapped = traffic_rates(20, 2**32 - 10, 20, 2**32 - 10, 60,
                            100_000_000, 32, 32, 32, 32)
    assert wrapped == pytest.approx((4.0, 4.0))
    impossible = traffic_rates(10**13, 0, 0, 0, 60,
                               1_000_000_000, 64, 64, 64, 64)
    assert impossible is None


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


def test_hc_transition_discards_old_baseline_then_recovers_real_rate(
        client, auth_headers, switch_factory, monkeypatch):
    _configure_cycles()
    set_setting("port_counters", "1")
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter(bits=32)}, 3)

    # Первый HC после обновления содержит накопление за много дней: это не дельта за минуту.
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    monitoring.apply_port_counters(
        sw, {8: _counter(in_oct=9_000_000_000_000, out_oct=8_000_000_000_000, bits=64)}, 3)
    assert alerts == []
    hourly = q("SELECT * FROM port_hourly WHERE switch_id=? AND if_index=8", (sw["id"],), one=True)
    assert hourly["in_bps_max"] == hourly["out_bps_max"] == 0
    stored = q("SELECT * FROM port_counters WHERE switch_id=? AND if_index=8 "
               "ORDER BY ts DESC LIMIT 1", (sw["id"],), one=True)
    assert stored["in_octets_bits"] == stored["out_octets_bits"] == 64
    response = client.get(f"/ports/{sw['id']}/counters", headers=auth_headers)
    assert response.status_code == 200
    assert response.get_json()["ports"]["8"]["in_bps"] == 0

    # Следующий HC-HC интервал снова даёт настоящую скорость, а не пропускает метрики навсегда.
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:02:00")
    monitoring.apply_port_counters(sw, {8: _counter(
        in_oct=9_003_750_000_000, out_oct=8_001_875_000_000, bits=64)}, 3)
    assert alerts == []
    series = port_series(sw["id"], 8, "24h", end=datetime(2026, 1, 1, 10, 3))
    assert series["summary"]["peak_in_bps"] == pytest.approx(500_000_000)
    assert series["summary"]["peak_out_bps"] == pytest.approx(250_000_000)
    response = client.get(f"/ports/{sw['id']}/counters", headers=auth_headers)
    assert response.get_json()["ports"]["8"]["in_bps"] == pytest.approx(500_000_000)


def test_impossible_same_width_spike_never_creates_speed_alert_or_graph_peak(
        switch_factory, monkeypatch):
    _configure_cycles()
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter(in_oct=0, out_oct=0)}, 3)
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    monitoring.apply_port_counters(
        sw, {8: _counter(in_oct=7_290_000_000_000, out_oct=0)}, 3)

    assert alerts == []
    series = port_series(sw["id"], 8, "24h", end=datetime(2026, 1, 1, 10, 2))
    assert series["summary"]["peak_in_bps"] == 0
    assert q("SELECT in_bps_max FROM port_hourly", one=True)["in_bps_max"] == 0


def test_real_full_link_rate_still_generates_speed_alert(switch_factory, monkeypatch):
    _configure_cycles()
    set_setting("port_speed_alert", "90")
    sw = switch_factory()
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:00:00")
    monitoring.apply_port_counters(sw, {8: _counter(in_oct=0, out_oct=0)}, 3)
    monkeypatch.setattr(monitoring, "now", lambda: "2026-01-01 10:01:00")
    monitoring.apply_port_counters(
        sw, {8: _counter(in_oct=7_500_000_000, out_oct=0)}, 3)

    assert len(alerts) == 1
    assert "Высокая загрузка порта" in alerts[0]
    assert "1.0 Гбит/с" in alerts[0]
    assert "(100% от 1000 Мбит/с)" in alerts[0]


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
