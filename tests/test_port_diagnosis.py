"""Диагностика причины ошибок и discards на порту: сценарии, контекст, точечный SNMP, фоновые потери."""
from datetime import datetime

import pytest

from switch_monitor import monitoring
from switch_monitor.db import q, set_setting
from switch_monitor.monitoring import _diag_delta, fetch_port_diag as real_fetch_port_diag
from switch_monitor.network import switch_title
from switch_monitor.port_diagnosis import (build_alert, classify_discards, classify_errors, discard_pct,
                                           is_background, steadiness)
from switch_monitor.snmp import SnmpError

G = 1_000_000_000


def ctx(**kw):
    """Базовый контекст: 52 с, 1 Гбит/с, вход 8%, потери 78 кадров при 0,02% — сценарий из реальной тревоги."""
    base = dict(dt=52, d_in_err=0, d_out_err=0, d_in_disc=78, d_out_disc=0, d_in_packets=389_922,
                d_out_packets=100_000, in_load=8, out_load=3, speed=G, max_speed=G, steady=None, burst=False,
                recurrence=0, affected_ports=1, up_ports=24)
    base.update(kw)
    return base


# ---- чистая логика: дискарды --------------------------------------------------------------------------------

def test_background_discards_from_the_real_alert_are_not_called_congestion():
    verdict = classify_discards(ctx())
    assert verdict["code"] == "background" and verdict["severity"] == "info"
    assert "перегрузку" in verdict["excluded"] and "физические ошибки" in verdict["excluded"]
    text = build_alert("discards", "port3", 3, "uk1 - каб 210 (192.168.10.9)", ctx(), 2)
    assert text.startswith("ℹ️ Коммутатор отбрасывает входящие кадры на порту port3 (#3)")
    assert "+78 за 52 с (in=+78; 1,5 кадров/с, in 0,02%)" in text
    assert "Отдельная тревога по ошибкам приёма/передачи не подтверждена." in text
    assert "Загрузка порта до 8%." in text and "Число проблемных циклов подряд: 2." in text
    assert "скорее всего безвредно" in text
    assert "перегрузка, заполнение буферов" not in text          # прежний общий список причин убран


@pytest.mark.parametrize("changes, code", [
    (dict(d_in_disc=1500, d_in_packets=300_000), "ingress_filtering"),                  # 0,5%, ~29 кадров/с: уже не фон, ещё не «тяжёлый» случай
    (dict(d_in_disc=6000, d_in_packets=1_000_000), "ingress_heavy"),                    # ~115 кадров/с
    (dict(d_in_disc=100, d_in_packets=100_000), "ingress_filtering"),                   # 1,9 кадра/с, но 0,1% > 0,05%: решает только доля
    (dict(d_in_disc=100, d_in_packets=1_000_000), "background"),                        # 0,01% и 1,9 кадра/с — фон
    (dict(d_in_disc=100, d_in_packets=1_000_000, in_load=30), "ingress_filtering"),     # тот же фон, но загрузка выше 20% — решает загрузка
    (dict(d_in_disc=78, d_in_packets=2_000), "ingress_heavy"),                          # доля 3,8%
    (dict(d_in_disc=78, d_in_packets=None), "ingress_filtering"),                       # доли нет — не называем фоном
    (dict(in_load=85), "ingress_congestion"),
    (dict(d_in_disc=0, d_out_disc=400, out_load=90), "egress_congestion"),
    (dict(d_in_disc=0, d_out_disc=400, out_load=5), "egress_microburst"),
    (dict(d_in_disc=0, d_out_disc=400, out_load=None), "egress_unknown"),
    (dict(d_in_disc=0, d_out_disc=400, out_load=5, speed=100_000_000), "egress_slow_link"),
    (dict(dt=55, d_in_disc=16, d_in_packets=6_138, in_load=0.0), "background"),         # реальная тревога: 0,3 кадра/с, 0,26% на пустом порту
    (dict(dt=55, d_in_disc=16, d_in_packets=6_138, in_load=0.0, recurrence=4), "background_recurring"),
    (dict(dt=55, d_in_disc=55, d_in_packets=20_000, in_load=0.0), "ingress_filtering"),     # ровно 1 кадр/с и 0,27% — уже не «почти пустой» порт
    (dict(dt=55, d_in_disc=55, d_in_packets=1_000_000, in_load=0.0), "background"),         # те же 1 кадр/с, но доля 0,0055%: фон по первому признаку
    (dict(dt=55, d_in_disc=16, d_in_packets=20, in_load=0.0), "ingress_heavy"),           # 44% при крошечном трафике — не фон
    (dict(affected_ports=6), "systemic"),                                               # 6 из 24 = 25%
    (dict(affected_ports=5), "background"),                                             # меньше четверти портов
    (dict(affected_ports=3, up_ports=8), "systemic"),                                   # 3 из 8
    (dict(affected_ports=2, up_ports=3), "background"),                                 # меньше трёх портов — не «массовые»
])
def test_discard_scenarios(changes, code):
    assert classify_discards(ctx(**changes))["code"] == code


def test_heavy_ingress_tells_filtering_from_rate_limit_by_pattern():
    base = dict(d_in_disc=900, d_in_packets=20_000)
    assert "Storm Control" in classify_discards(ctx(burst=True, **base))["title"]
    steady = classify_discards(ctx(steady=True, **base))
    assert "ACL" in steady["title"] and "ровным потоком" in " ".join(steady["evidence"])


def test_deep_counters_identify_storm_unknown_protocol_and_rule_out_storm():
    storm = classify_discards(ctx(
        d_in_disc=500, d_in_packets=300_000, deep={"dt": 60, "d_mcast": 50_000, "d_bcast": 130_000}))
    assert storm["code"] == "storm" and storm["severity"] == "critical" and storm["confidence"] == "высокая"
    unknown = classify_discards(ctx(d_in_disc=500, d_in_packets=300_000,
                                    deep={"dt": 60, "d_mcast": 10, "d_bcast": 20, "d_unknown": 450}))
    assert unknown["code"] == "unknown_proto" and unknown["confidence"] == "высокая"
    assert "ifInUnknownProtos вырос на 450" in unknown["evidence"][0]
    calm = classify_discards(ctx(deep={"dt": 60, "d_mcast": 10, "d_bcast": 20}))
    assert calm["code"] == "background" and "broadcast-шторм" in calm["excluded"]


def test_deep_counters_without_support_do_not_invent_zero_percent():
    verdict = classify_discards(ctx(deep={"dt": 60, "d_mcast": None, "d_bcast": None, "d_unknown": None}))
    assert not any("broadcast" in e for e in verdict["evidence"]) and "broadcast-шторм" not in verdict["excluded"]


def test_context_enriches_the_verdict():
    text = build_alert("discards", "port3", 3, "sw", ctx(
        d_in_disc=900, d_in_packets=20_000, port_label="каб 210", recurrence=3, neighbor="CORE",
        clients=["ПК-210 192.168.10.45 [aa:bb:cc:00:00:01]"], clients_total=4), 2)
    assert "port3 (#3) «каб 210» свича sw" in text
    assert "повторяется: уже 3 эпизода за 7 дней" in text
    assert "Порт ведёт к «CORE»: сверьте allowed VLAN" in text
    assert "👥 На порту: ПК-210 192.168.10.45 [aa:bb:cc:00:00:01] и ещё 3" in text
    assert classify_discards(ctx(d_in_disc=900, d_in_packets=20_000, is_uplink=True))["checks"][0].startswith(
        "Порт назначен аплинком/транком")
    assert len(text) < 1800


def test_recurring_background_stays_informational_and_points_to_a_source():
    verdict = classify_discards(ctx(recurrence=3))
    assert verdict["code"] == "background_recurring" and verdict["severity"] == "info"
    assert "один и тот же источник" in verdict["checks"][0] and "Не уведомлять" in verdict["checks"][2]
    assert classify_discards(ctx(recurrence=2))["code"] == "background"      # порог повторяемости — три эпизода


def test_idle_port_alert_from_the_field_reads_sensibly():
    c = ctx(dt=55, d_in_disc=16, d_in_packets=6_138, in_load=0.0, out_load=0.0, recurrence=4)
    text = build_alert("discards", "port4", 4, switch_title("192.168.10.38", "192.168.10.38"), c, 2)
    assert text.startswith("ℹ️ Коммутатор отбрасывает входящие кадры на порту port4 (#4) свича 192.168.10.38: +16 за 55 с")
    assert "(192.168.10.38)" not in text and "загрузка входа менее 1%" in text
    assert "регулярные фоновые отбрасывания" in text and "фильтрация входящих кадров: VLAN" not in text


def test_switch_title_does_not_repeat_an_address_used_as_name():
    assert switch_title("192.168.10.38", "192.168.10.38") == "192.168.10.38"
    assert switch_title("SW-A", "192.168.10.38") == "SW-A (192.168.10.38)"
    assert switch_title("sw.example", "SW.EXAMPLE") == "SW.EXAMPLE"
    assert switch_title("", "10.0.0.1") == "10.0.0.1"


# ---- чистая логика: ошибки -----------------------------------------------------------------------------------

@pytest.mark.parametrize("changes, code", [
    (dict(d_in_err=50, d_out_err=0), "rx_errors"),
    (dict(d_in_err=0, d_out_err=50), "tx_errors"),
    (dict(d_in_err=30, d_out_err=30), "link_errors"),
    (dict(d_in_err=50, speed=100_000_000), "link_degraded"),
])
def test_error_scenarios(changes, code):
    assert classify_errors(ctx(d_in_disc=0, **changes))["code"] == code


def test_error_alert_keeps_contract_phrases_and_mixed_prefix():
    errors = build_alert("errors", "Gi1/0/8", 8, "sw", ctx(d_in_err=6, d_out_err=5, d_in_disc=0, dt=60), 3)
    assert "Ошибки приёма/передачи на порту Gi1/0/8 (#8) свича sw: +11 за 60 с" in errors
    mixed = build_alert("mixed", "Gi1/0/8", 8, "sw", ctx(d_in_err=40, d_in_disc=20), 2)
    assert mixed.startswith("⚠️ Ошибки и отброшенные кадры на порту") and "вторичны" in mixed


# ---- вспомогательные функции ---------------------------------------------------------------------------------

def test_steadiness_helper():
    assert steadiness([1.5, 1.4, 1.6, 1.5]) == (True, False)
    assert steadiness([0, 0, 40, 0]) == (False, True)
    assert steadiness([5, 0, 6, 0]) == (False, False)
    assert steadiness([1.0, 2.0]) == (None, False)


def test_is_background_boundaries():
    assert is_background(ctx())
    assert not is_background(ctx(d_in_packets=None))                       # без процента фоном не считаем
    assert not is_background(ctx(d_out_disc=1))
    assert not is_background(ctx(d_in_err=1))
    assert not is_background(ctx(in_load=20.0))
    assert not is_background(ctx(d_in_disc=300, d_in_packets=10_000_000))   # >= 5 кадров/с
    idle = dict(dt=55, d_in_disc=16, d_in_packets=6_138, in_load=0.0)
    assert is_background(ctx(**idle))                                        # реже 1 кадра/с, 0,26% < 1%
    assert not is_background(ctx(**dict(idle, d_in_disc=55, d_in_packets=20_000)))      # ровно 1 кадр/с и 0,27%: оба признака не выполнены
    assert is_background(ctx(**dict(idle, d_in_disc=55, d_in_packets=1_000_000)))       # 1 кадр/с, но доля 0,0055%: первый признак
    assert is_background(ctx(**dict(idle, d_in_packets=1_000_000)))          # 0,0016% и 0,3 кадра/с
    assert not is_background(ctx(**dict(idle, d_in_packets=1_500)))          # 1,05% — уже не шум даже на пустом порту
    assert discard_pct(0, 100) is None and discard_pct(10, None) is None


# ---- точечный опрос: fetch_port_diag и дельты ------------------------------------------------------------------

class Row(dict):
    def __getitem__(self, key):
        return self.get(key)


def test_fetch_port_diag_v2c_prefers_hc_and_skips_what_is_missing(monkeypatch):
    asked = []

    def fake(sw, oids, **kw):
        asked.append((list(oids), kw))
        return [("1.3.6.1.2.1.31.1.1.1.8.8", 7_000_000_000), ("1.3.6.1.2.1.31.1.1.1.3.8", 55),
                ("1.3.6.1.2.1.2.2.1.15.8", 12)]

    monkeypatch.setattr(monitoring, "snmp_request_for", fake)
    sw = Row(check_type="snmp", snmp_version=1)
    assert real_fetch_port_diag(sw, [8]) == {8: {"in_mcast": 7_000_000_000, "in_bcast": 55, "in_unknown": 12}}
    oids, kw = asked[0]
    assert "1.3.6.1.2.1.31.1.1.1.8.8" in oids and kw == {"timeout": 1.0, "retries": 0}


def test_fetch_port_diag_v1_does_not_request_hc_counters(monkeypatch):
    asked = []
    monkeypatch.setattr(monitoring, "snmp_request_for", lambda sw, oids, **kw: asked.append(list(oids)) or [])
    assert real_fetch_port_diag(Row(check_type="snmp", snmp_version=0), [3]) == {}
    assert not any(".31.1.1.1.8." in o or ".31.1.1.1.9." in o for o in asked[0]) and len(asked[0]) == 3


@pytest.mark.parametrize("sw, ports", [(Row(check_type="ping", snmp_version=1), [8]),
                                       (Row(check_type="snmp", snmp_version=1), [])])
def test_fetch_port_diag_is_noop_when_not_applicable(monkeypatch, sw, ports):
    monkeypatch.setattr(monitoring, "snmp_request_for", lambda *a, **k: pytest.fail("SNMP не должен вызываться"))
    assert real_fetch_port_diag(sw, ports) == {}


@pytest.mark.parametrize("error", [SnmpError("timeout"), OSError("net"), ValueError("bad")])
def test_fetch_port_diag_never_raises(monkeypatch, error):
    def boom(*a, **k):
        raise error
    monkeypatch.setattr(monitoring, "snmp_request_for", boom)
    assert real_fetch_port_diag(Row(check_type="snmp", snmp_version=1), [8]) == {}


def test_diag_delta_rules():
    prev = Row(ts="2026-01-01 10:00:00", in_mcast=100, in_bcast=10, in_unknown=5)
    cur = {"in_mcast": 160, "in_bcast": 30, "in_unknown": 3}                      # unknown сброшен
    assert _diag_delta(prev, cur, "2026-01-01 10:01:00") == {"dt": 60, "d_mcast": 60, "d_bcast": 20, "d_unknown": None}
    assert _diag_delta(None, cur, "2026-01-01 10:01:00") is None
    assert _diag_delta(prev, cur, "2026-01-01 10:30:00") is None                  # выборка слишком старая
    assert _diag_delta(prev, {"in_mcast": 1, "in_bcast": 1, "in_unknown": 1}, "2026-01-01 10:01:00") is None


# ---- сквозные сценарии через apply_port_counters ----------------------------------------------------------------

def counter(in_oct=0, in_err=0, out_err=0, in_disc=0, out_disc=0, in_packets=0, speed=G, descr="port3"):
    return {"descr": descr, "in_oct": in_oct, "out_oct": 0, "in_oct_bits": 64, "out_oct_bits": 64,
            "in_err": in_err, "out_err": out_err, "in_disc": in_disc, "out_disc": out_disc,
            "in_packets": in_packets, "out_packets": 100_000, "speed": speed}


def settings(**extra):
    set_setting("port_err_threshold", "10")
    set_setting("port_discard_threshold", "10")
    set_setting("port_alert_cycles", "2")
    set_setting("port_speed_alert", "99")
    for key, value in extra.items():
        set_setting(key, value)


def play(sw, monkeypatch, timeline, ports=None):
    """timeline: [(время, {ifIndex: counter})]; возвращает тексты отправленных уведомлений."""
    alerts = []
    monkeypatch.setattr(monitoring, "notify", lambda text, send=True: alerts.append(text))
    for moment, counters in timeline:
        monkeypatch.setattr(monitoring, "now", lambda moment=moment: moment)
        monitoring.apply_port_counters(sw, counters, 3)
    return alerts


def real_alert_timeline(port=3):
    """Ровно сценарий из тревоги: +78 за 52 с, 0,02% входящих, загрузка входа 8%, два проблемных цикла."""
    return [("2026-01-01 10:00:00", {port: counter()}),
            ("2026-01-01 10:00:52", {port: counter(in_oct=520_000_000, in_disc=78, in_packets=389_922)}),
            ("2026-01-01 10:01:44", {port: counter(in_oct=1_040_000_000, in_disc=156, in_packets=779_844)})]


def test_real_world_alert_is_explained_instead_of_listing_every_cause(switch_factory, monkeypatch):
    settings()
    sw = switch_factory(name="uk1 - каб 210", ip="192.168.10.9")
    q("INSERT INTO port_labels(switch_id, if_index, label, updated) VALUES(?,?,?,?)", (sw["id"], 3, "каб 210", "t"))
    q("INSERT INTO clients(mac, ip, name, comment, iface, updated) VALUES(?,?,?,?,?,?)",
      ("aa:bb:cc:00:00:01", "192.168.10.45", "PC-210", "", "", "t"))
    q("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
      (sw["id"], 3, "aa:bb:cc:00:00:01", 0, "t", datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    (alert,) = play(sw, monkeypatch, real_alert_timeline())
    assert alert.startswith("ℹ️ Коммутатор отбрасывает входящие кадры на порту port3 (#3) «каб 210»")
    assert "+78 за 52 с (in=+78; 1,5 кадров/с, in 0,02%)" in alert
    assert "Загрузка порта до 8%." in alert and "Число проблемных циклов подряд: 2." in alert
    assert "фоновые отбрасывания" in alert and "Не похоже на: перегрузку" in alert
    assert "👥 На порту: PC-210 192.168.10.45 [aa:bb:cc:00:00:01]" in alert
    assert "заполнение буферов" not in alert
    assert q("SELECT kind FROM port_incidents", one=True)["kind"] == "port_discards"


def test_quiet_background_option_suppresses_only_background(switch_factory, monkeypatch):
    settings(port_discard_quiet_background="1")
    sw = switch_factory()
    assert play(sw, monkeypatch, real_alert_timeline()) == []
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 0
    loud = [("2026-01-01 10:00:00", {3: counter()}),
            ("2026-01-01 10:00:52", {3: counter(in_oct=520_000_000, in_disc=1500, in_packets=300_000)}),
            ("2026-01-01 10:01:44", {3: counter(in_oct=1_040_000_000, in_disc=3000, in_packets=600_000)})]
    sw2 = switch_factory(name="other", ip="192.0.2.77")
    assert len(play(sw2, monkeypatch, loud)) == 1                       # не фон — тревога по-прежнему приходит


def test_deep_diagnosis_identifies_unknown_protocol_from_two_samples(switch_factory, monkeypatch):
    settings()
    sw = switch_factory()
    samples = [{3: {"in_mcast": 100, "in_bcast": 10, "in_unknown": 1_000}},
               {3: {"in_mcast": 130, "in_bcast": 12, "in_unknown": 1_450}}]
    calls = []

    def fake(switch, ports, **kw):
        calls.append(list(ports))
        return samples.pop(0)

    monkeypatch.setattr(monitoring, "fetch_port_diag", fake)
    timeline = [("2026-01-01 10:00:00", {3: counter(), 4: counter(descr="port4")}),
                ("2026-01-01 10:01:00", {3: counter(in_oct=500_000_000, in_disc=500, in_packets=300_000),
                                         4: counter(descr="port4")}),
                ("2026-01-01 10:02:00", {3: counter(in_oct=1_000_000_000, in_disc=1_000, in_packets=600_000),
                                         4: counter(descr="port4")})]
    (alert,) = play(sw, monkeypatch, timeline)
    assert calls == [[3], [3]]                                           # только проблемный порт, и только с 1-го плохого цикла
    assert "ifInUnknownProtos вырос на 450" in alert and "tagged-кадры чужой VLAN" in alert
    assert "уверенность: высокая" in alert
    stored = q("SELECT in_unknown FROM port_diag WHERE switch_id=? AND if_index=3 ORDER BY ts", (sw["id"],))
    assert [r["in_unknown"] for r in stored] == [1_000, 1_450]


def test_deep_diagnosis_detects_broadcast_storm(switch_factory, monkeypatch):
    settings()
    sw = switch_factory()
    samples = [{3: {"in_mcast": 0, "in_bcast": 0, "in_unknown": 0}},
               {3: {"in_mcast": 20_000, "in_bcast": 140_000, "in_unknown": 0}}]
    monkeypatch.setattr(monitoring, "fetch_port_diag", lambda *a, **k: samples.pop(0))
    timeline = [("2026-01-01 10:00:00", {3: counter()}),
                ("2026-01-01 10:01:00", {3: counter(in_oct=900_000_000, in_disc=400, in_packets=100_000)}),
                ("2026-01-01 10:02:00", {3: counter(in_oct=1_800_000_000, in_disc=800, in_packets=300_000)})]
    (alert,) = play(sw, monkeypatch, timeline)
    assert alert.startswith("🚨") and "broadcast/multicast-шторм или петля" in alert


def test_deep_diagnosis_can_be_disabled_and_failures_do_not_break_alerts(switch_factory, monkeypatch):
    settings(port_deep_diag="0")
    sw = switch_factory()
    monkeypatch.setattr(monitoring, "fetch_port_diag", lambda *a, **k: pytest.fail("точечный опрос выключен"))
    assert len(play(sw, monkeypatch, real_alert_timeline())) == 1
    set_setting("port_deep_diag", "1")
    sw2 = switch_factory(name="other", ip="192.0.2.78")

    def boom(*a, **k):
        raise RuntimeError("snmp exploded")

    monkeypatch.setattr(monitoring, "fetch_port_diag", boom)
    (alert,) = play(sw2, monkeypatch, real_alert_timeline())
    assert "Вероятная причина" in alert and q("SELECT COUNT(*) n FROM port_diag", one=True)["n"] == 0


def test_systemic_loss_is_reported_when_many_ports_suffer_together(switch_factory, monkeypatch):
    settings()
    sw = switch_factory()
    base = {i: counter(descr=f"port{i}") for i in range(1, 7)}
    def cycle(k):
        return {i: counter(in_oct=k * 100_000_000, in_disc=(k * 100 if i <= 4 else 0), in_packets=k * 300_000,
                           descr=f"port{i}") for i in range(1, 7)}
    alerts = play(sw, monkeypatch, [("2026-01-01 10:00:00", base), ("2026-01-01 10:01:00", cycle(1)),
                                    ("2026-01-01 10:02:00", cycle(2))])
    assert len(alerts) == 4 and all("массовые потери: 4 из 6 портов свича одновременно" in a for a in alerts)
    assert all(a.startswith("🚨") for a in alerts)


def test_speed_drop_and_recurrence_come_from_history(switch_factory, monkeypatch):
    settings()
    sw = switch_factory()
    q("INSERT INTO port_hourly(switch_id, if_index, hour, speed_bps) VALUES(?,?,?,?)",
      (sw["id"], 3, "2026-01-01 09", G))
    recent = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for _ in range(2):
        q("INSERT INTO port_incidents(switch_id, switch_name, switch_ip, if_index, port_descr, kind, status, "
          "opened_at, updated_at, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
          (sw["id"], "n", "ip", 3, "port3", "port_errors", "resolved", recent, recent, recent))
    slow = lambda **kw: counter(speed=100_000_000, **kw)
    (alert,) = play(sw, monkeypatch, [("2026-01-01 10:00:00", {3: slow()}),
                                      ("2026-01-01 10:01:00", {3: slow(in_err=300, in_packets=50_000)}),
                                      ("2026-01-01 10:02:00", {3: slow(in_err=600, in_packets=100_000)})])
    assert "порт согласовался на пониженной скорости" in alert and "порт работает на 100 Мбит/с, раньше было 1000" in alert
    assert "повторяется: уже 2 эпизода за 7 дней" in alert and "Замените патч-корд" in alert


def test_uplink_and_topology_neighbor_shape_the_first_check(switch_factory, monkeypatch):
    settings()
    sw = switch_factory(name="ACC", ip="192.0.2.5", uplink_ports="3")
    other = switch_factory(name="CORE", ip="192.0.2.6")
    a, b = sorted((sw["id"], other["id"]))
    q("INSERT INTO topology_links(a_switch_id, a_if_index, b_switch_id, b_if_index, source, status, confidence, "
      "evidence, dedup_key, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
      (a, 3 if a == sw["id"] else 1, b, 3 if b == sw["id"] else 1, "lldp", "confirmed", 100, "e", "k", "t", "t"))
    timeline = [("2026-01-01 10:00:00", {3: counter()}),
                ("2026-01-01 10:01:00", {3: counter(in_oct=500_000_000, in_disc=2000, in_packets=100_000)}),
                ("2026-01-01 10:02:00", {3: counter(in_oct=1_000_000_000, in_disc=4000, in_packets=200_000)})]
    (alert,) = play(sw, monkeypatch, timeline)
    assert "Порт ведёт к «CORE»: сверьте allowed VLAN, native VLAN и скорость/duplex на обоих концах" in alert
    assert "🔗 Порт ведёт к свичу «CORE»" in alert


def test_settings_form_saves_the_two_new_options(client, auth_headers):
    page = client.get("/settings", headers=auth_headers).get_data(as_text=True)
    assert 'name="port_deep_diag"' in page and 'name="port_discard_quiet_background"' in page
    assert client.post("/settings", headers=auth_headers,
                       data={"port_deep_diag": "1", "port_discard_quiet_background": "1"}).status_code == 302
    assert q("SELECT value FROM settings WHERE key='port_discard_quiet_background'", one=True)["value"] == "1"
    client.post("/settings", headers=auth_headers, data={})
    assert q("SELECT value FROM settings WHERE key='port_deep_diag'", one=True)["value"] == "0"


def idle_noise_timeline(port=4):
    """Реальный случай: почти пустой порт, +16 discards за 55 с (0,3 кадра/с, 0,26%), два проблемных цикла."""
    def cycle(k):
        return {port: counter(in_oct=k * 600_000, in_disc=k * 16, in_packets=k * 6_138, descr=f"port{port}")}
    return [("2026-01-01 10:00:00", {port: counter(descr=f"port{port}")}),
            ("2026-01-01 10:00:55", cycle(1)), ("2026-01-01 10:01:50", cycle(2))]


def test_idle_port_noise_is_informational_and_address_is_not_repeated(switch_factory, monkeypatch):
    settings()
    sw = switch_factory(name="192.168.10.38", ip="192.168.10.38")
    (alert,) = play(sw, monkeypatch, idle_noise_timeline())
    assert alert.startswith("ℹ️ Коммутатор отбрасывает входящие кадры на порту port4 (#4) свича 192.168.10.38: +16 за 55 с")
    assert "(192.168.10.38)" not in alert and "in 0,26%" in alert
    assert "фоновые отбрасывания" in alert and "фильтрация входящих кадров: VLAN" not in alert


def test_idle_port_noise_is_silenced_by_the_background_option(switch_factory, monkeypatch):
    settings(port_discard_quiet_background="1")
    sw = switch_factory(name="192.168.10.38", ip="192.168.10.38")
    assert play(sw, monkeypatch, idle_noise_timeline()) == []
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 0


def test_repeated_idle_noise_points_to_a_permanent_source(switch_factory, monkeypatch):
    settings()
    sw = switch_factory()
    recent = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for _ in range(4):
        q("INSERT INTO port_incidents(switch_id, switch_name, switch_ip, if_index, port_descr, kind, status, "
          "opened_at, updated_at, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
          (sw["id"], "n", "ip", 4, "port4", "port_discards", "resolved", recent, recent, recent))
    (alert,) = play(sw, monkeypatch, idle_noise_timeline())
    assert alert.startswith("ℹ️") and "повторяется: уже 4 эпизода за 7 дней" in alert
    assert "регулярные фоновые отбрасывания" in alert and "один и тот же источник" in alert
