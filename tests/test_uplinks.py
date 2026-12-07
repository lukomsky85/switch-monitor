"""Ручное назначение аплинков: история клиентов, поиск, страница портов, экспорт/импорт."""
import io
import json

import pytest

from switch_monitor import network
from switch_monitor.db import q
from switch_monitor.reports import tg_command_find
from switch_monitor.routes import ports as ports_routes

M1, M2 = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"


@pytest.fixture(autouse=True)
def _same_db_everywhere(isolated_db, monkeypatch):
    """network и routes.ports открывают SQLite по собственному DB_PATH: направляем их в БД теста."""
    for module in (network, ports_routes):
        monkeypatch.setattr(module, "DB_PATH", str(isolated_db), raising=False)


def seen(sid):
    return {(r["if_index"], r["mac"]) for r in q("SELECT * FROM port_clients WHERE switch_id=?", (sid,))}


def put_client(sid, ifx, mac, last_seen):
    q("INSERT INTO port_clients(switch_id, if_index, mac, vlan, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
      (sid, ifx, mac, 0, last_seen, last_seen))


def fdb(ports):
    return {"ports": ports, "total": sum(len(v) for v in ports.values()), "partial": False}


# ---- запись истории -----------------------------------------------------------------------

def test_record_fdb_skips_manually_assigned_uplink_even_with_few_macs(switch_factory):
    sw = switch_factory(uplink_ports="24")
    network.record_fdb(sw["id"], fdb({3: [(M1, 0)], 24: [(M2, 0)]}))
    assert seen(sw["id"]) == {(3, M1)}
    assert not q("SELECT 1 FROM mac_moves WHERE switch_id=? AND if_index=24", (sw["id"],))


def test_record_fdb_records_every_port_without_manual_uplinks(switch_factory):
    sw = switch_factory()
    network.record_fdb(sw["id"], fdb({3: [(M1, 0)], 24: [(M2, 0)]}))
    assert seen(sw["id"]) == {(3, M1), (24, M2)}


def test_parse_port_list_ignores_garbage():
    assert network.parse_port_list("3, 24,x,,0,-5,99999999999") == {3, 24}
    assert network.parse_port_list(None) == set()


# ---- форма на странице портов -----------------------------------------------------------------

def test_ports_form_saves_uplinks_and_purges_their_history(client, auth_headers, switch_factory):
    sw = switch_factory()
    put_client(sw["id"], 24, M2, "2026-01-01 10:00:00")
    put_client(sw["id"], 3, M1, "2026-01-01 10:00:00")
    q("INSERT INTO mac_moves(ts, switch_id, mac, if_index, vlan) VALUES(?,?,?,?,?)",
      ("2026-01-01 10:00:00", sw["id"], M2, 24, 0))
    response = client.post(f"/ports/{sw['id']}", headers=auth_headers,
                           data={"p": ["3"], "u": ["24", "abc", "0"], "u_present": "1"})
    assert response.status_code == 302
    row = q("SELECT uplink_ports, watch_ports FROM switches WHERE id=?", (sw["id"],), one=True)
    assert row["uplink_ports"] == "24" and row["watch_ports"] == "3"
    assert seen(sw["id"]) == {(3, M1)}                      # история аплинка удалена, клиента — нет
    assert not q("SELECT 1 FROM mac_moves WHERE switch_id=?", (sw["id"],))


def test_ports_form_without_marker_keeps_uplinks(client, auth_headers, switch_factory):
    sw = switch_factory(uplink_ports="24,25")
    client.post(f"/ports/{sw['id']}", headers=auth_headers, data={"p": ["3"]})
    assert q("SELECT uplink_ports FROM switches WHERE id=?", (sw["id"],), one=True)["uplink_ports"] == "24,25"


def test_ports_form_can_clear_uplinks(client, auth_headers, switch_factory):
    sw = switch_factory(uplink_ports="24,25")
    client.post(f"/ports/{sw['id']}", headers=auth_headers, data={"p": ["3"], "u_present": "1"})
    assert q("SELECT uplink_ports FROM switches WHERE id=?", (sw["id"],), one=True)["uplink_ports"] is None


def test_ports_page_marks_saved_uplinks(client, auth_headers, switch_factory, monkeypatch):
    sw = switch_factory(uplink_ports="24")

    class Row(dict):
        __getattr__ = dict.__getitem__

    monkeypatch.setattr(ports_routes, "snmp_walk_ifaces",
                        lambda *a, **k: {3: Row(descr="Gi0/3", status=1), 24: Row(descr="Gi0/24", status=1)})
    html = client.get(f"/ports/{sw['id']}", headers=auth_headers).get_data(as_text=True)
    assert 'name="u_present"' in html
    assert 'name="u" value="24"' in html and 'name="u" value="3"' in html
    marked = [chunk for chunk in html.split("<input") if 'name="u" value="24"' in chunk]
    assert "checked" in marked[0]
    unmarked = [chunk for chunk in html.split("<input") if 'name="u" value="3"' in chunk]
    assert "checked" not in unmarked[0]


def test_macs_endpoint_reports_manual_and_automatic_uplinks(client, auth_headers, switch_factory, monkeypatch):
    sw = switch_factory(uplink_ports="24")
    big = [("AA:00:00:00:%02X:%02X" % (i // 256, i % 256), 0) for i in range(40)]
    monkeypatch.setattr(ports_routes, "get_fdb",
                        lambda sw, force=False: fdb({3: [(M1, 0)], 24: [(M2, 0)], 5: big}))
    data = client.get(f"/ports/{sw['id']}/macs", headers=auth_headers).get_json()
    assert data["ok"] and data["uplinks"] == [24] and data["auto_uplinks"] == [5]
    assert [c["mac"] for c in data["ports"]["24"]] == [M2]  # MAC на аплинке видны, просто не пишутся


# ---- поиск ---------------------------------------------------------------------------------

def test_search_and_telegram_find_ignore_rows_from_manual_uplinks(client, auth_headers, switch_factory):
    core = switch_factory(name="CORE-SW-X", ip="192.0.2.1", uplink_ports="24")
    access = switch_factory(name="ACCESS-SW-X", ip="192.0.2.2")
    put_client(access["id"], 3, M1, "2026-01-01 10:00:00")
    put_client(core["id"], 24, M1, "2026-01-02 10:00:00")    # «свежее»: раньше именно оно побеждало
    html = client.get(f"/search?q={M1}", headers=auth_headers).get_data(as_text=True)
    assert "ACCESS-SW-X" in html and "CORE-SW-X" not in html
    text = tg_command_find(M1)
    assert "ACCESS-SW-X" in text and "CORE-SW-X" not in text
    # контроль: без флажка побеждает самая свежая запись, то есть транзит на ядре
    q("UPDATE switches SET uplink_ports=NULL WHERE id=?", (core["id"],))
    assert "CORE-SW-X" in client.get(f"/search?q={M1}", headers=auth_headers).get_data(as_text=True)


# ---- экспорт / импорт -----------------------------------------------------------------------

def test_config_roundtrip_keeps_uplink_ports(client, auth_headers, switch_factory):
    switch_factory(name="RT", ip="192.0.2.50", uplink_ports="24,25", snmp_community="public", snmp_version=1)
    exported = json.loads(client.get("/config/export", headers=auth_headers).get_data(as_text=True))
    assert [s["uplink_ports"] for s in exported["switches"] if s["ip"] == "192.0.2.50"] == ["24,25"]
    q("DELETE FROM switches WHERE ip='192.0.2.50'")
    payload = json.dumps({**exported, "switches": [{**s, "uplink_ports": "24, 25, x"} for s in exported["switches"]]})
    response = client.post("/config/import", headers=auth_headers, data={
        "mode": "merge", "file": (io.BytesIO(payload.encode("utf-8")), "cfg.json")})
    assert response.status_code == 302
    assert q("SELECT uplink_ports FROM switches WHERE ip='192.0.2.50'", one=True)["uplink_ports"] == "24,25"
