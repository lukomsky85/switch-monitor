"""HTTP API: авторизация, валидация, аналитика, ACK и очистка истории."""
from datetime import datetime
import json

from switch_monitor.analytics import record_port_link, record_port_sample
from switch_monitor.config import TS_FMT
from switch_monitor.db import q
from switch_monitor.incidents import sync_port_incident


def test_api_requires_valid_basic_auth(client, auth_headers):
    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"Authorization": "Basic invalid"}).status_code == 401
    response = client.get("/api/incidents", headers=auth_headers)
    assert response.status_code == 200
    assert response.get_json()["ok"] is True


def test_analytics_validates_parameters(client, auth_headers):
    bad_number = client.get(
        "/api/analytics/port?switch_id=x&if_index=8&period=30d", headers=auth_headers)
    assert bad_number.status_code == 400
    bad_period = client.get(
        "/api/analytics/port?switch_id=1&if_index=8&period=1y", headers=auth_headers)
    assert bad_period.status_code == 400
    missing = client.get(
        "/api/analytics/port?switch_id=1&if_index=8&period=30d", headers=auth_headers)
    assert missing.status_code == 404
    assert missing.get_json()["ok"] is False


def test_port_analytics_and_rankings_return_aggregated_data(
        client, auth_headers, switch_factory):
    sw = switch_factory(port_state=json.dumps({"8": {"descr": "GigabitEthernet1/0/8"}}))
    ts = datetime.now().replace(microsecond=0).strftime(TS_FMT)
    q("INSERT INTO port_labels(switch_id,if_index,label,updated) VALUES(?,?,?,?)",
      (sw["id"], 8, "Uplink", ts))
    record_port_sample(sw["id"], 8, ts, 1_000_000, 500_000, 2, 3, 1_000_000_000)
    record_port_link(sw["id"], 8, "GigabitEthernet1/0/8", "up", 1_000_000_000, ts)

    response = client.get(
        f"/api/analytics/port?switch_id={sw['id']}&if_index=8&period=30d",
        headers=auth_headers,
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["source"] == "hourly"
    assert data["summary"]["avg_in_bps"] == 1_000_000
    assert data["summary"]["avg_out_bps"] == 500_000
    assert data["summary"]["errors"] == 2
    assert data["summary"]["discards"] == 3
    assert data["summary"]["link"] == "up"
    assert len(data["points"]) == 1

    rankings = client.get("/api/analytics/rankings?period=30d", headers=auth_headers)
    assert rankings.status_code == 200
    payload = rankings.get_json()
    assert payload["ports"][0]["switch_id"] == sw["id"]
    assert payload["ports"][0]["port_name"] == "Uplink"
    assert payload["ports"][0]["losses"] == 5


def test_incident_ack_api_is_idempotent_and_csrf_is_rejected(
        client, auth_headers, switch_factory):
    sw = switch_factory()
    opened = sync_port_incident(
        sw, 8, {"descr": "Port 8", "label": "Uplink"}, "port_errors",
        True, 2, 2, errors=12, ts="2026-01-01 10:00:00")
    incident_id = opened["incident_id"]
    url = f"/api/incidents/{incident_id}/ack"

    foreign = client.post(url, headers={**auth_headers, "Origin": "https://evil.example"})
    assert foreign.status_code == 403
    first = client.post(url, headers=auth_headers)
    assert first.status_code == 200
    assert first.get_json()["changed"] is True
    assert first.get_json()["incident"]["acknowledged_by"] == "tester"
    second = client.post(url, headers=auth_headers)
    assert second.status_code == 200
    assert second.get_json()["changed"] is False


def test_switch_delete_cleans_analytics_and_closes_incident(
        client, auth_headers, switch_factory):
    sw = switch_factory()
    ts = datetime.now().replace(microsecond=0).strftime(TS_FMT)
    q("INSERT INTO port_counters(switch_id,if_index,ts,in_octets,out_octets,"
      "in_errors,out_errors,in_discards,out_discards,speed_bps) VALUES(?,?,?,?,?,0,0,0,0,?)",
      (sw["id"], 8, ts, 1000, 1000, 1_000_000_000))
    record_port_sample(sw["id"], 8, ts, 100, 100, 0, 0, 1_000_000_000)
    record_port_link(sw["id"], 8, "Port 8", "up", 1_000_000_000, ts)
    sync_port_incident(sw, 8, {"descr": "Port 8"}, "port_errors",
                       True, 2, 2, errors=12, ts=ts)

    response = client.post(f"/delete/{sw['id']}", headers=auth_headers)
    assert response.status_code == 302
    for table in ("port_counters", "port_hourly", "port_link_history"):
        assert q(f"SELECT COUNT(*) n FROM {table} WHERE switch_id=?", (sw["id"],), one=True)["n"] == 0
    incident = q("SELECT status,resolve_reason FROM port_incidents WHERE switch_id=?", (sw["id"],), one=True)
    assert dict(incident) == {"status": "resolved", "resolve_reason": "switch_deleted"}
