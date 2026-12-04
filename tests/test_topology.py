"""Физическая топология: parsers, инференс, persistence, RBAC и HA."""
import base64
from datetime import datetime
import time

import pytest

from switch_monitor import cluster, topology_map
from switch_monitor.config import TS_FMT
from switch_monitor.db import q
from switch_monitor.snmp import SnmpStr
from switch_monitor.users import create_user


def _snmp_bytes(value):
    result = SnmpStr("")
    result.raw = value
    return result


def _basic(username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def test_lldp_parser_preserves_binary_chassis_and_remote_port():
    chassis = _snmp_bytes(bytes.fromhex("aabbccddee02"))
    rows = {
        "4.10.24.1": [4], "5.10.24.1": [chassis],
        "6.10.24.1": [5], "7.10.24.1": [SnmpStr("GigabitEthernet1/0/8")],
        "8.10.24.1": [SnmpStr("Uplink")], "9.10.24.1": [SnmpStr("Access-2")],
        "10.10.24.1": [SnmpStr("Test switch")],
    }
    result = topology_map.parse_lldp(rows)
    assert result == [{
        "if_index": 24, "local_port": "LLDP #24", "source": "lldp",
        "remote_id": "AA:BB:CC:DD:EE:02", "remote_name": "Access-2",
        "remote_port": "GigabitEthernet1/0/8", "remote_platform": "Test switch",
    }]


def test_cdp_parser_does_not_treat_device_port_as_if_index():
    rows = {
        "1.24.1": [24], "6.24.1": [SnmpStr("access.example")],
        "7.24.1": [SnmpStr("GigabitEthernet0/8")], "8.24.1": [SnmpStr("cisco C1000")],
    }
    result = topology_map.parse_cdp(rows)
    assert result[0]["if_index"] == 24
    assert result[0]["remote_name"] == "access.example"
    assert result[0]["remote_port"] == "GigabitEthernet0/8"


def _fdb(port, mac, partial=False):
    return {"partial": partial, "ports": {port: [(mac, 1)]}, "total": 1}


def test_mac_inference_requires_reciprocal_unambiguous_ports():
    identities = {1: {"AA:BB:CC:DD:EE:01"}, 2: {"AA:BB:CC:DD:EE:02"}}
    snapshots = {1: _fdb(24, "AA:BB:CC:DD:EE:02"), 2: _fdb(8, "AA:BB:CC:DD:EE:01")}
    links = topology_map.infer_mac_links(snapshots, identities)
    assert len(links) == 1
    assert (links[0]["a_if_index"], links[0]["b_if_index"]) == (24, 8)
    assert links[0]["status"] == "candidate" and links[0]["confidence"] == 75

    assert topology_map.infer_mac_links({1: snapshots[1]}, identities) == []
    snapshots[2]["ports"][9] = [("AA:BB:CC:DD:EE:01", 1)]
    assert topology_map.infer_mac_links(snapshots, identities) == []


def test_mac_inference_skips_partial_fdb_and_shared_identity():
    identities = {1: {"AA:BB:CC:DD:EE:01"}, 2: {"AA:BB:CC:DD:EE:02"}}
    snapshots = {1: _fdb(24, "AA:BB:CC:DD:EE:02", True), 2: _fdb(8, "AA:BB:CC:DD:EE:01")}
    assert topology_map.infer_mac_links(snapshots, identities) == []
    identities[3] = {"AA:BB:CC:DD:EE:02"}
    snapshots[1]["partial"] = False
    assert topology_map.infer_mac_links(snapshots, identities) == []


def test_discovery_persists_known_and_unknown_lldp_neighbors(switch_factory, monkeypatch):
    first = switch_factory(name="Core", ip="192.0.2.1", port_state='{"24":{"descr":"Gi1/0/24"}}')
    second = switch_factory(name="Access", ip="192.0.2.2")

    def walk(sw, bases, **kwargs):
        if bases == [topology_map.LLDP_REMOTE] and sw["id"] == first["id"]:
            return {
                "4.1.24.1": [4], "5.1.24.1": [SnmpStr("not-a-mac")],
                "7.1.24.1": [SnmpStr("Gi1/0/8")], "9.1.24.1": [SnmpStr("Access")],
            }, False
        if bases == [topology_map.LLDP_REMOTE] and sw["id"] == second["id"]:
            return {
                "4.1.8.1": [4], "5.1.8.1": [SnmpStr("external-chassis")],
                "7.1.8.1": [SnmpStr("Port 1")], "9.1.8.1": [SnmpStr("Unmanaged")],
            }, False
        return {}, False

    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", walk)
    status = topology_map.discover_topology()
    assert status["neighbors"] == 2 and status["unknown"] == 1
    known = q("SELECT * FROM topology_neighbors WHERE switch_id=?", (first["id"],), one=True)
    assert known["remote_switch_id"] == second["id"] and known["local_port"] == "Gi1/0/24"
    link = q("SELECT * FROM topology_links", one=True)
    assert link["source"] == "lldp" and link["status"] == "confirmed"
    unknown = q("SELECT * FROM topology_neighbors WHERE switch_id=?", (second["id"],), one=True)
    assert unknown["remote_switch_id"] is None

    # Повторный проход обновляет наблюдения, а не дублирует их.
    topology_map.discover_topology()
    assert q("SELECT COUNT(*) n FROM topology_neighbors", one=True)["n"] == 2
    assert q("SELECT COUNT(*) n FROM topology_links", one=True)["n"] == 1


def test_discovery_refreshes_mac_cache_tuple_and_resolves_fqdn(switch_factory, monkeypatch):
    from switch_monitor import network

    first = switch_factory(name="Core", ip="192.0.2.1", status="up")
    second = switch_factory(name="Access", ip="192.0.2.2", status="up")
    identities = {
        first["id"]: {"AA:BB:CC:DD:EE:01"},
        second["id"]: {"AA:BB:CC:DD:EE:02"},
    }
    # Реальный network.SW_MACS хранит (timestamp, set), а не set напрямую.
    network.SW_MACS[first["id"]] = (time.time(), set(identities[first["id"]]))
    network.FDB_CACHE[first["id"]] = (time.time(), _fdb(24, "AA:BB:CC:DD:EE:02"))
    network.FDB_CACHE[second["id"]] = (time.time(), _fdb(8, "AA:BB:CC:DD:EE:01"))
    monkeypatch.setattr(topology_map, "switch_macs", lambda sw: identities.get(sw["id"], set()))

    def walk(sw, bases, **kwargs):
        if bases == [topology_map.LLDP_REMOTE] and sw["id"] == first["id"]:
            return {"5.1.24.1": [SnmpStr("chassis-text")],
                    "7.1.24.1": [SnmpStr("Port 8")],
                    "9.1.24.1": [SnmpStr("Access.example.test")]}, False
        return {}, False

    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", walk)
    status = topology_map.discover_topology([first["id"], second["id"]])
    assert status["devices"] == 2 and status["fdb_cached"] == 2
    assert status["last_error"] == ""
    assert {r["source"] for r in q("SELECT source FROM topology_links")} == {"lldp", "mac"}
    assert q("SELECT remote_switch_id FROM topology_neighbors", one=True)[0] == second["id"]
    detail = next(item for item in status["details"] if item["switch_id"] == first["id"])
    assert detail["macs"] == 1 and detail["resolved"] == 1


def test_discovery_can_scan_only_selected_devices(switch_factory, monkeypatch):
    first = switch_factory(name="Selected", ip="192.0.2.1", status="up")
    switch_factory(name="Not selected", ip="192.0.2.2", status="up")
    scanned = []

    def walk(sw, bases, **kwargs):
        if sw["id"] not in scanned:
            scanned.append(sw["id"])
        return {}, False

    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", walk)
    status = topology_map.discover_topology([first["id"]])
    assert status["devices"] == 1 and status["skipped"] == 0
    assert scanned == [first["id"]]
    assert [item["switch_id"] for item in status["details"]] == [first["id"]]


def test_manual_link_survives_automatic_discovery(switch_factory, monkeypatch):
    first = switch_factory(name="Core", ip="192.0.2.1")
    second = switch_factory(name="Access", ip="192.0.2.2")

    def walk(sw, bases, **kwargs):
        if bases == [topology_map.LLDP_REMOTE] and sw["id"] == first["id"]:
            return {"5.1.24.1": [SnmpStr("Access")], "7.1.24.1": [SnmpStr("Port 8")],
                    "9.1.24.1": [SnmpStr("Access")]}, False
        return {}, False

    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", walk)
    topology_map.discover_topology()
    link_id = topology_map.add_manual_link(first["id"], 24, "Uplink", second["id"], 0,
                                           "Port 8", "tester")
    topology_map.discover_topology()
    link = q("SELECT * FROM topology_links WHERE id=?", (link_id,), one=True)
    assert link["source"] == "manual" and link["status"] == "confirmed"
    assert link["confirmed_by"] == "tester"
    assert "вручную" in link["evidence"]
    assert q("SELECT COUNT(*) n FROM topology_links", one=True)["n"] == 1


def test_manual_validation_confirmation_positions_and_delete(switch_factory):
    first, second = switch_factory(name="A"), switch_factory(name="B", ip="192.0.2.11")
    with pytest.raises(ValueError, match="подпись"):
        topology_map.add_manual_link(first["id"], 0, "", second["id"], 1, "", "tester")
    with pytest.raises(ValueError, match="разных"):
        topology_map.add_manual_link(first["id"], 1, "", first["id"], 2, "", "tester")
    link_id = topology_map.add_manual_link(first["id"], 0, "Uplink", second["id"], 8, "", "tester")
    assert topology_map.save_positions([{"switch_id": first["id"], "x": 100, "y": 200}]) == 1
    with pytest.raises(ValueError, match="Координаты"):
        topology_map.save_positions([{"switch_id": first["id"], "x": 1201, "y": 200}])
    assert topology_map.delete_manual_link(link_id) is True
    assert topology_map.delete_manual_link(link_id) is None


def test_snapshot_includes_incidents_loops_and_hourly_load(switch_factory):
    from switch_monitor.analytics import record_port_sample
    from switch_monitor.incidents import sync_port_incident
    first = switch_factory(name="A", status="up", port_state='{"24":{"state":"up","descr":"Uplink"}}')
    second = switch_factory(name="B", ip="192.0.2.11", status="down")
    topology_map.add_manual_link(first["id"], 24, "", second["id"], 8, "", "tester")
    record_port_sample(first["id"], 24, datetime.now().strftime(TS_FMT),
                       100_000_000, 50_000_000, 0, 0, 1_000_000_000)
    sync_port_incident(first, 24, {"descr": "Uplink"}, "port_errors", True, 2, 2)
    settings = {r["key"]: r["value"] for r in q("SELECT * FROM settings")}
    since = datetime.now().strftime(TS_FMT)
    for if_index in (3, 4, 3, 4):
        q("INSERT INTO mac_moves(ts,switch_id,mac,if_index,vlan) VALUES(?,?,?,?,1)",
          (since, first["id"], "AA:BB:CC:DD:EE:FF", if_index))
    snapshot = topology_map.topology_snapshot()
    node = next(n for n in snapshot["nodes"] if n["id"] == first["id"])
    assert node["incidents"] == 1 and node["loop"] is True
    link = snapshot["links"][0]
    assert link["a_port"] == "Uplink" and link["a_traffic"]["load_pct"] == 10.0
    assert snapshot["counts"]["down"] == 1 and snapshot["counts"]["loops"] == 1


def test_topology_api_rbac_audit_and_standby(client, auth_headers, switch_factory, monkeypatch):
    first, second = switch_factory(name="A"), switch_factory(name="B", ip="192.0.2.11")
    create_user("topology-viewer", "viewer-password", "viewer")
    viewer = _basic("topology-viewer", "viewer-password")
    assert client.get("/api/topology", headers=viewer).status_code == 200
    denied = client.post("/api/topology/links", headers=viewer, json={})
    assert denied.status_code == 403

    payload = {"a_switch_id": first["id"], "a_if_index": 0, "a_port": "Uplink",
               "b_switch_id": second["id"], "b_if_index": 8, "b_port": ""}
    created = client.post("/api/topology/links", headers=auth_headers, json=payload)
    assert created.status_code == 200
    link_id = created.get_json()["link_id"]
    assert q("SELECT action FROM audit_log ORDER BY id DESC", one=True)["action"] == "topology.link.save"
    assert client.post(f"/api/topology/links/{link_id}/delete", headers=auth_headers).status_code == 200

    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", lambda *args, **kwargs: ({}, False))
    assert client.post("/api/topology/discover", headers=auth_headers,
                       json={"switch_ids": []}).status_code == 400
    started = client.post("/api/topology/discover", headers=auth_headers,
                          json={"switch_ids": [first["id"]]})
    assert started.status_code == 202 and started.get_json()["started"] is True
    deadline = time.time() + 5
    while topology_map.discovery_status()["running"] and time.time() < deadline:
        time.sleep(0.01)
    finished = topology_map.discovery_status()
    assert not finished["running"] and finished["devices"] == 1
    assert finished["details"][0]["switch_id"] == first["id"]

    monkeypatch.setattr(cluster, "CLUSTER_ENABLED", True)
    monkeypatch.setattr(cluster, "cluster_am_i_primary", lambda: False)
    assert client.get("/api/topology", headers=auth_headers).status_code == 200
    assert client.post("/api/topology/discover", headers=auth_headers, json={}).status_code == 409


def test_delete_switch_removes_links_and_keeps_unknown_evidence(client, auth_headers, switch_factory):
    first, second = switch_factory(name="A"), switch_factory(name="B", ip="192.0.2.11")
    topology_map.add_manual_link(first["id"], 1, "", second["id"], 2, "", "tester")
    ts = datetime.now().strftime(TS_FMT)
    q("INSERT INTO topology_neighbors(switch_id,if_index,source,remote_id,remote_switch_id,first_seen,last_seen) "
      "VALUES(?,?,?,?,?,?,?)", (second["id"], 8, "lldp", "A", first["id"], ts, ts))
    assert client.post(f"/delete/{first['id']}", headers=auth_headers).status_code == 302
    assert q("SELECT COUNT(*) n FROM topology_links", one=True)["n"] == 0
    neighbor = q("SELECT * FROM topology_neighbors", one=True)
    assert neighbor["remote_switch_id"] is None
