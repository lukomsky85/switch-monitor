"""Жизненный цикл портового инцидента: open → ACK → recovery → recurrence."""
from switch_monitor.db import q
from switch_monitor.incidents import (
    acknowledge_incident, close_incidents_for_switch, incident_counts,
    list_incidents, sync_port_incident,
)


def _sw():
    return {"id": 1, "name": "Test switch", "ip": "192.0.2.10"}


def _port():
    return {"descr": "GigabitEthernet1/0/8", "label": "Uplink"}


def test_incident_confirmation_ack_recovery_and_recurrence():
    args = (_sw(), 8, _port(), "port_discards")
    early = sync_port_incident(*args, True, 1, 2, discards=12, ts="2026-01-01 10:01:00")
    assert early == {"incident_id": None, "opened": False, "recovery": None}

    opened = sync_port_incident(*args, True, 2, 2, discards=12, ts="2026-01-01 10:02:00")
    assert opened["opened"] is True
    incident_id = opened["incident_id"]
    repeated = sync_port_incident(*args, True, 3, 2, discards=15, ts="2026-01-01 10:03:00")
    assert repeated["opened"] is False
    assert repeated["incident_id"] == incident_id
    assert q("SELECT COUNT(*) n FROM port_incidents", one=True)["n"] == 1

    acknowledged, changed = acknowledge_incident(incident_id, "tester")
    assert changed is True
    assert acknowledged["status"] == "acknowledged"
    assert acknowledged["acknowledged_by"] == "tester"
    _, changed_again = acknowledge_incident(incident_id, "tester")
    assert changed_again is False

    recovered = sync_port_incident(*args, False, 0, 2, discards=0, ts="2026-01-01 10:10:00")
    assert "Инцидент #" in recovered["recovery"]
    assert "завершён" in recovered["recovery"]
    row = q("SELECT * FROM port_incidents WHERE id=?", (incident_id,), one=True)
    assert row["status"] == "resolved"
    assert row["resolve_reason"] == "normal_cycle"
    assert list_incidents(status="open") == []
    assert incident_counts()["resolved"] == 1

    reopened = sync_port_incident(*args, True, 2, 2, discards=20, ts="2026-01-01 11:00:00")
    assert reopened["incident_id"] != incident_id
    new_row = q("SELECT * FROM port_incidents WHERE id=?", (reopened["incident_id"],), one=True)
    assert new_row["recurrence"] == 2


def test_switch_delete_closes_only_open_incidents_without_recovery():
    sync_port_incident(_sw(), 3, _port(), "port_errors", True, 2, 2,
                       errors=15, ts="2026-01-01 10:00:00")
    sync_port_incident(_sw(), 4, _port(), "port_discards", True, 2, 2,
                       discards=15, ts="2026-01-01 10:00:00")
    sync_port_incident(_sw(), 4, _port(), "port_discards", False, 0, 2,
                       ts="2026-01-01 10:01:00")

    assert close_incidents_for_switch(1) == 1
    rows = q("SELECT * FROM port_incidents ORDER BY if_index")
    assert rows[0]["status"] == "resolved"
    assert rows[0]["resolve_reason"] == "switch_deleted"
    assert rows[1]["resolve_reason"] == "normal_cycle"
    assert close_incidents_for_switch(1) == 0
