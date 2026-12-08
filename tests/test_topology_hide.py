"""Скрытие неподтверждённых связей на карте и признаки аварии в данных карты."""
import sqlite3

import pytest

from switch_monitor import db, topology_map
from switch_monitor.db import q, set_setting
from switch_monitor.topology_map import (dismiss_all_candidates, remove_link, restore_ignored,
                                         sync_uplink_links, topology_snapshot)


def add_link(source, status, a, b, a_if=3, b_if=4, evidence="e"):
    """Вставляет связь так же, как это делает обнаружение (через _upsert_link)."""
    connection = sqlite3.connect(db.DB_PATH)
    try:
        topology_map._upsert_link(connection, {
            "a_switch_id": a["id"], "a_if_index": a_if, "b_switch_id": b["id"], "b_if_index": b_if,
            "source": source, "status": status, "confidence": 100 if status == "confirmed" else 75,
            "evidence": evidence}, db.now())
        connection.commit()
    finally:
        connection.close()
    return q("SELECT * FROM topology_links ORDER BY id DESC LIMIT 1", one=True)


def count(table="topology_links", where="1=1"):
    return q(f"SELECT COUNT(*) n FROM {table} WHERE {where}", one=True)["n"]


@pytest.fixture
def pair(switch_factory):
    return switch_factory(name="CORE", ip="192.0.2.1"), switch_factory(name="ACC", ip="192.0.2.2")


# ---- скрытие кандидата --------------------------------------------------------------------------------

def test_candidate_is_hidden_and_not_recreated_by_rediscovery(client, auth_headers, pair):
    a, b = pair
    link = add_link("mac", "candidate", a, b)
    response = client.post(f"/api/topology/links/{link['id']}/delete", headers=auth_headers)
    assert response.get_json() == {"ok": True, "action": "dismissed"}
    assert count() == 0
    ignored = q("SELECT * FROM topology_ignored", one=True)
    assert ignored["source"] == "mac" and ignored["ignored_by"] == "tester" and ignored["dedup_key"] == link["dedup_key"]
    add_link("mac", "candidate", a, b)                   # повторный опрос находит ту же пару портов
    assert count() == 0
    add_link("mac", "candidate", a, b, a_if=5)           # другая пара портов — это другая связь
    assert count() == 1


def test_hidden_links_appear_in_snapshot_with_names(client, auth_headers, pair):
    a, b = pair
    link = add_link("mac", "candidate", a, b, a_if=0, b_if=0)
    remove_link(link["id"], "alice")
    snapshot = topology_snapshot()
    assert snapshot["counts"]["ignored"] == 1
    (item,) = snapshot["ignored"]
    assert {item["a_name"], item["b_name"]} == {"CORE", "ACC"} and item["ignored_by"] == "alice"
    assert item["a_port"] == "Не указан"                 # порт не известен — понятная подпись, а не пустота


def test_confirmed_automatic_links_cannot_be_removed(client, auth_headers, pair):
    a, b = pair
    link = add_link("lldp", "confirmed", a, b)
    refused = client.post(f"/api/topology/links/{link['id']}/delete", headers=auth_headers)
    assert refused.status_code == 409 and "LLDP" in refused.get_json()["err"]
    assert count() == 1 and count("topology_ignored") == 0
    assert remove_link(link["id"], "x") is False


def test_manual_link_is_still_deleted_not_hidden(client, auth_headers, pair):
    a, b = pair
    topology_map.add_manual_link(a["id"], 1, "", b["id"], 2, "", "tester")
    (link,) = [dict(r) for r in q("SELECT * FROM topology_links")]
    assert client.post(f"/api/topology/links/{link['id']}/delete", headers=auth_headers).get_json()["action"] == "deleted"
    assert count() == 0 and count("topology_ignored") == 0


def test_missing_link_and_missing_ignored_give_404(client, auth_headers):
    assert client.post("/api/topology/links/999/delete", headers=auth_headers).status_code == 404
    assert client.post("/api/topology/ignored/999/restore", headers=auth_headers).status_code == 404


# ---- аплинки: кандидаты скрываются, подтверждённые — нет ------------------------------------------------

def test_uplink_candidate_can_be_hidden_and_restored_immediately(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    q("UPDATE switches SET parent_id=? WHERE id=?", (parent["id"], child["id"]))
    sync_uplink_links()
    candidates = [dict(r) for r in q("SELECT * FROM topology_links WHERE source='uplink'")]
    assert len(candidates) == 2 and {c["status"] for c in candidates} == {"candidate"}
    assert client.post(f"/api/topology/links/{candidates[0]['id']}/delete", headers=auth_headers).get_json()["action"] == "dismissed"
    sync_uplink_links()
    assert count(where="source='uplink'") == 1               # скрытая не воссоздана, вторая осталась
    ignored = q("SELECT id FROM topology_ignored", one=True)
    assert client.post(f"/api/topology/ignored/{ignored['id']}/restore", headers=auth_headers).get_json()["ok"]
    assert count(where="source='uplink'") == 2 and count("topology_ignored") == 0   # аплинк вернулся сразу


def test_confirmed_uplink_link_is_still_protected(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    q("UPDATE switches SET parent_id=? WHERE id=?", (parent["id"], child["id"]))
    sync_uplink_links()
    link = q("SELECT * FROM topology_links WHERE source='uplink'", one=True)
    assert link["status"] == "confirmed"
    assert client.post(f"/api/topology/links/{link['id']}/delete", headers=auth_headers).status_code == 409


def test_restoring_mac_candidate_only_lifts_the_ban(client, auth_headers, pair):
    a, b = pair
    link = add_link("mac", "candidate", a, b)
    remove_link(link["id"], "tester")
    ignored = q("SELECT id FROM topology_ignored", one=True)
    assert restore_ignored(ignored["id"]) is True
    assert count() == 0 and count("topology_ignored") == 0   # связь вернёт следующее обнаружение, не сам клик
    add_link("mac", "candidate", a, b)
    assert count() == 1


# ---- массовое скрытие ------------------------------------------------------------------------------------

def test_dismiss_all_candidates_keeps_confirmed(client, auth_headers, switch_factory):
    s = [switch_factory(name=f"S{i}", ip=f"192.0.2.{i + 1}") for i in range(4)]
    add_link("mac", "candidate", s[0], s[1])
    add_link("mac", "candidate", s[1], s[2])
    add_link("lldp", "confirmed", s[2], s[3])
    result = client.post("/api/topology/links/dismiss-candidates", headers=auth_headers).get_json()
    assert result == {"ok": True, "dismissed": 2}
    assert [r["source"] for r in q("SELECT source FROM topology_links")] == ["lldp"]
    assert count("topology_ignored") == 2
    assert dismiss_all_candidates("tester") == 0              # повтор безвреден


def test_hidden_links_are_cleaned_when_a_switch_is_deleted(client, auth_headers, pair):
    a, b = pair
    remove_link(add_link("mac", "candidate", a, b)["id"], "tester")
    assert count("topology_ignored") == 1
    client.post(f"/delete/{b['id']}", headers=auth_headers)
    assert count("topology_ignored") == 0


def test_hiding_requires_authentication(client, pair):
    a, b = pair
    link = add_link("mac", "candidate", a, b)
    assert client.post(f"/api/topology/links/{link['id']}/delete").status_code in (401, 403)
    assert client.post("/api/topology/links/dismiss-candidates").status_code in (401, 403)
    assert count() == 1


# ---- признаки аварии в данных карты -----------------------------------------------------------------------

def test_snapshot_marks_children_down_because_of_parent(switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2")
    lone = switch_factory(name="LONE", ip="192.0.2.3")
    q("UPDATE switches SET parent_id=? WHERE id=?", (parent["id"], child["id"]))
    q("UPDATE switches SET status='down' WHERE id IN (?,?,?)", (parent["id"], child["id"], lone["id"]))
    set_setting("parent_suppress", "1")
    nodes = {n["name"]: n for n in topology_snapshot()["nodes"]}
    assert (nodes["CORE"]["parent_down"], nodes["ACC"]["parent_down"], nodes["LONE"]["parent_down"]) == (False, True, False)
    set_setting("parent_suppress", "0")
    assert not any(n["parent_down"] for n in topology_snapshot()["nodes"])


def test_dismiss_link_itself_refuses_confirmed_and_unknown_links(pair):
    a, b = pair
    link = add_link("lldp", "confirmed", a, b)
    assert topology_map.dismiss_link(link["id"], "x") is False
    assert count() == 1 and count("topology_ignored") == 0
    assert topology_map.dismiss_link(999, "x") is None


# ---- поведение карты в браузерном JS (node, заглушки DOM) ------------------------------------------------------

def test_topology_frontend_behaviour_in_node(client, auth_headers, switch_factory, tmp_path):
    import json
    import re
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if not node:
        return                                           # без node проверка недоступна, остальные тесты не страдают
    core = switch_factory(name="CORE", ip="192.0.2.1", status="up")
    acc = switch_factory(name="ACC", ip="192.0.2.2", status="up")
    paused = switch_factory(name="PAUSED", ip="192.0.2.3", status="down", enabled=0)
    add_link("lldp", "confirmed", core, acc)
    add_link("mac", "candidate", acc, paused, a_if=5, b_if=6)
    html = client.get("/topology", headers=auth_headers).get_data(as_text=True)
    page_script = [s for s in re.findall(r"<script>(.*?)</script>", html, re.S) if "TOPOLOGY_CONFIG" in s][0]
    config = tmp_path / "page_config.js"
    config.write_text(page_script, encoding="utf-8")
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [node, str(root / "tests" / "frontend" / "topology_sim.js"), str(config),
         str(root / "switch_monitor" / "static" / "topology.js")],
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 0 and "FAIL" not in result.stdout and "ERROR" not in result.stdout, result.stdout + result.stderr
    assert result.stdout.count("OK ") >= 19
