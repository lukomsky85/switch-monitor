"""Аплинки + родительские свичи → автоматические связи на карте топологии."""
import pytest

from switch_monitor import db, network, topology_map
from switch_monitor.db import q
from switch_monitor.routes import ports as ports_routes
from switch_monitor.topology_map import confirm_link, sync_uplink_links


@pytest.fixture(autouse=True)
def _same_db_everywhere(isolated_db, monkeypatch):
    for module in (network, ports_routes):
        monkeypatch.setattr(module, "DB_PATH", str(isolated_db), raising=False)


def links(source="uplink"):
    return [dict(r) for r in q("SELECT * FROM topology_links WHERE source=? ORDER BY id", (source,))]


def ends(link):
    return {(link["a_switch_id"], link["a_if_index"]), (link["b_switch_id"], link["b_if_index"])}


def set_parent(child, parent):
    q("UPDATE switches SET parent_id=? WHERE id=?", (parent["id"], child["id"]))


def choose(child, ifx, parent, port_if=0, port_label=""):
    q("INSERT INTO switch_uplinks(switch_id, if_index, parent_id, parent_if_index, parent_port) VALUES(?,?,?,?,?)",
      (child["id"], ifx, parent["id"], port_if, port_label))


# ---- построение связей -----------------------------------------------------------------------

@pytest.mark.parametrize("child_first", [False, True])
def test_explicit_parent_builds_confirmed_link_in_canonical_order(switch_factory, child_first):
    if child_first:                                  # у дочернего id меньше, чем у родителя
        child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
        parent = switch_factory(name="CORE", ip="192.0.2.1")
    else:
        parent = switch_factory(name="CORE", ip="192.0.2.1")
        child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    choose(child, 24, parent, port_if=49)
    assert sync_uplink_links() == 1
    (link,) = links()
    assert ends(link) == {(child["id"], 24), (parent["id"], 49)}
    assert link["a_switch_id"] < link["b_switch_id"]
    assert (link["status"], link["confidence"], link["confirmed_by"]) == ("confirmed", 100, "uplink")
    assert "ACC" in link["evidence"] and "CORE" in link["evidence"]


def test_parent_from_card_gives_confirmed_link_for_single_uplink(switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    set_parent(child, parent)
    sync_uplink_links()
    (link,) = links()
    assert ends(link) == {(child["id"], 24), (parent["id"], 0)}
    assert (link["status"], link["confidence"]) == ("confirmed", 90)


def test_parent_from_card_with_several_uplinks_gives_candidates(switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    set_parent(child, parent)
    sync_uplink_links()
    found = links()
    assert len(found) == 2 and {x["status"] for x in found} == {"candidate"} and {x["confidence"] for x in found} == {70}


def test_explicit_choice_wins_over_card_parent_for_that_port(switch_factory):
    card, other = switch_factory(name="CARD", ip="192.0.2.1"), switch_factory(name="OTHER", ip="192.0.2.3")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    set_parent(child, card)
    choose(child, 24, other)
    sync_uplink_links()
    by_port = {next(p for sid, p in ends(x) if sid == child["id"]): x for x in links()}
    assert other["id"] in {sid for sid, _ in ends(by_port[24])} and by_port[24]["status"] == "confirmed"
    assert card["id"] in {sid for sid, _ in ends(by_port[25])} and by_port[25]["status"] == "candidate"


def test_uplink_without_any_parent_builds_nothing(switch_factory):
    switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    assert sync_uplink_links() == 0 and links() == []


def test_self_and_missing_parents_are_ignored(switch_factory):
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    q("INSERT INTO switch_uplinks VALUES(?,?,?,?,?)", (child["id"], 24, child["id"], 0, ""))
    assert sync_uplink_links() == 0
    q("UPDATE switch_uplinks SET parent_id=9999")
    assert sync_uplink_links() == 0


# ---- синхронизация --------------------------------------------------------------------------

def test_sync_is_idempotent_and_removes_stale_links_but_keeps_other_sources(switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    set_parent(child, parent)
    other = switch_factory(name="OTHER", ip="192.0.2.9")
    topology_map.add_manual_link(parent["id"], 7, "", other["id"], 8, "", "tester")
    sync_uplink_links(); sync_uplink_links()
    assert len(links()) == 1
    q("UPDATE switches SET uplink_ports=NULL WHERE id=?", (child["id"],))
    sync_uplink_links()
    assert links() == [] and len(links("manual")) == 1


def test_changing_parent_replaces_the_link(switch_factory):
    a, b = switch_factory(name="A", ip="192.0.2.1"), switch_factory(name="B", ip="192.0.2.3")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    set_parent(child, a); sync_uplink_links()
    set_parent(child, b); sync_uplink_links()
    (link,) = links()
    assert {sid for sid, _ in ends(link)} == {child["id"], b["id"]}


def test_human_confirmation_survives_sync_but_automatic_confirmation_does_not(switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    set_parent(child, parent); sync_uplink_links()
    first = links()[0]
    assert confirm_link(first["id"], "alice")
    sync_uplink_links()
    kept = next(x for x in links() if x["id"] == first["id"])
    assert (kept["status"], kept["confirmed_by"]) == ("confirmed", "alice")
    # единственный аплинк подтверждается автоматически, но при втором снова становится кандидатом
    q("UPDATE switches SET uplink_ports='24' WHERE id=?", (child["id"],)); sync_uplink_links()
    (single,) = links(); assert (single["status"], single["confirmed_by"]) == ("confirmed", "alice")
    q("DELETE FROM topology_links"); sync_uplink_links()
    (auto,) = links(); assert (auto["status"], auto["confirmed_by"]) == ("confirmed", "uplink")
    q("UPDATE switches SET uplink_ports='24,25' WHERE id=?", (child["id"],)); sync_uplink_links()
    assert {x["status"] for x in links()} == {"candidate"}


# ---- страница «Порты» ---------------------------------------------------------------------------

def test_ports_form_saves_parent_and_builds_link(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2")
    response = client.post(f"/ports/{child['id']}", headers=auth_headers, data={
        "u_present": "1", "u": ["24"], f"up_parent_24": str(parent["id"]), "up_pport_24": "49"})
    assert response.status_code == 302
    row = q("SELECT * FROM switch_uplinks WHERE switch_id=?", (child["id"],), one=True)
    assert (row["if_index"], row["parent_id"], row["parent_if_index"], row["parent_port"]) == (24, parent["id"], 49, "")
    (link,) = links(); assert ends(link) == {(child["id"], 24), (parent["id"], 49)}
    # подпись вместо ifIndex
    client.post(f"/ports/{child['id']}", headers=auth_headers, data={
        "u_present": "1", "u": ["24"], "up_parent_24": str(parent["id"]), "up_pport_24": "Gi0/1"})
    row = q("SELECT * FROM switch_uplinks WHERE switch_id=?", (child["id"],), one=True)
    assert (row["parent_if_index"], row["parent_port"]) == (0, "Gi0/1")
    assert len(links()) == 1                            # старая связь заменена, а не продублирована


def test_ports_form_ignores_invalid_parents_and_clearing_removes_link(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2")
    client.post(f"/ports/{child['id']}", headers=auth_headers, data={
        "u_present": "1", "u": ["24", "25"], "up_parent_24": str(child["id"]), "up_parent_25": "9999"})
    assert q("SELECT COUNT(*) n FROM switch_uplinks", one=True)["n"] == 0 and links() == []
    client.post(f"/ports/{child['id']}", headers=auth_headers, data={
        "u_present": "1", "u": ["24"], "up_parent_24": str(parent["id"])})
    assert len(links()) == 1
    client.post(f"/ports/{child['id']}", headers=auth_headers, data={"u_present": "1"})   # аплинки сняты
    assert links() == [] and q("SELECT COUNT(*) n FROM switch_uplinks", one=True)["n"] == 0


def test_ports_form_without_marker_keeps_parents(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    choose(child, 24, parent)
    client.post(f"/ports/{child['id']}", headers=auth_headers, data={"p": ["3"]})
    assert q("SELECT COUNT(*) n FROM switch_uplinks", one=True)["n"] == 1


def test_ports_page_preselects_saved_parent(client, auth_headers, switch_factory, monkeypatch):
    parent = switch_factory(name="CORE-ROUTER", ip="192.0.2.1")
    other = switch_factory(name="OTHER-SW", ip="192.0.2.3")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    choose(child, 24, parent, port_if=49)
    set_parent(child, other)

    class Row(dict):
        __getattr__ = dict.__getitem__

    monkeypatch.setattr(ports_routes, "snmp_walk_ifaces",
                        lambda *a, **k: {3: Row(descr="Gi0/3", status=1), 24: Row(descr="Gi0/24", status=1)})
    html = client.get(f"/ports/{child['id']}", headers=auth_headers).get_data(as_text=True)
    assert f'<option value="{parent["id"]}" selected>CORE-ROUTER (192.0.2.1)</option>' in html
    assert "Вышестоящий из карточки: OTHER-SW" in html
    assert 'name="up_pport_24" value="49"' in html
    assert html.count('class="upl-detail"') == 2
    assert 'data-for="24">' in html and 'data-for="3" hidden' in html     # у неотмеченного порта поля скрыты


# ---- карта, редактирование и удаление -----------------------------------------------------------

def test_snapshot_marks_owner_and_delete_is_refused_with_explanation(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    choose(child, 24, parent); sync_uplink_links()
    snapshot = client.get("/api/topology", headers=auth_headers).get_json()
    (link,) = [x for x in snapshot["links"] if x["source"] == "uplink"]
    assert link["owner_switch_id"] == child["id"] and link["status"] == "confirmed"
    refused = client.post(f"/api/topology/links/{link['id']}/delete", headers=auth_headers)
    assert refused.status_code == 409 and "аплинк" in refused.get_json()["err"].lower()
    assert len(links()) == 1


def test_candidate_uplink_link_can_be_confirmed_on_the_map(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    set_parent(child, parent); sync_uplink_links()
    link = links()[0]
    assert client.post(f"/api/topology/links/{link['id']}/confirm", headers=auth_headers).get_json()["ok"]
    assert next(x for x in links() if x["id"] == link["id"])["confirmed_by"] == "tester"


def test_editing_card_parent_rebuilds_links(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    assert links() == []
    client.post(f"/edit/{child['id']}", headers=auth_headers, data={
        "name": "ACC", "ip": "192.0.2.2", "check_type": "snmp", "snmp_version": "1",
        "snmp_community": "public", "parent_id": str(parent["id"]), "enabled": "1"})
    assert len(links()) == 1
    client.post(f"/edit/{child['id']}", headers=auth_headers, data={
        "name": "ACC", "ip": "192.0.2.2", "check_type": "snmp", "snmp_version": "1",
        "snmp_community": "public", "parent_id": "", "enabled": "1"})
    assert links() == []


def test_deleting_parent_removes_choices_and_links(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    choose(child, 24, parent); sync_uplink_links()
    assert client.post(f"/delete/{parent['id']}", headers=auth_headers).status_code == 302
    assert links() == [] and q("SELECT COUNT(*) n FROM switch_uplinks", one=True)["n"] == 0
    assert q("SELECT uplink_ports FROM switches WHERE id=?", (child["id"],), one=True)["uplink_ports"] == "24"


# ---- миграция схемы -------------------------------------------------------------------------------

def test_old_database_gets_uplink_source_without_losing_links(isolated_db):
    import sqlite3
    c = sqlite3.connect(str(isolated_db))
    c.executescript("""
        DROP TABLE topology_links;
        CREATE TABLE topology_links(
            id INTEGER PRIMARY KEY AUTOINCREMENT, a_switch_id INTEGER NOT NULL,
            a_if_index INTEGER NOT NULL DEFAULT 0, a_port TEXT NOT NULL DEFAULT '',
            b_switch_id INTEGER NOT NULL, b_if_index INTEGER NOT NULL DEFAULT 0, b_port TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL CHECK(source IN ('manual','lldp','cdp','mac')),
            status TEXT NOT NULL DEFAULT 'candidate' CHECK(status IN ('candidate','confirmed')),
            confidence INTEGER NOT NULL DEFAULT 0, evidence TEXT NOT NULL DEFAULT '',
            dedup_key TEXT NOT NULL UNIQUE, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            confirmed_by TEXT NOT NULL DEFAULT '', confirmed_at TEXT, CHECK(a_switch_id < b_switch_id));
        CREATE INDEX topology_links_pair ON topology_links(a_switch_id, b_switch_id, status);
        INSERT INTO topology_links(id,a_switch_id,a_if_index,b_switch_id,b_if_index,source,status,confidence,
            evidence,dedup_key,first_seen,last_seen) VALUES(7,1,3,2,4,'lldp','confirmed',100,'e','lldp:1:2','t','t');
    """)
    c.commit(); c.close()
    db.init_db()
    c = sqlite3.connect(str(isolated_db))
    assert "'uplink'" in c.execute("SELECT sql FROM sqlite_master WHERE name='topology_links'").fetchone()[0]
    assert c.execute("SELECT id, source, dedup_key FROM topology_links").fetchall() == [(7, "lldp", "lldp:1:2")]
    assert c.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='topology_links_pair'").fetchone()
    c.execute("INSERT INTO topology_links(a_switch_id,b_switch_id,source,dedup_key,first_seen,last_seen) "
              "VALUES(1,2,'uplink','uplink:x','t','t')")
    assert c.execute("SELECT id FROM topology_links WHERE source='uplink'").fetchone()[0] == 8   # счётчик id сохранён
    c.close()
    db.init_db()                                        # повторный запуск ничего не ломает


def test_topology_page_has_ports_url_and_uplink_legend(client, auth_headers):
    html = client.get("/topology", headers=auth_headers).get_data(as_text=True)
    assert 'portsBase:"/ports/ID"' in html
    assert "Вручную / по аплинку" in html


# ---- карточка свича: одна понятная схема «вышестоящий свич» --------------------------------------

def edit_page(client, auth_headers, sw):
    return client.get(f"/edit/{sw['id']}", headers=auth_headers).get_data(as_text=True)


def test_edit_page_summarises_uplinks_and_their_parents(client, auth_headers, switch_factory):
    core = switch_factory(name="CORE-X", ip="192.0.2.1")
    other = switch_factory(name="OTHER-X", ip="192.0.2.3")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25,26")
    set_parent(child, other)
    choose(child, 24, core, port_if=49)
    q("INSERT INTO port_labels(switch_id, if_index, label, updated) VALUES(?,?,?,?)", (child["id"], 24, "К ядру", "t"))
    q("UPDATE switches SET uplink_ports='24,25' WHERE id=?", (child["id"],))
    html = edit_page(client, auth_headers, child)
    assert "Аплинки этого свича" in html
    assert "порт #24" in html and "«К ядру»" in html and "<b>CORE-X</b>" in html and "порт 49" in html
    assert "порт #25" in html and "OTHER-X" in html and "вышестоящий из этой карточки" in html
    assert "порт #26" not in html
    assert "родитель не выбран" not in html and "Сделать вышестоящим" not in html


def test_edit_page_warns_when_uplink_has_no_parent_at_all(client, auth_headers, switch_factory):
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24")
    html = edit_page(client, auth_headers, child)
    assert "родитель не выбран — связь на карте не строится" in html


def test_edit_page_offers_to_adopt_the_only_chosen_parent(client, auth_headers, switch_factory):
    core = switch_factory(name="CORE-X", ip="192.0.2.1")
    child = switch_factory(name="ACC", ip="192.0.2.2", uplink_ports="24,25")
    choose(child, 24, core); choose(child, 25, core)
    html = edit_page(client, auth_headers, child)
    assert 'id="use-suggest" data-id="%d"' % core["id"] in html and "«CORE-X», а вышестоящий свич не задан" in html
    set_parent(child, core)
    assert "Сделать вышестоящим" not in edit_page(client, auth_headers, child)
    # два разных родителя — однозначной подсказки нет
    other = switch_factory(name="OTHER-X", ip="192.0.2.3")
    q("UPDATE switches SET parent_id=NULL WHERE id=?", (child["id"],))
    q("UPDATE switch_uplinks SET parent_id=? WHERE if_index=25", (other["id"],))
    assert "Сделать вышестоящим" not in edit_page(client, auth_headers, child)


def test_edit_page_structure_and_unchanged_form_fields(client, auth_headers, switch_factory):
    sw = switch_factory(name="ACC", ip="192.0.2.2", mt_uplink="ether3")
    html = edit_page(client, auth_headers, sw)
    for heading in ("Основное", "Проверка доступности", "Положение в сети", "Состояние"):
        assert f">{heading}</h4>" in html, heading
    for field in ('name="name"', 'name="ip"', 'name="check_type"', 'name="snmp_community"',
                  'name="parent_id"', 'name="mt_uplink"', 'name="enabled"'):
        assert field in html, field            # имена полей формы не изменились — сохранение работает как раньше
    assert '<details class="mt-box" open>' in html          # порт MikroTik задан — блок развёрнут
    assert 'id="snnet"' in html and "Это порт на роутере MikroTik, а не аплинк самого свича" in html
    assert 'type="text" value="0 мс" disabled' not in html  # задержка больше не маскируется под поле ввода
    assert html.count("<div") == html.count("</div>")       # разметка сбалансирована


def test_edit_page_saves_parent_and_mikrotik_port_as_before(client, auth_headers, switch_factory):
    parent = switch_factory(name="CORE", ip="192.0.2.1")
    sw = switch_factory(name="ACC", ip="192.0.2.2")
    response = client.post(f"/edit/{sw['id']}", headers=auth_headers, data={
        "name": "ACC", "ip": "192.0.2.2", "check_type": "snmp", "snmp_version": "1", "snmp_community": "public",
        "parent_id": str(parent["id"]), "mt_uplink": "ether3", "enabled": "1"})
    assert response.status_code == 302
    row = q("SELECT parent_id, mt_uplink FROM switches WHERE id=?", (sw["id"],), one=True)
    assert (row["parent_id"], row["mt_uplink"]) == (parent["id"], "ether3")
