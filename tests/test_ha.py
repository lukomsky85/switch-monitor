"""HA: standby read-only, межузловая авторизация и целостность SQLite-снимка."""
import hashlib
import sqlite3

from switch_monitor import cluster
from switch_monitor.routes import cluster as cluster_routes
from switch_monitor.routes import main as main_routes


def test_standby_allows_reads_and_blocks_writes(client, auth_headers, monkeypatch):
    monkeypatch.setattr(cluster, "CLUSTER_ENABLED", True)
    monkeypatch.setattr(cluster, "cluster_am_i_primary", lambda: False)

    read = client.get("/api/incidents", headers=auth_headers)
    assert read.status_code == 200
    write = client.post("/api/check-now", headers=auth_headers)
    assert write.status_code == 409
    assert "standby" in write.get_json()["err"]

    monkeypatch.setattr(main_routes, "cluster_am_i_primary", lambda: False)
    monkeypatch.setattr(main_routes, "monitor_health", lambda: {"ok": False, "stale": True})
    ready = client.get("/healthz/ready")
    assert ready.status_code == 200
    assert ready.get_json()["primary"] is False


def test_cluster_peer_requires_separate_bearer_auth(client, monkeypatch):
    monkeypatch.setattr(cluster, "CLUSTER_ENABLED", True)
    monkeypatch.setattr(cluster, "CLUSTER_SECRET", "test-cluster-secret")
    info = lambda: {"node_id": "node-b", "db_ready": True, "is_primary": False}
    monkeypatch.setattr(cluster, "_cluster_local_info", info)
    monkeypatch.setattr(cluster_routes, "_cluster_local_info", info)

    assert client.get("/api/cluster/peer").status_code == 401
    wrong = client.get("/api/cluster/peer", headers={"Authorization": "Bearer wrong"})
    assert wrong.status_code == 401
    valid = client.get(
        "/api/cluster/peer", headers={"Authorization": "Bearer test-cluster-secret"})
    assert valid.status_code == 200
    assert valid.get_json()["node_id"] == "node-b"


def test_primary_snapshot_has_valid_sha256_and_sqlite_contents(
        client, switch_factory, monkeypatch, tmp_path):
    sw = switch_factory(name="Primary switch")
    monkeypatch.setattr(cluster, "CLUSTER_ENABLED", True)
    monkeypatch.setattr(cluster, "CLUSTER_SECRET", "test-cluster-secret")
    monkeypatch.setattr(cluster, "cluster_am_i_primary", lambda: True)
    monkeypatch.setattr(cluster_routes, "cluster_am_i_primary", lambda: True)

    response = client.get(
        "/api/cluster/snapshot", headers={"Authorization": "Bearer test-cluster-secret"})
    assert response.status_code == 200
    body = response.get_data()
    assert hashlib.sha256(body).hexdigest() == response.headers["X-SHA256"]
    snapshot = tmp_path / "received-snapshot.db"
    snapshot.write_bytes(body)
    c = sqlite3.connect(snapshot)
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert c.execute("SELECT name FROM switches WHERE id=?", (sw["id"],)).fetchone()[0] == "Primary switch"
    c.close()


def test_apply_snapshot_rejects_unrelated_sqlite_database(isolated_db, tmp_path):
    import pytest

    unrelated = tmp_path / "unrelated.db"
    c = sqlite3.connect(unrelated)
    c.execute("CREATE TABLE unrelated(value TEXT)")
    c.commit()
    c.close()
    with pytest.raises(ValueError, match="не является БД Switch Monitor"):
        cluster._cluster_apply_snapshot(str(unrelated))
