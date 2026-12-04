"""Эксплуатационная сводка, read-only диагностика и проверка .db.gz без restore."""
import base64
import os

from switch_monitor import backups, operations, state
from switch_monitor.db import q
from switch_monitor.routes import backups as backup_routes
from switch_monitor.users import create_user


def _basic(username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def test_liveness_is_independent_and_health_responses_are_not_cached(client, monkeypatch):
    monkeypatch.setattr(operations, "DB_PATH", "/path/which/must/not/be/read.db")
    response = client.get("/healthz/live")
    assert response.status_code == 200
    assert response.get_json()["ok"] is True
    assert response.headers["Cache-Control"] == "no-store"
    assert client.get("/healthz").headers["Cache-Control"] == "no-store"
    assert client.get("/healthz/ready").headers["Cache-Control"] == "no-store"


def test_operations_status_is_local_json_without_database_path(
        client, auth_headers, monkeypatch):
    def no_remote_git():
        return {"is_repo": False}

    def no_peer_http():
        raise AssertionError("single-node status не должен запрашивать соседей")

    monkeypatch.setattr(operations, "git_status_info", no_remote_git)
    monkeypatch.setattr(operations, "cluster_status", no_peer_http)
    response = client.get("/api/operations/status", headers=auth_headers)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.get_json()
    assert data["status"] in ("ok", "warning", "critical")
    assert data["node"]["primary"] is True
    assert "path" not in data["database"]
    assert {item["id"] for item in data["checks"]} == {
        "database", "monitor", "backups", "runtime", "cluster", "git", "syslog"}
    assert data["runtime"] == {"started": False, "tasks": []}
    assert data["backups"]["overdue"] is True


def test_operations_and_diagnostics_require_admin(client):
    create_user("operations-viewer", "viewer-password", "viewer")
    headers = _basic("operations-viewer", "viewer-password")
    assert client.get("/operations", headers=headers).status_code == 403
    assert client.get("/api/operations/status", headers=headers).status_code == 403
    assert client.post("/api/operations/database-check", headers=headers).status_code == 403
    assert client.post(
        "/api/backups/manual/test.db.gz/verify", headers=headers).status_code == 403


def test_manual_database_integrity_check_is_recorded_and_audited(client, auth_headers):
    response = client.post("/api/operations/database-check", headers=auth_headers)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    check = response.get_json()["check"]
    assert check["ok"] is True
    assert check["integrity"] == ["ok"]
    assert check["foreign_keys"] == []
    assert check["busy"] is False
    assert check["duration_sec"] >= 0

    status = client.get("/api/operations/status", headers=auth_headers).get_json()
    assert status["last_database_check"]["checked_at"] == check["checked_at"]
    event = q("SELECT * FROM audit_log WHERE action='database.check'", one=True)
    assert event["username"] == "tester"


def test_database_check_does_not_start_a_second_concurrent_run(client, auth_headers):
    assert operations._DATABASE_CHECK_LOCK.acquire(blocking=False)
    try:
        response = client.post("/api/operations/database-check", headers=auth_headers)
        assert response.status_code == 409
        assert response.get_json()["busy"] is True
    finally:
        operations._DATABASE_CHECK_LOCK.release()


def test_task_heartbeat_is_json_safe_and_redacts_url_secrets():
    class FakeThread:
        def is_alive(self):
            return True

    state.register_task("test-task", "Тестовая задача", FakeThread())
    state.task_heartbeat(
        "test-task",
        "https://api.telegram.org/" + "bot123456:secret/sendMessage; "
        "socks5://user:password@192.0.2.1:1080",
    )
    snapshot = state.task_snapshot()[0]
    assert snapshot["alive"] is True
    assert snapshot["state"] == "running"
    assert snapshot["heartbeat_age_sec"] >= 0
    assert "thread" not in snapshot
    assert "last_heartbeat_monotonic" not in snapshot
    assert "123456:secret" not in snapshot["last_error"]
    assert "user:password" not in snapshot["last_error"]
    assert "bot[скрыто]" in snapshot["last_error"]

    state.task_stopped("test-task", "stopped")
    snapshot = state.task_snapshot()[0]
    assert snapshot["alive"] is False
    assert snapshot["state"] == "stopped"
    assert snapshot["finished_at"]


def test_backup_verification_persists_result_without_restoring_database(
        switch_factory):
    sw = switch_factory(name="Only in archive")
    created = backups.create_backup("manual", "verify-test")
    q("DELETE FROM switches WHERE id=?", (sw["id"],))

    result = backups.verify_backup("manual", created["name"])
    assert result["ok"] is True
    assert result["counts"]["switches"] == 1
    assert len(result["sha256"]) == 64
    assert result["uncompressed_bytes"] > 0
    assert result["error"] == ""
    assert q("SELECT COUNT(*) n FROM switches", one=True)["n"] == 0

    stored = q("SELECT * FROM backup_checks WHERE backup_id=?", (result["id"],), one=True)
    assert stored["ok"] == 1
    assert stored["sha256"] == result["sha256"]
    listed = next(item for item in backups.list_backups() if item["id"] == result["id"])
    assert listed["verification"]["ok"] is True


def test_corrupted_backup_is_reported_and_check_history_is_saved():
    created = backups.create_backup("manual", "broken-test")
    path = os.path.join(backups.BACKUP_DIR, "manual", created["name"])
    with open(path, "wb") as stream:
        stream.write(b"not-a-gzip-sqlite-backup")

    result = backups.verify_backup("manual", created["name"])
    assert result["ok"] is False
    assert result["error"]
    assert q("PRAGMA integrity_check", one=True)[0] == "ok"
    stored = q("SELECT ok,error FROM backup_checks WHERE backup_id=?", (result["id"],), one=True)
    assert stored["ok"] == 0
    assert stored["error"] == result["error"]


def test_backup_verify_api_status_codes_and_audit(client, auth_headers, monkeypatch):
    created = backups.create_backup("manual", "api-verify")
    response = client.post(
        f"/api/backups/manual/{created['name']}/verify", headers=auth_headers)
    assert response.status_code == 200
    assert response.get_json()["ok"] is True
    assert response.get_json()["verification"]["ok"] is True
    assert q("SELECT 1 FROM audit_log WHERE action='backup.verify'", one=True)

    missing = client.post("/api/backups/manual/missing.db.gz/verify", headers=auth_headers)
    assert missing.status_code == 404
    invalid = client.post("/api/backups/unknown/test.db.gz/verify", headers=auth_headers)
    assert invalid.status_code == 400

    def fail_verify(category, name):
        raise RuntimeError("test verification failure")

    monkeypatch.setattr(backup_routes, "verify_backup", fail_verify)
    failed = client.post(
        f"/api/backups/manual/{created['name']}/verify", headers=auth_headers)
    assert failed.status_code == 500
    assert failed.get_json()["ok"] is False
