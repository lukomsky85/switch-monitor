"""Пользователи, сессии, RBAC, ограничение входов и секреты в аудите."""
import base64
from datetime import datetime, timedelta
import json

import pytest

from switch_monitor.audit import audit_event
from switch_monitor.config import TS_FMT
from switch_monitor.db import init_db, q
from switch_monitor.extensions import app
from switch_monitor.incidents import sync_port_incident
from switch_monitor.routes import auth as auth_routes
from switch_monitor.routes import main as main_routes
from switch_monitor.users import SESSION_COOKIE, create_user


def login(client, username="tester", password="test-password", next_url="", **kwargs):
    return client.post("/login", data={"username": username, "password": password,
                                      "next": next_url}, **kwargs)


def basic(username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def test_bootstrap_admin_is_migrated_once_and_password_is_hashed():
    user = q("SELECT * FROM users WHERE username='tester'", one=True)
    assert user["role"] == "admin"
    assert user["enabled"] == 1
    assert user["password_hash"].startswith("pbkdf2_sha256$600000$")
    assert "test-password" not in user["password_hash"]
    original = user["password_hash"]
    init_db()
    assert q("SELECT COUNT(*) n FROM users", one=True)["n"] == 1
    assert q("SELECT password_hash FROM users WHERE id=?", (user["id"],), one=True)[0] == original


def test_cookie_login_logout_and_security_headers(client):
    response = login(client, next_url="/analytics")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/analytics")
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "Secure" not in cookie
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 1
    raw_token = client.get_cookie(SESSION_COOKIE).value
    assert q("SELECT token_hash FROM sessions", one=True)[0] != raw_token

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json()["user"]["role"] == "admin"
    assert me.get_json()["auth_method"] == "session"
    assert me.headers["X-Frame-Options"] == "DENY"

    foreign = client.post("/logout", headers={"Origin": "https://evil.example"})
    assert foreign.status_code == 403
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/logout").status_code == 302
    assert client.get("/api/auth/me").status_code == 401
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 0


def test_secure_cookie_under_https_and_external_next_is_rejected(client):
    response = client.post("/login", data={"username": "tester", "password": "test-password",
                                           "next": "https://evil.example"}, base_url="https://monitor.example")
    assert response.status_code == 302
    assert response.headers["Location"] == "/"
    assert "Secure" in response.headers["Set-Cookie"]


def test_failed_login_rate_limit_and_audit_do_not_store_password(client, monkeypatch):
    monkeypatch.setattr(auth_routes, "LOGIN_MAX_ATTEMPTS", 3)
    for _ in range(3):
        assert login(client, password="wrong-secret").status_code == 401
    assert login(client, password="wrong-secret").status_code == 429
    # Даже правильный пароль временно не снимает ограничение.
    assert login(client).status_code == 429
    rows = q("SELECT * FROM audit_log WHERE action='auth.login_failed'")
    assert len(rows) == 3
    assert all("wrong-secret" not in (row["details"] or "") for row in rows)


def test_session_idle_and_absolute_expiry(client):
    login(client)
    past = (datetime.now() - timedelta(seconds=1)).strftime(TS_FMT)
    q("UPDATE sessions SET expires_at=?", (past,))
    assert client.get("/api/auth/me").status_code == 401
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 0

    login(client)
    q("UPDATE sessions SET absolute_expires_at=?", (past,))
    assert client.get("/api/auth/me").status_code == 401
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 0


def test_revoke_other_sessions_keeps_only_current(client):
    other = app.test_client()
    login(client)
    login(other)
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 2
    assert client.post("/account/sessions/revoke-others").status_code == 302
    assert client.get("/api/auth/me").status_code == 200
    assert other.get("/api/auth/me").status_code == 401
    assert q("SELECT COUNT(*) n FROM sessions", one=True)["n"] == 1


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_non_admin_cannot_change_devices_settings_or_users(client, role):
    create_user(f"user-{role}", "role-test-password", role)
    login(client, f"user-{role}", "role-test-password")
    assert client.get("/api/incidents").status_code == 200
    assert client.get("/settings").status_code == 403
    assert client.get("/users").status_code == 403
    assert client.get("/backups").status_code == 403
    assert client.post("/add", data={"lines": "Test 192.0.2.1"}).status_code == 403
    assert client.post("/delete/1").status_code == 403
    assert client.post("/api/update/apply", json={}).status_code == 403
    assert client.post("/api/cluster/switchover").status_code == 403


def test_viewer_is_read_only_but_operator_can_check_and_ack(client, switch_factory, monkeypatch):
    create_user("viewer-user", "viewer-test-password", "viewer")
    create_user("operator-user", "operator-test-password", "operator")
    sw = switch_factory()
    opened = sync_port_incident(sw, 8, {"descr": "Port 8"}, "port_errors",
                                True, 2, 2, errors=12, ts="2026-01-01 10:00:00")
    ack_url = f"/api/incidents/{opened['incident_id']}/ack"

    login(client, "viewer-user", "viewer-test-password")
    assert client.post("/api/check-now").status_code == 403
    assert client.post(ack_url).status_code == 403
    assert client.post(f"/ports/{sw['id']}", data={}).status_code == 403
    from switch_monitor.routes import ports as port_routes
    monkeypatch.setattr(port_routes, "snmp_walk_ifaces", lambda *args: {})
    assert client.get(f"/ports/{sw['id']}").status_code == 200

    client.post("/logout")
    monkeypatch.setattr(main_routes, "cycle", lambda: None)
    monkeypatch.setattr(main_routes, "switch_list", lambda: [])
    login(client, "operator-user", "operator-test-password")
    assert client.post("/api/check-now").status_code == 200
    ack = client.post(ack_url)
    assert ack.status_code == 200
    assert ack.get_json()["incident"]["acknowledged_by"] == "operator-user"
    event = q("SELECT * FROM audit_log WHERE action='incident.ack' ORDER BY id DESC", one=True)
    assert event["username"] == "operator-user"


def test_basic_auth_uses_database_roles(client):
    create_user("basic-viewer", "basic-viewer-password", "viewer")
    headers = basic("basic-viewer", "basic-viewer-password")
    assert client.get("/api/incidents", headers=headers).status_code == 200
    assert client.post("/api/check-now", headers=headers).status_code == 403
    assert client.get("/users", headers=headers).status_code == 403


def test_admin_user_management_and_last_admin_protection(client):
    login(client)
    created = client.post("/users/create", data={
        "username": "second-user", "password": "second-user-password", "role": "viewer"})
    assert created.status_code == 302
    user = q("SELECT * FROM users WHERE username='second-user'", one=True)
    assert user["role"] == "viewer"
    assert "second-user-password" not in user["password_hash"]

    admin = q("SELECT * FROM users WHERE username='tester'", one=True)
    client.post(f"/users/{admin['id']}/edit", data={"role": "viewer"})
    assert q("SELECT role,enabled FROM users WHERE id=?", (admin["id"],), one=True)["role"] == "admin"
    assert q("SELECT role,enabled FROM users WHERE id=?", (admin["id"],), one=True)["enabled"] == 1

    assert client.post(f"/users/{user['id']}/edit", data={"role": "operator", "enabled": "1"}).status_code == 302
    assert q("SELECT role FROM users WHERE id=?", (user["id"],), one=True)[0] == "operator"
    details = q("SELECT details FROM audit_log WHERE action='user.create' ORDER BY id DESC", one=True)[0]
    assert "second-user-password" not in details


def test_disabled_user_sessions_are_revoked(client):
    create_user("temporary-user", "temporary-password", "viewer")
    login(client, "temporary-user", "temporary-password")
    admin = app.test_client()
    login(admin)
    user = q("SELECT * FROM users WHERE username='temporary-user'", one=True)
    admin.post(f"/users/{user['id']}/edit", data={"role": "viewer"})
    assert q("SELECT enabled FROM users WHERE id=?", (user["id"],), one=True)[0] == 0
    assert client.get("/api/auth/me").status_code == 401
    assert q("SELECT COUNT(*) n FROM sessions WHERE user_id=?", (user["id"],), one=True)["n"] == 0


def test_audit_recursive_secret_redaction():
    with app.test_request_context("/"):
        audit_event("test.redaction", actor={"username": "tester"}, details={
            "password": "plain-password", "snmp_community": "private-community",
            "nested": {"tg_token": "telegram-secret", "safe": "visible"},
        })
    row = q("SELECT details FROM audit_log WHERE action='test.redaction'", one=True)
    raw = row["details"]
    assert "plain-password" not in raw
    assert "private-community" not in raw
    assert "telegram-secret" not in raw
    assert json.loads(raw)["nested"]["safe"] == "visible"
