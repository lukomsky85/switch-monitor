"""Регрессии для исправлений безопасности: лимиты входа, секреты в БД, cookie/CSRF, роль HA."""
import base64
import pathlib

from flask import Flask, jsonify, request

from switch_monitor import extensions, ratelimit, security
from switch_monitor.db import encrypt_stored_secrets, get_settings, q, set_setting
from switch_monitor.ratelimit import AuthBusy, auth_slot

ROOT = pathlib.Path(__file__).resolve().parent.parent


def basic(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def login(client):
    return client.post("/login", data={"username": "tester", "password": "test-password"})


# ---- перебор пароля через HTTP Basic -------------------------------------------------

def test_basic_auth_failures_are_rate_limited(client, monkeypatch):
    monkeypatch.setattr(ratelimit, "LOGIN_MAX_ATTEMPTS", 3)
    for _ in range(3):
        assert client.get("/api/auth/me", headers=basic("tester", "wrong")).status_code == 401
    blocked = client.get("/api/auth/me", headers=basic("tester", "wrong"))
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers
    # Верный пароль в окне блокировки тоже не проходит: перебор не может «угадать» на последней попытке.
    assert client.get("/api/auth/me", headers=basic("tester", "test-password")).status_code == 429


def test_basic_auth_limit_covers_rotating_usernames_from_one_ip(client, monkeypatch):
    monkeypatch.setattr(ratelimit, "LOGIN_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(ratelimit, "LOGIN_MAX_ATTEMPTS_PER_IP", 5)
    for i in range(5):
        assert client.get("/api/auth/me", headers=basic(f"user{i}", "x")).status_code == 401
    assert client.get("/api/auth/me", headers=basic("another", "x")).status_code == 429


def test_valid_basic_auth_is_not_affected_by_other_users_failures(client, auth_headers):
    ratelimit.record_failure("someone", "203.0.113.9")
    assert client.get("/api/auth/me", headers=auth_headers).status_code == 200


def test_password_checks_are_concurrency_limited(client, monkeypatch):
    monkeypatch.setattr(ratelimit, "AUTH_WAIT_SECONDS", 0.05)
    taken = 0
    try:
        while ratelimit._slots.acquire(blocking=False):
            taken += 1
        response = client.get("/api/auth/me", headers=basic("tester", "wrong"))
        assert response.status_code == 429
        with_form = client.post("/login", data={"username": "tester", "password": "wrong"})
        assert with_form.status_code == 429
    finally:
        for _ in range(taken):
            ratelimit._slots.release()
    assert client.get("/api/auth/me", headers=basic("tester", "test-password")).status_code == 200


def test_auth_slot_raises_when_exhausted(monkeypatch):
    monkeypatch.setattr(ratelimit, "AUTH_WAIT_SECONDS", 0.01)
    taken = 0
    try:
        while ratelimit._slots.acquire(blocking=False):
            taken += 1
        try:
            with auth_slot():
                raise AssertionError("слот не должен быть выдан")
        except AuthBusy:
            pass
    finally:
        for _ in range(taken):
            ratelimit._slots.release()


# ---- reverse-proxy ---------------------------------------------------------------------

def test_proxy_fix_uses_forwarded_ip_and_scheme_only_when_enabled():
    def build(hops):
        flask_app = Flask("t")

        @flask_app.route("/")
        def where():
            return jsonify(ip=request.remote_addr, secure=request.is_secure, host=request.host)

        return extensions.apply_proxy_fix(flask_app, hops).test_client()

    headers = {"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https",
               "X-Forwarded-Host": "monitor.example"}
    direct = build(0).get("/", headers=headers, environ_base={"REMOTE_ADDR": "10.0.0.2"}).get_json()
    assert direct["ip"] == "10.0.0.2" and direct["secure"] is False      # заголовкам не верим
    proxied = build(1).get("/", headers=headers, environ_base={"REMOTE_ADDR": "10.0.0.2"}).get_json()
    assert proxied == {"ip": "198.51.100.7", "secure": True, "host": "monitor.example"}


def test_cookie_secure_can_be_forced(client, monkeypatch):
    assert "Secure" not in login(client).headers["Set-Cookie"]
    monkeypatch.setattr(security, "COOKIE_SECURE", True)
    assert "Secure" in login(extensions.app.test_client()).headers["Set-Cookie"]


# ---- заголовки и CSRF ------------------------------------------------------------------

def test_security_headers_csp_and_hsts(client):
    plain = client.get("/login")
    assert "frame-ancestors 'none'" in plain.headers["Content-Security-Policy"]
    assert "form-action 'self'" in plain.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in plain.headers
    secure = client.get("/login", base_url="https://monitor.example")
    assert secure.headers["Strict-Transport-Security"].startswith("max-age=")


def test_cross_site_post_without_origin_is_rejected(client):
    login(client)
    assert client.post("/logout", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.get("/api/auth/me").status_code == 200                 # сессия не завершена
    assert client.post("/logout", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 302


# ---- секреты в БД ----------------------------------------------------------------------

def _raw(key):
    return q("SELECT value FROM settings WHERE key=?", (key,), one=True)["value"]


def test_secret_settings_are_encrypted_at_rest_and_decrypted_on_read():
    set_setting("tg_token", "123456:ABCDEF-secret-token")
    set_setting("mt_pass", "router-password")
    set_setting("tg_chat", "-1001234")
    assert _raw("tg_token").startswith("smset1.") and "ABCDEF" not in _raw("tg_token")
    assert _raw("mt_pass").startswith("smset1.") and "router-password" not in _raw("mt_pass")
    assert _raw("tg_chat") == "-1001234"                                  # не секрет — как было
    settings = get_settings()
    assert settings["tg_token"] == "123456:ABCDEF-secret-token"
    assert settings["mt_pass"] == "router-password"


def test_legacy_plaintext_secrets_are_migrated():
    q("INSERT INTO settings(key, value) VALUES('mt_pass', 'old-plain') "
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    encrypt_stored_secrets()
    assert _raw("mt_pass").startswith("smset1.")
    assert get_settings()["mt_pass"] == "old-plain"
    encrypt_stored_secrets()                                              # идемпотентно
    assert get_settings()["mt_pass"] == "old-plain"


def test_wrong_key_returns_empty_value_instead_of_garbage(monkeypatch):
    set_setting("tg_token", "123456:ABCDEF-secret-token")
    monkeypatch.setenv("SNMPV3_KEY", "another-key-another-key-another-key")
    assert get_settings()["tg_token"] == ""


def test_without_persistent_key_secrets_keep_legacy_plaintext_behaviour(monkeypatch):
    monkeypatch.setenv("SNMPV3_KEY", "short")
    monkeypatch.setenv("SECRET_KEY", "short")
    set_setting("mt_pass", "router-password")
    assert _raw("mt_pass") == "router-password"
    assert get_settings()["mt_pass"] == "router-password"


# ---- роль HA: root-скрипты не пишут в каталог пользователя службы -----------------------

def test_keepalived_notify_does_not_write_into_service_owned_directory():
    for name in ("install.sh", "cluster_enable.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert ".cluster-role.$$" not in text and ".cluster-role.\\$\\$" not in text, name
        assert "mktemp" in text and "/run/switch-monitor" in text, name
    assert 'set_env "CLUSTER_ROLE_FILE" "/run/switch-monitor/cluster-role"' in (ROOT / "install.sh").read_text(encoding="utf-8")
