"""Общие изолированные fixtures: временная БД, Flask client и локальный HTTP-сервер."""
import base64
import os
import threading

import pytest

# Тестовые значения задаются до импорта конфигурации приложения.
os.environ["WEB_USER"] = "tester"
os.environ["WEB_PASS"] = "test-password"
os.environ["CLUSTER_ENABLED"] = "0"
os.environ["SECRET_KEY"] = "test-only-secret-key"

from switch_monitor import bootstrap  # noqa: F401,E402
from switch_monitor import backups, cluster, config, db, incidents, monitoring, network, operations, runtime, state, topology_map  # noqa: E402
from switch_monitor import syslog as syslog_service  # noqa: E402
from switch_monitor.extensions import app  # noqa: E402
from switch_monitor.routes import cluster as cluster_routes  # noqa: E402
from switch_monitor.routes import main as main_routes  # noqa: E402


@pytest.fixture(autouse=True)
def no_real_snmp_for_port_diagnosis(monkeypatch):
    """Точечный опрос проблемных портов не должен ходить в сеть из тестов; нужные тесты подставляют свои данные."""
    from switch_monitor import monitoring
    monkeypatch.setattr(monitoring, "fetch_port_diag", lambda sw, ports, **kwargs: {})


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Каждый тест получает новую БД и не трогает monitor.db разработчика."""
    path = tmp_path / "monitor-test.db"
    for module in (config, db, incidents, monitoring, cluster, cluster_routes, main_routes,
                   operations, backups, syslog_service):
        monkeypatch.setattr(module, "DB_PATH", str(path), raising=False)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    monkeypatch.setattr(backups, "BACKUP_DIR", str(backup_dir))
    monkeypatch.setattr(backups, "_backup_loop_state",
                        {"last_attempt": "", "last_success": "", "last_error": ""})
    monkeypatch.setattr(operations, "_LAST_DATABASE_CHECK", None)
    monkeypatch.setattr(runtime, "_background_started", False)
    state._TASKS.clear()
    monkeypatch.setattr(cluster, "_cluster_role_cache", {"role": "UNKNOWN", "ts": 0.0})
    monkeypatch.setattr(cluster, "_cluster_switchover_in_progress", False)
    syslog_service.reset_syslog_state()
    network.FDB_CACHE.clear()
    network.SW_MACS.clear()
    network.FDB_SKIP.clear()
    monkeypatch.setattr(topology_map, "switch_macs", lambda sw: set())
    monkeypatch.setattr(topology_map, "_DISCOVERY", {
        "running": False, "last_run": "", "last_error": "", "duration_ms": 0,
        "neighbors": 0, "links": 0, "unknown": 0, "devices": 0,
        "errors": 0, "skipped": 0, "fdb_cached": 0, "details": [],
    })
    db.init_db()
    app.config.update(TESTING=True)
    return path


@pytest.fixture
def client():
    return app.test_client()


@pytest.fixture
def auth_headers():
    token = base64.b64encode(b"tester:test-password").decode("ascii")
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def switch_factory():
    def create(name="Test switch", ip="192.0.2.10", check_type="snmp", **values):
        columns = {
            "name": name,
            "ip": ip,
            "check_type": check_type,
            "enabled": 1,
            "status": "unknown",
            "watch_ports": "3,4,8",
            "port_state": "{}",
            **values,
        }
        names = ",".join(columns)
        placeholders = ",".join("?" for _ in columns)
        db.q(
            f"INSERT INTO switches({names}) VALUES({placeholders})",
            tuple(columns.values()),
        )
        row = db.q(
            "SELECT * FROM switches WHERE name=? AND ip=? ORDER BY id DESC LIMIT 1",
            (name, ip), one=True,
        )
        return dict(row)

    return create


@pytest.fixture
def live_server(isolated_db):
    """HTTP-сервер без фонового SNMP-цикла для настоящих браузерных проверок."""
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
