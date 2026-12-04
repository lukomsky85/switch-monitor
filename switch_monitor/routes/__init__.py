"""Регистрация всех маршрутов на общем Flask-приложении."""
from . import auth, main, ports, backups, cluster, settings, clients, incidents, analytics, operations, syslog  # noqa: F401
