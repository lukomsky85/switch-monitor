#!/usr/bin/env python3
"""Точка запуска Switch Monitor.

Реализация находится в пакете ``switch_monitor``: конфигурация, БД, доменные
сервисы и веб-маршруты разделены по отдельным модулям.
"""
# Импорт регистрирует guards, Jinja-функции и все существующие endpoint'ы.
from switch_monitor import bootstrap  # noqa: F401
from switch_monitor.config import PORT, WEB_PASS, WEB_USER
from switch_monitor.extensions import app
from switch_monitor.runtime import start_background_threads


if __name__ == "__main__":
    if WEB_PASS in ("admin", ""):
        print("⚠ ВНИМАНИЕ: пароль по умолчанию (admin). Задайте WEB_PASS или используйте install.sh.")
    start_background_threads()
    print(f"Switch Monitor: http://0.0.0.0:{PORT}  (логин {WEB_USER})")
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)
