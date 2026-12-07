"""Flask-приложение и его базовые настройки."""
import secrets
from flask import Flask
import os
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import TRUST_PROXY_HOPS


def apply_proxy_fix(flask_app, hops):
    """Доверяет ровно `hops` ближайшим прокси: IP клиента, схема и Host из X-Forwarded-*."""
    if hops > 0:
        flask_app.wsgi_app = ProxyFix(flask_app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)
    return flask_app


app = Flask(__name__)
_sk = os.environ.get("SECRET_KEY", "")
app.secret_key = _sk if _sk and _sk != "change-me-please" else secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
apply_proxy_fix(app, TRUST_PROXY_HOPS)
