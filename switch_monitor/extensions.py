"""Flask-приложение и его базовые настройки."""
import secrets
from flask import Flask
import os

app = Flask(__name__)
_sk = os.environ.get("SECRET_KEY", "")
app.secret_key = _sk if _sk and _sk != "change-me-please" else secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
