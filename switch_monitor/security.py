"""Basic-аутентификация и защита веб-запросов от CSRF."""
from flask import Response
from flask import request
from functools import wraps
from urllib.parse import urlparse
import hmac
from .config import TRUSTED_HOSTS, WEB_PASS, WEB_USER
from .extensions import app

@app.before_request
def csrf_guard():
    """Авторизация Basic браузер подставляет сам, поэтому чужая страница могла бы слать POST от вашего имени.
    Браузеры всегда добавляют Origin/Referer к таким запросам — сверяем их с адресом, по которому открыта программа."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    src = request.headers.get("Origin") or request.headers.get("Referer")
    if not src:
        return None                           # curl / скрипты — не браузер
    host = (urlparse(src).netloc or "").lower()
    ok = {request.host.lower()} | TRUSTED_HOSTS
    fwd = request.headers.get("X-Forwarded-Host")
    if fwd:
        ok.add(fwd.split(",")[0].strip().lower())
    if host not in ok:
        return Response("Запрос отклонён (CSRF): чужой источник. Для reverse-proxy задайте TRUSTED_HOSTS.", 403)
    return None


def auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        cred = request.authorization
        if not cred or not (
            hmac.compare_digest((cred.username or "").encode(), WEB_USER.encode())
            and hmac.compare_digest((cred.password or "").encode(), WEB_PASS.encode())
        ):
            return Response("Нужна авторизация", 401,
                            {"WWW-Authenticate": 'Basic realm="Switch Monitor"'})
        return f(*a, **kw)
    return wrapper
