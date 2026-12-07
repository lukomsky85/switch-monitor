"""Серверные сессии, совместимый Basic Auth, RBAC и CSRF-guard."""
from functools import wraps
from urllib.parse import urlparse

from flask import Response, g, jsonify, redirect, request, url_for

from .config import COOKIE_SECURE, TRUSTED_HOSTS
from . import ratelimit
from .extensions import app
from .ratelimit import AuthBusy
from .users import ROLE_LABELS, ROLE_LEVELS, SESSION_COOKIE, authenticate, session_user


@app.before_request
def csrf_guard():
    """Для cookie-сессий и Basic Auth проверяем браузерный источник изменяющего запроса."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    src = request.headers.get("Origin") or request.headers.get("Referer")
    if not src:
        # Браузер всегда шлёт Origin на POST. Если его нет, но Fetch Metadata прямо говорит
        # о чужом сайте — отклоняем; curl и скрипты (без Sec-Fetch-Site) по-прежнему проходят.
        if request.headers.get("Sec-Fetch-Site", "") in ("cross-site", "same-site"):
            return Response("Запрос отклонён (CSRF): межсайтовый запрос без Origin.", 403)
        return None
    host = (urlparse(src).netloc or "").lower()
    ok = {request.host.lower()} | TRUSTED_HOSTS
    fwd = request.headers.get("X-Forwarded-Host")
    if fwd:
        ok.add(fwd.split(",")[0].strip().lower())
    if host not in ok:
        return Response("Запрос отклонён (CSRF): чужой источник. Для reverse-proxy задайте TRUSTED_HOSTS.", 403)
    return None


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    # Директивы, не требующие переписывания inline-скриптов: защита от встраивания и подмены форм.
    response.headers.setdefault(
        "Content-Security-Policy",
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.endpoint in (
            "login", "account", "users_page", "audit_page", "operations_page",
            "api_operations_status", "api_database_check", "edit", "ports_diag",
            "syslog_page", "api_syslog_status", "config_export", "config_import",
            "healthz", "healthz_live", "healthz_ready", "topology_page", "api_topology"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def auth_context():
    user = getattr(g, "current_user", None)
    role = user["role"] if user else ""
    return {
        "current_user": user,
        "current_role_label": ROLE_LABELS.get(role, role),
        "can_operator": ROLE_LEVELS.get(role, 0) >= ROLE_LEVELS["operator"],
        "can_admin": ROLE_LEVELS.get(role, 0) >= ROLE_LEVELS["admin"],
    }


def safe_next_url(value):
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme or parsed.netloc or not value.startswith("/") or value.startswith("//"):
        return ""
    return value


def _unauthorized():
    if request.path.startswith("/api/"):
        response = jsonify(ok=False, err="Нужна авторизация")
        response.status_code = 401
        response.headers["WWW-Authenticate"] = 'Basic realm="Switch Monitor", charset="UTF-8"'
        return response
    if request.method in ("GET", "HEAD"):
        return redirect(url_for("login", next=safe_next_url(request.full_path.rstrip("?"))))
    response = Response("Нужна авторизация", 401)
    response.headers["WWW-Authenticate"] = 'Basic realm="Switch Monitor", charset="UTF-8"'
    return response


def cookie_secure():
    """Secure у cookie: по факту HTTPS (с учётом ProxyFix) либо принудительно через COOKIE_SECURE=1."""
    return COOKIE_SECURE or request.is_secure


def _too_many(busy=False):
    msg = ("Сервер занят проверкой паролей, повторите через несколько секунд" if busy
           else "Слишком много неудачных попыток входа. Повторите позже.")
    wait = "3" if busy else str(ratelimit.LOGIN_WINDOW_MINUTES * 60)
    if request.path.startswith("/api/"):
        response = jsonify(ok=False, err=msg)
        response.status_code = 429
    else:
        response = Response(msg, 429)
    response.headers["Retry-After"] = wait
    return response


def _forbidden():
    if request.path.startswith("/api/"):
        return jsonify(ok=False, err="Недостаточно прав для этого действия"), 403
    return Response("Недостаточно прав для этого действия", 403)


def _authenticate_request():
    if getattr(g, "current_user", None):
        return None
    token = request.cookies.get(SESSION_COOKIE, "")
    user = session_user(token)
    if user:
        g.current_user = user
        g.auth_method = "session"
        return None
    # Старые скрипты продолжают работать, но проверяются против таблицы пользователей.
    cred = request.authorization
    if cred and cred.type == "basic":
        name, ip = cred.username or "", request.remote_addr or ""
        if ratelimit.is_blocked(name, ip):    # до PBKDF2: заблокированные запросы дёшевы
            return _too_many()
        try:
            user = authenticate(name, cred.password or "")
        except AuthBusy:
            return _too_many(busy=True)
        if user:
            g.current_user = user
            g.auth_method = "basic"
            return None
        ratelimit.record_failure(name, ip)
    return _unauthorized()


def auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        denied = _authenticate_request()
        return denied if denied is not None else f(*args, **kwargs)
    return wrapper


def role(required, write_only=False):
    """Иерархия admin > operator > viewer; write_only оставляет GET доступным всем ролям."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            denied = _authenticate_request()
            if denied is not None:
                return denied
            if write_only and request.method in ("GET", "HEAD", "OPTIONS"):
                return f(*args, **kwargs)
            actual = ROLE_LEVELS.get(g.current_user["role"], 0)
            if actual < ROLE_LEVELS[required]:
                return _forbidden()
            return f(*args, **kwargs)
        return wrapper
    return decorator


admin_required = role("admin")
operator_required = role("operator")
