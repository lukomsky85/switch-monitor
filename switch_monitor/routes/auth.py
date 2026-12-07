"""Вход, личная учётная запись, пользователи, роли и аудит."""
from datetime import datetime, timedelta
import os
import sqlite3

from flask import flash, g, jsonify, redirect, render_template, request, url_for

from ..audit import ACTIONS, READ_ACTIONS, audit_event, list_audit
from ..config import TS_FMT
from ..db import q
from ..extensions import app
from .. import ratelimit
from ..ratelimit import AuthBusy
from ..security import admin_required, auth, cookie_secure, safe_next_url
from ..users import (ROLE_LABELS, ROLES, SESSION_COOKIE, active_admin_count, authenticate,
                     change_password, create_session, create_user, list_sessions,
                     revoke_other_sessions, revoke_session, revoke_user_sessions, session_user,
                     update_user, user_by_id)

LOGIN_MAX_ATTEMPTS = ratelimit.LOGIN_MAX_ATTEMPTS          # читается при вызове: тесты подменяют значение
LOGIN_WINDOW_MINUTES = ratelimit.LOGIN_WINDOW_MINUTES
ACTION_LABELS = {
    "auth.login": "Успешный вход",
    "auth.login_failed": "Неудачный вход",
    "auth.logout": "Выход",
    "auth.password_change": "Смена пароля",
    "auth.sessions_revoked": "Завершение сессий",
    "user.create": "Создание пользователя",
    "user.edit": "Изменение пользователя",
    **{code: code for code in set(ACTIONS.values()) | set(READ_ACTIONS.values())},
}


def _login_key(username):
    return (username or "").strip().lower()[:64], request.remote_addr or ""


def _login_blocked(username):
    name, ip = _login_key(username)
    return ratelimit.is_blocked(name, ip, max_user=LOGIN_MAX_ATTEMPTS)


def _record_login_failure(username):
    name, ip = _login_key(username)
    ratelimit.record_failure(name, ip)
    audit_event("auth.login_failed", actor={"username": name or "unknown"},
                target="web-login", details={"reason": "invalid_credentials"}, ip=ip)


def _clear_login_failures(username):
    name, ip = _login_key(username)
    ratelimit.clear_failures(name, ip)


@app.route("/login", methods=["GET", "POST"])
def login():
    existing = session_user(request.cookies.get(SESSION_COOKIE, ""))
    if existing:
        g.current_user = existing
        return redirect(url_for("index"))
    next_url = safe_next_url(request.values.get("next", ""))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        if _login_blocked(username):
            return render_template("login.html", next_url=next_url, username=username,
                                   error=f"Слишком много неудачных попыток. Повторите через {LOGIN_WINDOW_MINUTES} мин."), 429
        try:
            user = authenticate(username, request.form.get("password", ""))
        except AuthBusy:
            return render_template("login.html", next_url=next_url, username=username,
                                   error="Сервер занят проверкой паролей. Повторите через несколько секунд."), 429
        if not user:
            _record_login_failure(username)
            return render_template("login.html", next_url=next_url, username=username,
                                   error="Неверный логин или пароль"), 401
        _clear_login_failures(username)
        token, expires = create_session(user, request.remote_addr or "", request.user_agent.string)
        audit_event("auth.login", actor=user, target="web-login", ip=request.remote_addr or "")
        response = redirect(next_url or url_for("index"))
        response.set_cookie(SESSION_COOKIE, token, expires=expires, httponly=True,
                            secure=cookie_secure(), samesite="Lax", path="/")
        return response
    return render_template("login.html", next_url=next_url, username="", error="")


@app.route("/logout", methods=["POST"])
@auth
def logout():
    audit_event("auth.logout", target="web-login", ip=request.remote_addr or "")
    revoke_session(request.cookies.get(SESSION_COOKIE, ""))
    response = redirect(url_for("login"))
    response.delete_cookie(SESSION_COOKIE, httponly=True, secure=cookie_secure(),
                           samesite="Lax", path="/")
    return response


@app.route("/account")
@auth
def account():
    return render_template("account.html", sessions=list_sessions(g.current_user["id"]),
                           current_session_id=g.current_user["session_id"]
                           if "session_id" in g.current_user.keys() else None)


@app.route("/account/password", methods=["POST"])
@auth
def account_password():
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    try:
        current_ok = authenticate(g.current_user["username"], current)
    except AuthBusy:
        flash("Сервер занят проверкой паролей. Повторите через несколько секунд")
        return redirect(url_for("account"))
    if not current_ok:
        flash("Текущий пароль указан неверно")
    elif new != request.form.get("password_confirm", ""):
        flash("Новый пароль и подтверждение не совпадают")
    else:
        try:
            change_password(g.current_user["id"], new)
        except ValueError as exc:
            flash(str(exc))
        else:
            revoke_other_sessions(g.current_user["id"], request.cookies.get(SESSION_COOKIE, ""))
            audit_event("auth.password_change", target=g.current_user["username"],
                        details={"other_sessions_revoked": True}, ip=request.remote_addr or "")
            flash("Пароль изменён; остальные сессии завершены")
    return redirect(url_for("account"))


@app.route("/account/sessions/revoke-others", methods=["POST"])
@auth
def account_revoke_others():
    revoke_other_sessions(g.current_user["id"], request.cookies.get(SESSION_COOKIE, ""))
    audit_event("auth.sessions_revoked", target=g.current_user["username"],
                details={"scope": "others"}, ip=request.remote_addr or "")
    flash("Остальные сессии завершены")
    return redirect(url_for("account"))


@app.route("/users")
@admin_required
def users_page():
    users = q("SELECT u.*,(SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id "
              "AND s.expires_at>datetime('now','localtime') "
              "AND s.absolute_expires_at>datetime('now','localtime')) active_sessions "
              "FROM users u ORDER BY u.username COLLATE NOCASE")
    return render_template("users.html", users=users, roles=ROLES, role_labels=ROLE_LABELS,
                           audit=list_audit(100), action_labels=ACTION_LABELS)


@app.route("/users/create", methods=["POST"])
@admin_required
def user_create():
    username = request.form.get("username", "").strip()
    role = request.form.get("role", "viewer")
    try:
        user = create_user(username, request.form.get("password", ""), role)
    except sqlite3.IntegrityError:
        flash("Пользователь с таким логином уже существует")
    except ValueError as exc:
        flash(str(exc))
    else:
        audit_event("user.create", target=user["username"],
                    details={"role": role}, ip=request.remote_addr or "")
        flash(f"Пользователь {user['username']} создан")
    return redirect(url_for("users_page"))


@app.route("/users/<int:user_id>/edit", methods=["POST"])
@admin_required
def user_edit(user_id):
    user = user_by_id(user_id)
    if not user:
        flash("Пользователь не найден")
        return redirect(url_for("users_page"))
    role = request.form.get("role", user["role"])
    enabled = bool(request.form.get("enabled"))
    password = request.form.get("password", "")
    if user_id == g.current_user["id"] and (not enabled or role != "admin"):
        flash("Нельзя отключить свою учётную запись или снять с неё роль администратора")
        return redirect(url_for("users_page"))
    if user["role"] == "admin" and user["enabled"] and (role != "admin" or not enabled) \
            and active_admin_count(exclude_id=user_id) == 0:
        flash("В системе должен остаться хотя бы один активный администратор")
        return redirect(url_for("users_page"))
    try:
        updated = update_user(user_id, role, enabled, password)
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("users_page"))
    if password or not enabled or role != user["role"]:
        revoke_user_sessions(user_id)
    audit_event("user.edit", target=updated["username"],
                details={"role": role, "enabled": enabled, "password_changed": bool(password)},
                ip=request.remote_addr or "")
    flash(f"Пользователь {updated['username']} обновлён")
    return redirect(url_for("users_page"))


@app.route("/users/<int:user_id>/revoke-sessions", methods=["POST"])
@admin_required
def user_revoke_sessions(user_id):
    user = user_by_id(user_id)
    if not user:
        flash("Пользователь не найден")
    else:
        revoke_user_sessions(user_id)
        audit_event("auth.sessions_revoked", target=user["username"],
                    details={"scope": "all"}, ip=request.remote_addr or "")
        flash(f"Все сессии пользователя {user['username']} завершены")
    return redirect(url_for("users_page"))


@app.route("/audit")
@admin_required
def audit_page():
    action = request.args.get("action", "").strip()[:100]
    username = request.args.get("username", "").strip()[:64]
    rows = list_audit(request.args.get("limit", "250"), action, username)
    return render_template("audit.html", audit=rows, action_labels=ACTION_LABELS,
                           selected_action=action, selected_username=username)


@app.route("/api/auth/me")
@auth
def api_auth_me():
    return jsonify(ok=True, user={"id": g.current_user["id"], "username": g.current_user["username"],
                                  "role": g.current_user["role"], "role_label": ROLE_LABELS[g.current_user["role"]]},
                   auth_method=g.auth_method)
