"""Неинтерактивные Git-обновления, предпросмотр и откат."""
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from .backups import create_backup
from .cluster import _cluster_get, _cluster_post, cluster_am_i_primary
from .config import APP_DIR, CLUSTER_ENABLED, CLUSTER_PEERS, DB_PATH
from .db import get_settings, now
from .notifications import notify
from .state import task_heartbeat

UPDATE_STATE_FILE = os.environ.get(
    "UPDATE_STATE_FILE", os.path.join(os.path.dirname(DB_PATH), "update-state.json"))


_GIT_URL_CREDENTIALS = re.compile(r"\b((?:https?|ssh)://)[^\s/@]+@")


def _git_redact(text):
    """Не отдаёт в UI логины, пароли или токены, встроенные в URL remote."""
    return _GIT_URL_CREDENTIALS.sub(r"\1", text or "")


def _git_run(args, timeout=30):
    """Неинтерактивный git: публичный HTTPS работает без токена и без диалогов."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["SSH_ASKPASS_REQUIRE"] = "never"
    try:
        cp = subprocess.run(["git"] + args, cwd=APP_DIR, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=timeout)
        return cp.returncode, _git_redact(cp.stdout.strip()), _git_redact(cp.stderr.strip())
    except Exception as e:  # noqa: BLE001
        return -1, "", _git_redact(str(e))


def git_is_repo():
    """True, если APP_DIR — git-репозиторий."""
    rc, _, _ = _git_run(["rev-parse", "--is-inside-work-tree"])
    return rc == 0


def git_current_commit():
    rc, commit, _ = _git_run(["rev-parse", "HEAD"], timeout=5)
    return commit if rc == 0 and re.fullmatch(r"[0-9a-f]{40}", commit) else ""


def git_rollback_info():
    """Локальная точка отката хранится вне Git и вне БД снимков."""
    try:
        with open(UPDATE_STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
        previous = state.get("previous", "")
        if not re.fullmatch(r"[0-9a-f]{40}", previous):
            raise ValueError
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"available": False}
    current = git_current_commit()
    rc, _, _ = _git_run(["cat-file", "-e", previous + "^{commit}"], timeout=5)
    return {
        "available": rc == 0 and bool(current) and current != previous,
        "previous": previous, "previous_short": previous[:8],
        "applied": state.get("applied", ""), "kind": state.get("kind", "update"),
    }


def _git_save_rollback(previous, current, kind):
    state = {"previous": previous, "current": current, "kind": kind, "applied": now()}
    fd, tmp = tempfile.mkstemp(prefix=".update-state-", dir=os.path.dirname(UPDATE_STATE_FILE))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, UPDATE_STATE_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def git_status_info():
    """Информация о репозитории для отображения в UI."""
    if not git_is_repo():
        return {"is_repo": False}
    info = {"is_repo": True}
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    info["branch"] = branch if rc == 0 else "?"
    rc, commit, _ = _git_run(["rev-parse", "--short", "HEAD"])
    info["commit"] = commit if rc == 0 else "?"
    rc, url, _ = _git_run(["remote", "get-url", "origin"])
    info["remote"] = url if rc == 0 else "(нет remote)"
    rc, dirty, _ = _git_run(["status", "--porcelain"])
    info["dirty"] = bool(dirty)
    info["dirty_files"] = dirty.split("\n")[:10] if dirty else []
    info["rollback"] = git_rollback_info()
    return info


def git_check_update():
    """Fetch без записи рабочего дерева + предпросмотр коммитов и diff."""
    if not git_is_repo():
        return {"available": False, "err": "не git-репозиторий"}
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    if rc != 0 or branch in ("HEAD", "?"):
        return {"available": False, "err": "detached HEAD — обновление невозможно"}
    rc, _, err = _git_run(["fetch", "origin", branch, "--quiet"], timeout=60)
    if rc != 0:
        return {"available": False, "err": f"fetch не удался: {err[:200]}"}
    rc, local, _ = _git_run(["rev-parse", "HEAD"])
    rc2, remote, _ = _git_run(["rev-parse", f"origin/{branch}"])
    if (rc != 0 or rc2 != 0 or not re.fullmatch(r"[0-9a-f]{40}", local or "")
            or not re.fullmatch(r"[0-9a-f]{40}", remote or "")):
        return {"available": False, "err": "не удалось получить HEAD"}
    if local == remote:
        return {"available": False, "up_to_date": True, "commit": local[:8], "branch": branch}

    # Автоматически обновляем только fast-forward; расхождение требует ручного разбора.
    rc, counts, err = _git_run(["rev-list", "--left-right", "--count", f"{local}...{remote}"])
    try:
        ahead, behind = (int(x) for x in counts.split())
    except (ValueError, TypeError):
        return {"available": False, "err": f"не удалось сравнить ветки: {err[:160]}"}
    if ahead:
        return {"available": False, "err": "локальная и удалённая ветки разошлись; "
                "автоматическое обновление заблокировано", "local": local[:8],
                "remote": remote[:8], "branch": branch, "commits_ahead": ahead,
                "commits_behind": behind}

    # Старый строковый список сохраняем для совместимости API, UI использует commit_details.
    rc, log, err = _git_run([
        "log", "--format=%H%x1f%h%x1f%aI%x1f%s", f"{local}..{remote}"])
    if rc != 0:
        return {"available": False, "err": f"не удалось прочитать коммиты: {err[:160]}"}
    commit_details = []
    for line in log.splitlines():
        parts = line.split("\x1f", 3)
        if len(parts) == 4:
            commit_details.append({"full": parts[0], "short": parts[1],
                                   "date": parts[2], "subject": parts[3]})
    if len(commit_details) != behind:
        return {"available": False, "err": "не удалось корректно построить список коммитов"}

    rc, raw_files, err = _git_run(["diff", "--name-status", "-z", local, remote])
    if rc != 0:
        return {"available": False, "err": f"не удалось построить список файлов: {err[:160]}"}
    changed_files = []
    parts = raw_files.split("\0")
    pos = 0
    while pos < len(parts) and parts[pos]:
        status = parts[pos]
        pos += 1
        try:
            if status[:1] in ("R", "C"):
                old_path, path = parts[pos], parts[pos + 1]
                pos += 2
                changed_files.append({"status": status, "path": path, "old_path": old_path})
            else:
                path = parts[pos]
                pos += 1
                changed_files.append({"status": status, "path": path})
        except IndexError:
            return {"available": False, "err": "не удалось разобрать список изменённых файлов"}
    rc, diffstat, err = _git_run(["diff", "--shortstat", local, remote])
    if rc != 0:
        return {"available": False, "err": f"не удалось получить diff: {err[:160]}"}
    paths = [f["path"] for f in changed_files]
    installer_files = [p for p in paths if p in ("install.sh", "cluster_enable.py")]
    return {
        "available": True,
        "local": local[:8], "remote": remote[:8], "remote_full": remote,
        "branch": branch,
        "commits_behind": behind,
        "commits": [f"{c['short']} {c['subject']}" for c in commit_details[:50]],
        "commit_details": commit_details[:50],
        "commits_truncated": max(0, behind - 50),
        "files": changed_files[:100],
        "files_count": len(changed_files),
        "files_truncated": max(0, len(changed_files) - 100),
        "diffstat": diffstat,
        "requirements_changed": "requirements.txt" in paths,
        "installer_files": installer_files,
    }


def git_apply_update(target_commit=None, rollback=False):
    """Атомарно переходит на указанный коммит; перед этим обязательно копирует БД."""
    if not git_is_repo():
        return False, "не git-репозиторий"
    rc, status, _ = _git_run(["status", "--porcelain"])
    if status:
        return False, f"локальные изменения — закоммитьте или сбросьте:\n{status[:200]}"
    rc, branch, _ = _git_run(["rev-parse", "--abbrev-ref", "HEAD"])
    if rc != 0 or branch in ("HEAD", "?"):
        return False, "detached HEAD — обновление невозможно"
    current = git_current_commit()
    if not current:
        return False, "не удалось определить текущий коммит"
    if not rollback:
        rc, _, err = _git_run(["fetch", "origin", branch, "--quiet"], timeout=60)
        if rc != 0:
            return False, f"git fetch не удался: {err[:200]}"
    if target_commit is None:
        rc, target_commit, _ = _git_run(["rev-parse", f"origin/{branch}"])
        if rc != 0:
            return False, "не удалось определить remote-коммит"
    if not re.fullmatch(r"[0-9a-f]{40}", target_commit or ""):
        return False, "некорректный целевой коммит"
    rc, _, err = _git_run(["cat-file", "-e", target_commit + "^{commit}"])
    if rc != 0:
        return False, f"целевой коммит недоступен: {err[:120]}"
    if current == target_commit:
        return True, f"узел уже на коммите {current[:8]}"
    try:
        backup = create_backup("manual", "pre-rollback" if rollback else "pre-update")
    except Exception as e:  # noqa: BLE001
        return False, f"резервная копия перед изменением кода не создана: {e}"
    command = ["reset", "--hard", target_commit] if rollback else ["merge", "--ff-only", target_commit]
    rc, out, err = _git_run(command, timeout=120)
    if rc != 0:
        return False, f"изменение кода не удалось: {err[:200]}"
    rc, diff, _ = _git_run(["diff", current, target_commit, "--name-only"])
    deps_msg = ""
    if "requirements.txt" in (diff or "").split("\n"):
        try:
            cp = subprocess.run([f"{APP_DIR}/venv/bin/pip", "install", "-r",
                                 f"{APP_DIR}/requirements.txt"],
                                capture_output=True, text=True, timeout=300)
            if cp.returncode != 0:
                _git_run(["reset", "--hard", current], timeout=30)
                return False, "pip install не удался; код возвращён к прежнему коммиту: " + cp.stderr[-300:]
            deps_msg = " (зависимости обновлены)"
        except Exception as e:  # noqa: BLE001
            _git_run(["reset", "--hard", current], timeout=30)
            return False, f"pip install ошибка: {e}; код возвращён к прежнему коммиту"
    _git_save_rollback(current, target_commit, "rollback" if rollback else "update")
    action = "откат" if rollback else "обновление"
    try:
        notify(f"🔄 Git-{action} применён{deps_msg}: {current[:8]} → {target_commit[:8]}")
    except Exception:  # noqa: BLE001
        pass
    return True, (f"{action} применён: {current[:8]} → {target_commit[:8]}{deps_msg}. "
                  f"Перезапуск через 2 сек. Копия БД: {backup['id']}")


def _cluster_wait_commit(peer, target, timeout=120, previous_started=""):
    """Ждёт новый worker: commit виден и до перезапуска, поэтому проверяем также started_at."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            info = r.json()
            restarted = bool(info.get("started_at")) and info.get("started_at") != previous_started
            if (r.status_code == 200 and info.get("db_ready") and restarted
                    and info.get("git_commit") == target):
                return True
        except Exception:  # noqa: BLE001 — во время перезапуска сосед временно недоступен
            pass
        time.sleep(2)
    return False


def git_apply_update_cluster(target_commit, rollback=False):
    """Сначала все standby, затем primary; везде фиксируется один и тот же коммит."""
    if not CLUSTER_ENABLED:
        return git_apply_update(target_commit, rollback=rollback)
    if not cluster_am_i_primary():
        return False, "общее обновление запускается только на primary"
    if not CLUSTER_PEERS:
        return False, "кластер включён, но не настроены соседние узлы"
    for peer in CLUSTER_PEERS:
        try:
            r = _cluster_get(peer, "/api/cluster/peer", timeout=(3, 5))
            info = r.json()
            node = info.get("node_id") or peer
            if r.status_code != 200 or not info.get("db_ready"):
                return False, f"{node} не готов; primary не изменён"
            if info.get("is_primary"):
                return False, f"{node} тоже PRIMARY (split-brain); обновление отменено"
            r = _cluster_post(peer, "/api/cluster/update/apply",
                              payload={"commit": target_commit, "rollback": rollback})
            result = r.json()
            if r.status_code != 200 or not result.get("ok"):
                return False, f"{node}: {result.get('err', 'ошибка обновления')}; primary не изменён"
            if not _cluster_wait_commit(peer, target_commit, previous_started=info.get("started_at", "")):
                return False, f"{node} не перезапустился на коммит {target_commit[:8]}; primary не изменён"
        except Exception as e:  # noqa: BLE001
            return False, f"обновление соседа {peer} не удалось: {e}; primary не изменён"
    ok, msg = git_apply_update(target_commit, rollback=rollback)
    return ok, "Все standby обновлены и проверены. Primary: " + msg


def _trigger_restart(delay=2):
    """SIGTERM текущему процессу: Gunicorn заменит worker, а systemd перезапустит python app.py."""
    def _kill():
        time.sleep(delay)
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            os._exit(0)
    threading.Thread(target=_kill, daemon=True).start()


def update_loop():
    """Периодическая проверка обновлений (если auto_update=1)."""
    time.sleep(120)   # стартуем через 2 минуты после запуска
    while True:
        task_heartbeat("updates")
        try:
            s = get_settings()
            if s.get("auto_update") == "1" and cluster_am_i_primary() and git_is_repo():
                info = git_check_update()
                if info.get("available"):
                    print(f"update: найдено {info['commits_behind']} новых коммитов, применяю...")
                    ok, msg = git_apply_update_cluster(info["remote_full"])
                    if ok:
                        _trigger_restart(2)
                        return   # поток завершается — процесс скоро перезапустится
                    else:
                        task_heartbeat("updates", msg)
                        print(f"update: не удалось применить: {msg}")
        except Exception as e:  # noqa: BLE001
            task_heartbeat("updates", str(e))
            print("update check error:", e)
        try:
            interval = max(1, int(get_settings().get("update_check_interval_h", "6")))
        except (ValueError, TypeError):
            interval = 6
        time.sleep(interval * 3600)
