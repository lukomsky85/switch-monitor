#!/usr/bin/env python3
"""Привилегированное включение primary-узла Switch Monitor.

Запускается только root-службой systemd после появления request-файла.
Веб-приложение не передаёт helper'у командную строку и не записывает его код.
"""

import fcntl
import ipaddress
import json
import os
import pwd
import re
import secrets
import socket
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

APP_NAME = "switch-monitor"
APP_USER = "switchmon"
TEST_ROOT = os.environ.get("SWITCH_MONITOR_TEST_ROOT", "").rstrip("/")
SKIP_SYSTEM = os.environ.get("CLUSTER_ENABLE_SKIP_SYSTEM") == "1"


def rooted(path):
    return TEST_ROOT + path if TEST_ROOT else path


ENV_FILE = rooted("/etc/switch-monitor.env")
DATA_DIR = rooted("/var/lib/switch-monitor")
# Файл роли лежит в каталоге root: пользователь службы не может подложить симлинк под временный файл,
# который keepalived-скрипт (root) пишет и chmod-ит.
ROLE_DIR = rooted("/run/switch-monitor")
TMPFILES_CONF = rooted("/etc/tmpfiles.d/switch-monitor.conf")
KEEPALIVED_DIR = rooted("/etc/keepalived")
HELPER_LOG_TAG = "switch-monitor-cluster-enable"
REQUEST_FILE = os.path.join(DATA_DIR, "cluster-enable.request")
STATUS_FILE = os.path.join(DATA_DIR, "cluster-enable-status.json")
LOCK_FILE = os.path.join(DATA_DIR, ".cluster-enable.lock")
NOTIFY_SCRIPT = os.path.join(KEEPALIVED_DIR, "switch-monitor-notify.sh")
CHECK_SCRIPT = os.path.join(KEEPALIVED_DIR, "switch-monitor-check.sh")
KEEPALIVED_CONF = os.path.join(KEEPALIVED_DIR, "keepalived.conf")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def app_owner():
    try:
        entry = pwd.getpwnam(APP_USER)
        return entry.pw_uid, entry.pw_gid
    except KeyError:
        return None


def atomic_write(path, content, mode=0o600, owner=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if owner is not None:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_status(state, message, **extra):
    data = {"state": state, "message": message, "updated": now(), **extra}
    atomic_write(STATUS_FILE, json.dumps(data, ensure_ascii=False) + "\n",
                 mode=0o640, owner=app_owner())


def read_request():
    fd = os.open(REQUEST_FILE, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16384:
            raise ValueError("некорректный request-файл")
        raw = os.read(fd, 16385)
    finally:
        os.close(fd)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("request должен быть JSON-объектом")
    return data


def read_env():
    values = {}
    try:
        with open(ENV_FILE, encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.lstrip().startswith("#"):
                    key, value = line.rstrip("\n").split("=", 1)
                    values[key] = value
    except FileNotFoundError:
        pass
    return values


def update_env(values):
    lines = []
    try:
        with open(ENV_FILE, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        pass
    remaining = dict(values)
    output = []
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            key = line.split("=", 1)[0]
            if key in remaining:
                output.append(f"{key}={remaining.pop(key)}\n")
                continue
        output.append(line)
    output.extend(f"{key}={value}\n" for key, value in remaining.items())
    atomic_write(ENV_FILE, "".join(output), mode=0o600)


def detect_interface():
    result = subprocess.run(["ip", "route", "show", "default"], check=True,
                            capture_output=True, text=True, timeout=10)
    parts = result.stdout.split()
    if "dev" in parts:
        return parts[parts.index("dev") + 1]
    raise RuntimeError("не удалось определить сетевой интерфейс; укажите его явно")


def validate_request(data, env):
    try:
        vip = ipaddress.IPv4Address(str(data.get("vip", "")).strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError("VIP должен быть корректным IPv4-адресом") from exc
    if vip.is_unspecified or vip.is_loopback or vip.is_multicast:
        raise ValueError("VIP должен быть unicast-адресом локальной сети")
    try:
        prefix = int(data.get("prefix", 24))
        router_id = int(data.get("router_id", 51))
    except (TypeError, ValueError) as exc:
        raise ValueError("prefix и VRID должны быть числами") from exc
    if not 1 <= prefix <= 32:
        raise ValueError("маска VIP должна быть в диапазоне 1–32")
    if not 1 <= router_id <= 255:
        raise ValueError("VRID должен быть в диапазоне 1–255")
    iface = str(data.get("interface", "")).strip() or detect_interface()
    if not IFACE_RE.fullmatch(iface):
        raise ValueError("некорректное имя сетевого интерфейса")
    peer = str(data.get("peer_ip", "")).strip()
    if peer:
        try:
            peer_addr = ipaddress.IPv4Address(peer)
        except ipaddress.AddressValueError as exc:
            raise ValueError("IP standby должен быть корректным IPv4-адресом") from exc
        if peer_addr == vip:
            raise ValueError("IP standby не должен совпадать с VIP")
        peer = str(peer_addr)
    try:
        port = int(env.get("PORT", "8080"))
    except ValueError as exc:
        raise ValueError("PORT в switch-monitor.env должен быть числом") from exc
    if not 1 <= port <= 65535:
        raise ValueError("PORT в switch-monitor.env вне диапазона")
    return {"vip": str(vip), "prefix": prefix, "router_id": router_id,
            "interface": iface, "peer_ip": peer, "port": port}


def run(cmd, timeout=120):
    try:
        return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=timeout)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"команда {cmd[0]} завершилась с кодом {exc.returncode}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"команда {cmd[0]} превысила время ожидания") from exc


def install_keepalived():
    if SKIP_SYSTEM:
        return
    exec_path = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin"])
    if shutil.which("keepalived", path=exec_path):
        return
    if Path("/usr/bin/apt-get").exists() or Path("/bin/apt-get").exists():
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        try:
            subprocess.run(["apt-get", "update", "-y"], check=True, capture_output=True,
                           text=True, timeout=600, env=env)
            subprocess.run(["apt-get", "install", "-y", "keepalived"], check=True,
                           capture_output=True, text=True, timeout=600, env=env)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("не удалось установить пакет keepalived") from exc
    elif Path("/usr/bin/dnf").exists():
        run(["dnf", "install", "-y", "keepalived"], timeout=600)
    elif Path("/usr/bin/yum").exists():
        run(["yum", "install", "-y", "keepalived"], timeout=600)
    else:
        raise RuntimeError("keepalived не установлен, а поддерживаемый пакетный менеджер не найден")


def random_alnum(length):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def write_keepalived(config, env):
    secret = env.get("CLUSTER_SECRET", "")
    if len(secret) < 16:
        secret = secrets.token_urlsafe(48)
    vrrp_pass = env.get("VRRP_PASS", "")[:8] or random_alnum(8)
    peer_url = f"http://{config['peer_ip']}:{config['port']}" if config["peer_ip"] else env.get("CLUSTER_PEERS", "")
    role_file = os.path.join(ROLE_DIR, "cluster-role")
    switchover_file = os.path.join(DATA_DIR, "cluster-switchover")

    notify = f"""#!/bin/sh
set -eu
STATE=\"${{3:-BACKUP}}\"
ROLE_DIR=\"{ROLE_DIR}\"
umask 022
install -d -m 0755 -o root -g root \"$ROLE_DIR\"
TMP=$(mktemp \"$ROLE_DIR/.cluster-role.XXXXXX\")
printf '%s\\n' \"$STATE\" > \"$TMP\"
chmod 0644 \"$TMP\"
mv -f \"$TMP\" \"$ROLE_DIR/cluster-role\"
logger -t switch-monitor \"VRRP {APP_NAME}: $STATE\"
"""
    check = f"""#!/bin/sh
REQUEST=\"{switchover_file}\"
if [ -f \"$REQUEST\" ]; then
    NOW=$(date +%s)
    MTIME=$(stat -c %Y \"$REQUEST\" 2>/dev/null || echo 0)
    if [ \"$MTIME\" -gt 0 ] && [ $((NOW - MTIME)) -lt 10 ]; then
        exit 1
    fi
    rm -f \"$REQUEST\"
fi
/usr/bin/python3 - \"{config['port']}\" <<'PY'
import sys
import urllib.request
try:
    with urllib.request.urlopen(\"http://127.0.0.1:\" + sys.argv[1] + \"/healthz/ready\", timeout=2) as response:
        sys.exit(0 if response.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
"""
    keepalived = f"""# Сгенерировано Switch Monitor. Роль назначает только keepalived.
global_defs {{
    router_id {socket.gethostname()}
}}
vrrp_script switch_monitor_health {{
    script \"{CHECK_SCRIPT}\"
    interval 2
    timeout 2
    fall 2
    rise 2
}}
vrrp_instance VI_1 {{
    state BACKUP
    interface {config['interface']}
    virtual_router_id {config['router_id']}
    priority 100
    advert_int 1
    nopreempt
    authentication {{
        auth_type PASS
        auth_pass {vrrp_pass}
    }}
    virtual_ipaddress {{
        {config['vip']}/{config['prefix']}
    }}
    track_script {{
        switch_monitor_health
    }}
    notify \"{NOTIFY_SCRIPT}\"
}}
"""
    atomic_write(NOTIFY_SCRIPT, notify, mode=0o755)
    atomic_write(CHECK_SCRIPT, check, mode=0o755)
    atomic_write(KEEPALIVED_CONF, keepalived, mode=0o600)
    os.makedirs(ROLE_DIR, mode=0o755, exist_ok=True)
    atomic_write(role_file, "BACKUP\n", mode=0o644)
    os.makedirs(os.path.dirname(TMPFILES_CONF), exist_ok=True)
    # /run — tmpfs: пересоздаём каталог и безопасное начальное состояние при каждой загрузке.
    atomic_write(TMPFILES_CONF, "d /run/switch-monitor 0755 root root -\n"
                 "f /run/switch-monitor/cluster-role 0644 root root - BACKUP\n", mode=0o644)
    return {
        "CLUSTER_ENABLED": "1",
        "CLUSTER_NODE_ID": socket.gethostname(),
        "CLUSTER_PEERS": peer_url,
        "CLUSTER_SECRET": secret,
        "CLUSTER_REPLICATION_INTERVAL": env.get("CLUSTER_REPLICATION_INTERVAL", "30"),
        "CLUSTER_REPLICATION_TIMEOUT": env.get("CLUSTER_REPLICATION_TIMEOUT", "60"),
        "CLUSTER_ROLE_FILE": role_file,
        "CLUSTER_SWITCHOVER_FILE": switchover_file,
        "VRRP_PASS": vrrp_pass,
        "VIP": config["vip"],
        "NETMASK": str(config["prefix"]),
        "KEEPALIVED_INTERFACE": config["interface"],
        "PYTHONUNBUFFERED": "1",
    }


def enable_cluster():
    try:
        request = read_request()
    finally:
        try:
            os.unlink(REQUEST_FILE)
        except FileNotFoundError:
            pass
    write_status("running", "Проверка параметров и настройка keepalived…")
    env = read_env()
    if env.get("CLUSTER_ENABLED") == "1":
        raise RuntimeError("кластер уже включён; повторная настройка через эту кнопку отключена")
    config = validate_request(request, env)
    install_keepalived()
    env_values = write_keepalived(config, env)
    if not SKIP_SYSTEM:
        run(["systemctl", "enable", "keepalived"])
        run(["systemctl", "restart", "keepalived"])
    # Включаем кластерный режим приложения только после успешного запуска VRRP.
    update_env(env_values)
    write_status("success", "Кластер включён. Перезапускаю Switch Monitor…",
                 vip=config["vip"], prefix=config["prefix"], restarting=not SKIP_SYSTEM)
    if not SKIP_SYSTEM:
        time.sleep(2)
        run(["systemctl", "restart", APP_NAME])
        write_status("success", "Кластер включён, Switch Monitor перезапущен.",
                     vip=config["vip"], prefix=config["prefix"], restarting=False)


def main():
    if os.geteuid() != 0:
        raise RuntimeError("помощник должен запускаться от root через systemd")
    Path(DATA_DIR).mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "a+", encoding="ascii") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("другая операция включения кластера уже выполняется") from exc
        enable_cluster()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = str(exc)[:500] or exc.__class__.__name__
        try:
            write_status("error", "Не удалось включить кластер: " + message)
        except Exception:
            pass
        print(f"{HELPER_LOG_TAG}: {message}", file=sys.stderr)
        sys.exit(1)
