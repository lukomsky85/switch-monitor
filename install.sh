#!/usr/bin/env bash
# Установка Switch Monitor на Linux (Ubuntu/Debian/CentOS/Rocky/Alma) как службы systemd.
#
# Режимы:
#   sudo bash install.sh                              — интерактивное меню
#   sudo bash install.sh single [порт]                — одиночный узел
#   sudo bash install.sh master [порт]                — primary + keepalived, локальная БД
#   sudo bash install.sh slave MASTER_IP [порт]       — standby + HTTP-реплика локальной БД
#   sudo bash install.sh 5055                         — совместимость: порт → single
#   sudo bash install.sh uninstall                    — удаление службы
#
# NFS и sshfs больше не используются. Между узлами нужны TCP-порт приложения и VRRP.
# app.py, пакет switch_monitor/, gunicorn.conf.py и requirements.txt должны лежать рядом со скриптом.
set -euo pipefail

APP_NAME="switch-monitor"
APP_DIR="/opt/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
ENV_FILE="/etc/${APP_NAME}.env"
UNIT_FILE="/etc/systemd/system/${APP_NAME}.service"
APP_USER="switchmon"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEEPALIVED_DIR="/etc/keepalived"
KEEPALIVED_CONF="${KEEPALIVED_DIR}/keepalived.conf"
NOTIFY_SCRIPT="${KEEPALIVED_DIR}/switch-monitor-notify.sh"
CHECK_SCRIPT="${KEEPALIVED_DIR}/switch-monitor-check.sh"
CLUSTER_HELPER="/usr/local/sbin/switch-monitor-cluster-enable"
CLUSTER_ENABLE_UNIT="/etc/systemd/system/switch-monitor-cluster-enable.service"
CLUSTER_ENABLE_PATH="/etc/systemd/system/switch-monitor-cluster.path"
NEW_CLUSTER_SECRET=""
NEW_SNMPV3_KEY=""
NEW_VRRP_PASS=""

if [[ $EUID -ne 0 ]]; then
    echo "Запустите от root: sudo bash $0" >&2
    exit 1
fi

set_env() {
    local key="$1" val="$2"
    if grep -q "^${key}=" "${ENV_FILE}" 2>/dev/null; then
        sed -i "s|^${key}=.*|${key}=${val}|" "${ENV_FILE}"
    else
        echo "${key}=${val}" >> "${ENV_FILE}"
    fi
}

rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }

detect_iface() {
    ip route show default 2>/dev/null | awk '{print $5; exit}' || echo "eth0"
}

detect_ip() {
    local iface="$1"
    ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | head -1 || hostname -I 2>/dev/null | awk '{print $1}'
}

interactive_menu() {
    echo
    echo "Switch Monitor — выбор режима установки:"
    echo
    echo "  1) Одиночный узел (без кластера)                         — по умолчанию"
    echo "  2) Primary-узел кластера (локальная БД + keepalived)"
    echo "  3) Standby-узел кластера (локальная БД + HTTP-реплика)"
    echo "  4) Удалить установленную службу"
    echo
    read -rp "Ваш выбор [1-4]: " CHOICE
    case "$CHOICE" in
        1) MODE="single" ;;
        2) MODE="master" ;;
        3) MODE="slave"
           read -rp "IP primary-узла: " MASTER_IP
           [[ -z "$MASTER_IP" ]] && { echo "IP primary обязателен"; exit 1; }
           ;;
        4) MODE="uninstall" ;;
        *) echo "Неверный выбор"; exit 1 ;;
    esac
}

MODE="${1:-}"
MASTER_IP=""
PORT=""

if [[ -z "$MODE" ]]; then
    interactive_menu
elif [[ "$MODE" == "uninstall" ]]; then
    :
elif [[ "$MODE" =~ ^[0-9]+$ ]]; then
    PORT="$MODE"
    MODE="single"
elif [[ "$MODE" == "single" || "$MODE" == "master" ]]; then
    PORT="${2:-}"
elif [[ "$MODE" == "slave" ]]; then
    MASTER_IP="${2:-}"
    PORT="${3:-}"
    if [[ -z "$MASTER_IP" ]]; then
        read -rp "IP primary-узла: " MASTER_IP
        [[ -z "$MASTER_IP" ]] && { echo "IP primary обязателен"; exit 1; }
    fi
elif [[ "$MODE" == "ssh-slave" ]]; then
    echo "Режим ssh-slave удалён: SQLite нельзя надёжно размещать на sshfs." >&2
    echo "Используйте локальную БД с HTTP-репликацией: sudo bash install.sh slave MASTER_IP [порт]" >&2
    exit 1
else
    echo "Неизвестный режим: $MODE" >&2
    echo "Допустимо: single | master | slave MASTER_IP | uninstall | <порт>" >&2
    exit 1
fi

PORT="${PORT:-8080}"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "Порт должен быть числом 1-65535: $PORT" >&2
    exit 1
fi

if [[ "$MODE" == "uninstall" ]]; then
    systemctl disable --now "${APP_NAME}" 2>/dev/null || true
    systemctl disable --now "${APP_NAME}-cluster.path" 2>/dev/null || true
    systemctl stop "${APP_NAME}-cluster-enable.service" 2>/dev/null || true
    rm -f "${UNIT_FILE}" "${CLUSTER_ENABLE_UNIT}" "${CLUSTER_ENABLE_PATH}" "${CLUSTER_HELPER}"
    systemctl daemon-reload
    rm -rf "${APP_DIR}"
    echo "Служба и программа удалены."
    echo "Сохранены: ${DATA_DIR} и ${ENV_FILE} (удалите вручную, если не нужны)."
    echo "Конфигурация keepalived сохранена; health-check уведёт VIP в FAULT, пока приложение удалено."
    exit 0
fi

for f in app.py gunicorn.conf.py requirements.txt cluster_enable.py switch_monitor/__init__.py; do
    [[ -f "${SRC_DIR}/${f}" ]] || { echo "Не найден ${SRC_DIR}/${f}" >&2; exit 1; }
done

# ───────────────── системные пакеты ─────────────────
echo "==> Установка системных пакетов"
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    BASE_PKGS="python3 python3-venv python3-pip iputils-ping git"
    [[ "$MODE" == "master" || "$MODE" == "slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
    apt-get install -y $BASE_PKGS
elif command -v dnf >/dev/null 2>&1; then
    BASE_PKGS="python3 python3-pip iputils git"
    [[ "$MODE" == "master" || "$MODE" == "slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
    dnf install -y $BASE_PKGS
elif command -v yum >/dev/null 2>&1; then
    BASE_PKGS="python3 python3-pip iputils git"
    [[ "$MODE" == "master" || "$MODE" == "slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
    yum install -y $BASE_PKGS
else
    echo "Не найден apt/dnf/yum — установите python3, venv, ping, git вручную." >&2
    exit 1
fi

# ───────────────── пользователь и базовые каталоги ─────────────────
id -u "${APP_USER}" >/dev/null 2>&1 || \
    useradd --system --no-create-home --shell /usr/sbin/nologin "${APP_USER}"
mkdir -p "${APP_DIR}" "${DATA_DIR}"

echo "==> Копирование программы в ${APP_DIR}"
install -m 0644 "${SRC_DIR}/app.py" "${APP_DIR}/app.py"
install -m 0644 "${SRC_DIR}/gunicorn.conf.py" "${APP_DIR}/gunicorn.conf.py"
install -m 0644 "${SRC_DIR}/requirements.txt" "${APP_DIR}/requirements.txt"
# Пакет содержит Python-модули и файловые Jinja-шаблоны.
mkdir -p "${APP_DIR}/switch_monitor"
cp -a "${SRC_DIR}/switch_monitor/." "${APP_DIR}/switch_monitor/"
find "${APP_DIR}/switch_monitor" -type d -name __pycache__ -prune -exec rm -rf {} +
# Root-помощник находится вне APP_DIR: веб-пользователь не может изменить его код.
install -m 0755 "${SRC_DIR}/cluster_enable.py" "${CLUSTER_HELPER}"

cat > "${APP_DIR}/.gitignore" <<EOF
venv/
__pycache__/
*.pyc
*.db
*.db-wal
*.db-shm
monitor.db
EOF

DEFAULT_GIT_URL="https://github.com/lukomsky85/switch-monitor.git"
GIT_URL=""
if [[ -z "${GIT_REPO_URL:-}" ]]; then
    read -rp "URL git-репозитория [${DEFAULT_GIT_URL}; пусто — использовать его]: " GIT_URL
    GIT_URL="${GIT_URL:-${DEFAULT_GIT_URL}}"
else
    GIT_URL="${GIT_REPO_URL}"
fi
if [[ -n "$GIT_URL" ]]; then
    echo "==> Настройка git-репозитория: ${GIT_URL}"
    cd "${APP_DIR}"
    [[ -d .git ]] || git init -q
    if git remote get-url origin >/dev/null 2>&1; then
        git remote set-url origin "$GIT_URL"
    else
        git remote add origin "$GIT_URL"
    fi
    GIT_BR="${GIT_BRANCH:-main}"
    if [[ -z "${GIT_BRANCH:-}" ]]; then
        read -rp "Ветка [main]: " GIT_BR
        GIT_BR="${GIT_BR:-main}"
    fi
    # Публичный HTTPS-репозиторий не требует токена; интерактивные запросы отключены.
    GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never SSH_ASKPASS_REQUIRE=never \
        git fetch origin "$GIT_BR" 2>&1 | head -5 || echo "  (fetch не удался — можно повторить позже)"
    if ! git rev-parse HEAD >/dev/null 2>&1; then
        if git rev-parse --verify "origin/${GIT_BR}^{commit}" >/dev/null 2>&1; then
            # HEAD сразу совпадает с remote: первое обновление будет чистым fast-forward.
            git checkout -q -B "$GIT_BR" --track "origin/$GIT_BR"
        else
            git add -A
            git -c user.email="install@$(hostname)" -c user.name="install" commit -q -m "initial install"
        fi
    fi
    cd "${SRC_DIR}"
    echo "✔ Git настроен: ${GIT_URL}, ветка ${GIT_BR}"
else
    echo "  (git-репозиторий не настроен — автообновление недоступно)"
fi

echo "==> Виртуальное окружение и зависимости"
[[ -d "${APP_DIR}/venv" ]] || python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip >/dev/null
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt"

# ───────────────── базовый файл настроек (до cluster-шагов) ─────────────────
NEW_PASS=""
if [[ ! -f "${ENV_FILE}" ]]; then
    NEW_PASS="$(rand 14)"
    cat > "${ENV_FILE}" <<EOF
PORT=${PORT}
WEB_USER=admin
WEB_PASS=${NEW_PASS}
SECRET_KEY=$(rand 40)
DB_PATH=${DATA_DIR}/monitor.db
EOF
    chmod 600 "${ENV_FILE}"
else
    set_env "PORT" "${PORT}"
fi
if ! grep -q '^SNMPV3_KEY=' "${ENV_FILE}"; then
    NEW_SNMPV3_KEY="$(rand 48)"
    set_env "SNMPV3_KEY" "${NEW_SNMPV3_KEY}"
fi
CUR_PORT="$(grep -E '^PORT=' "${ENV_FILE}" | cut -d= -f2)"

# ───────────────── миграция со старой общей БД ─────────────────
prepare_local_data() {
    echo "==> Подготовка локального хранилища ${DATA_DIR}"
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    if findmnt -M "${DATA_DIR}" >/dev/null 2>&1; then
        echo "   Обнаружено старое сетевое монтирование — отключаю NFS/sshfs."
        umount "${DATA_DIR}" || { echo "✖ Не удалось отмонтировать ${DATA_DIR}" >&2; exit 1; }
    fi
    if grep -q "${DATA_DIR}" /etc/fstab 2>/dev/null; then
        cp -a /etc/fstab /etc/fstab.switch-monitor.bak
        sed -i "\|${DATA_DIR}|d" /etc/fstab
        echo "   Старые записи монтирования удалены из /etc/fstab (резервная копия рядом)."
    fi
    mkdir -p "${DATA_DIR}"
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}"
}

configure_cluster() {
    local role="$1" peer="${2:-}"
    if [[ "$role" == "master" && -z "$peer" ]]; then
        peer="${CLUSTER_PEER_IP:-}"
        if [[ -z "$peer" ]]; then
            read -rp "IP standby-узла (пусто — указать позже в CLUSTER_PEERS): " peer
        fi
    fi

    local secret="${CLUSTER_SECRET:-}"
    if [[ -z "$secret" && -f "${ENV_FILE}" ]]; then
        secret="$(grep -E '^CLUSTER_SECRET=' "${ENV_FILE}" | cut -d= -f2- || true)"
    fi
    if [[ -z "$secret" && "$role" == "master" ]]; then
        secret="$(rand 48)"
        NEW_CLUSTER_SECRET="$secret"
    fi
    if [[ -z "$secret" && "$role" == "slave" ]]; then
        read -rsp "CLUSTER_SECRET с primary-узла: " secret
        echo
    fi
    if [[ ${#secret} -lt 16 ]]; then
        echo "✖ CLUSTER_SECRET должен содержать не меньше 16 символов и совпадать на обоих узлах" >&2
        exit 1
    fi

    set_env "CLUSTER_ENABLED" "1"
    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_PEERS" "$([[ -n "$peer" ]] && echo "http://${peer}:${PORT}" || true)"
    set_env "CLUSTER_SECRET" "${secret}"
    if [[ "$role" == "slave" ]]; then
        local snmp_key="${SNMPV3_KEY:-}"
        if [[ -z "$snmp_key" ]]; then
            read -rsp "SNMPV3_KEY с primary-узла: " snmp_key
            echo
        fi
        if [[ ${#snmp_key} -lt 16 ]]; then
            echo "✖ SNMPV3_KEY должен содержать не меньше 16 символов и совпадать на обоих узлах" >&2
            exit 1
        fi
        set_env "SNMPV3_KEY" "${snmp_key}"
    fi
    set_env "CLUSTER_REPLICATION_INTERVAL" "${CLUSTER_REPLICATION_INTERVAL:-30}"
    set_env "CLUSTER_REPLICATION_TIMEOUT" "${CLUSTER_REPLICATION_TIMEOUT:-60}"
    set_env "CLUSTER_ROLE_FILE" "/run/switch-monitor/cluster-role"
    set_env "CLUSTER_SWITCHOVER_FILE" "${DATA_DIR}/cluster-switchover"
    set_env "PYTHONUNBUFFERED" "1"

    if [[ "$role" == "master" ]] && grep -q "^${DATA_DIR}[[:space:]]" /etc/exports 2>/dev/null; then
        sed -i "\|^${DATA_DIR}[[:space:]]|d" /etc/exports
        command -v exportfs >/dev/null 2>&1 && exportfs -ra || true
        echo "   Старый NFS-экспорт ${DATA_DIR} удалён."
    fi
    echo "✔ Кластер: локальная БД, HTTP-репликация, роль от keepalived"
}

prepare_local_data
if [[ "$MODE" == "master" ]]; then
    configure_cluster "master"
elif [[ "$MODE" == "slave" ]]; then
    configure_cluster "slave" "$MASTER_IP"
else
    set_env "CLUSTER_ENABLED" "0"
    set_env "PYTHONUNBUFFERED" "1"
fi

chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"
chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}"
chmod 600 "${ENV_FILE}"

# ───────────────── keepalived: VIP, роль и health-check ─────────────────
setup_keepalived() {
    local role="$1" iface local_ip priority
    iface="${KEEPALIVED_INTERFACE:-$(detect_iface)}"
    local_ip="$(detect_ip "$iface")"
    if [[ "$role" == "master" ]]; then priority="100"; else priority="90"; fi

    echo
    echo "==> Настройка keepalived и VIP"
    if [[ -z "${KEEPALIVED_INTERFACE:-}" ]]; then
        read -rp "Сетевой интерфейс [${iface}]: " IFCUST
        iface="${IFCUST:-$iface}"
    fi
    VIP="${VIP:-}"
    if [[ -z "$VIP" ]]; then
        read -rp "VIP кластера (например ${local_ip%.*}.100): " VIP
    fi
    [[ -z "$VIP" ]] && { echo "✖ VIP обязателен для кластера" >&2; exit 1; }
    NETMASK="${NETMASK:-}"
    if [[ -z "$NETMASK" ]]; then
        read -rp "VIP netmask в битах [24]: " NETMASK
        NETMASK="${NETMASK:-24}"
    fi

    VRRP_PASS="${VRRP_PASS:-}"
    if [[ -z "$VRRP_PASS" && "$role" == "master" ]]; then
        VRRP_PASS="$(rand 8)"
        NEW_VRRP_PASS="$VRRP_PASS"
    elif [[ -z "$VRRP_PASS" ]]; then
        read -rp "Пароль VRRP с primary-узла: " VRRP_PASS
    fi
    [[ ${#VRRP_PASS} -ge 1 ]] || { echo "✖ Пароль VRRP обязателен" >&2; exit 1; }

    mkdir -p "${KEEPALIVED_DIR}"
    cat > "${NOTIFY_SCRIPT}" <<EOF
#!/bin/sh
# keepalived: INSTANCE name STATE priority
set -eu
STATE="\${3:-BACKUP}"
ROLE_DIR="/run/switch-monitor"
umask 022
# Каталог принадлежит root: пользователь службы не может подложить симлинк под временный файл.
install -d -m 0755 -o root -g root "\$ROLE_DIR"
TMP=\$(mktemp "\$ROLE_DIR/.cluster-role.XXXXXX")
printf '%s\n' "\$STATE" > "\$TMP"
chmod 0644 "\$TMP"
mv -f "\$TMP" "\$ROLE_DIR/cluster-role"
logger -t switch-monitor "VRRP ${APP_NAME}: \$STATE"
EOF

    cat > "${CHECK_SCRIPT}" <<EOF
#!/bin/sh
# Возврат 1 временно уводит текущий MASTER в FAULT для планового switchover.
REQUEST="${DATA_DIR}/cluster-switchover"
if [ -f "\$REQUEST" ]; then
    NOW=\$(date +%s)
    MTIME=\$(stat -c %Y "\$REQUEST" 2>/dev/null || echo 0)
    if [ "\$MTIME" -gt 0 ] && [ \$((NOW - MTIME)) -lt 10 ]; then
        exit 1
    fi
    rm -f "\$REQUEST"
fi
/usr/bin/python3 - "${CUR_PORT}" <<'PY'
import sys
import urllib.request
try:
    url = "http://127.0.0.1:" + sys.argv[1] + "/healthz/ready"
    with urllib.request.urlopen(url, timeout=2) as response:
        sys.exit(0 if response.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
EOF
    chmod 0755 "${NOTIFY_SCRIPT}" "${CHECK_SCRIPT}"
    # Роль хранится в /run/switch-monitor (root:root): пользователь службы только читает её.
    install -d -m 0755 -o root -g root /run/switch-monitor
    [[ -f /run/switch-monitor/cluster-role ]] || printf 'BACKUP\n' > /run/switch-monitor/cluster-role
    chmod 0644 /run/switch-monitor/cluster-role
    # /run — tmpfs: после перезагрузки каталог и безопасное начальное состояние создаёт systemd-tmpfiles.
    printf 'd /run/switch-monitor 0755 root root -\nf /run/switch-monitor/cluster-role 0644 root root - BACKUP\n' \
        > /etc/tmpfiles.d/switch-monitor.conf
    rm -f "${DATA_DIR}/cluster-role"

    cat > "${KEEPALIVED_CONF}" <<EOF
# Сгенерировано install.sh для Switch Monitor.
# state BACKUP + nopreempt на обоих узлах: восстановившийся узел не забирает VIP назад.
global_defs {
    router_id $(hostname)
}
vrrp_script switch_monitor_health {
    script "${CHECK_SCRIPT}"
    interval 2
    timeout 2
    fall 2
    rise 2
}
vrrp_instance VI_1 {
    state BACKUP
    interface ${iface}
    virtual_router_id ${VRRP_ROUTER_ID:-51}
    priority ${priority}
    advert_int 1
    nopreempt
    authentication {
        auth_type PASS
        auth_pass ${VRRP_PASS}
    }
    virtual_ipaddress {
        ${VIP}/${NETMASK}
    }
    track_script {
        switch_monitor_health
    }
    notify "${NOTIFY_SCRIPT}"
}
EOF
    sysctl -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true
    if ! grep -q "net.ipv4.ip_nonlocal_bind=1" /etc/sysctl.conf 2>/dev/null; then
        echo "net.ipv4.ip_nonlocal_bind=1" >> /etc/sysctl.conf
    fi
    systemctl enable keepalived 2>/dev/null || true
    systemctl restart keepalived
    echo "✔ keepalived: priority=${priority}, VIP=${VIP}/${NETMASK}, iface=${iface}"
}

# ───────────────── служба systemd ─────────────────
cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=Switch Monitor (мониторинг свичей + Telegram + local-replica cluster)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
EnvironmentFile=${ENV_FILE}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/venv/bin/gunicorn -c ${APP_DIR}/gunicorn.conf.py app:app
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR} ${APP_DIR}
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

# Веб-приложение создаёт только JSON-request. Root-служба запускается через path-unit.
cat > "${CLUSTER_ENABLE_UNIT}" <<EOF
[Unit]
Description=Switch Monitor one-click primary cluster setup
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${CLUSTER_HELPER}
TimeoutStartSec=900
EOF

cat > "${CLUSTER_ENABLE_PATH}" <<EOF
[Unit]
Description=Watch for Switch Monitor cluster setup requests

[Path]
PathExists=${DATA_DIR}/cluster-enable.request
Unit=${APP_NAME}-cluster-enable.service

[Install]
WantedBy=multi-user.target
EOF

rm -f "${DATA_DIR}/cluster-enable.request"
systemctl daemon-reload
systemctl enable --now "${APP_NAME}-cluster.path" >/dev/null
systemctl enable "${APP_NAME}" >/dev/null
systemctl restart "${APP_NAME}"
sleep 2

if [[ "$MODE" == "master" || "$MODE" == "slave" ]]; then
    setup_keepalived "$MODE"
fi

# ───────────────── итог ─────────────────
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
if systemctl is-active --quiet "${APP_NAME}"; then
    echo "✔ Служба запущена."
else
    echo "✖ Служба не запустилась. Смотрите: journalctl -u ${APP_NAME} -n 50 --no-pager" >&2
    exit 1
fi
if [[ "$MODE" == "master" || "$MODE" == "slave" ]] && ! systemctl is-active --quiet keepalived; then
    echo "✖ keepalived не запущен: journalctl -u keepalived -n 50 --no-pager" >&2
    exit 1
fi

echo
echo "─────────────────────────────────────────────"
echo " Режим установки: ${MODE}"
echo "─────────────────────────────────────────────"
echo " Адрес узла: http://${IP:-<ip>}:${CUR_PORT}"
if [[ "$MODE" == "master" || "$MODE" == "slave" ]]; then
    echo " Кластер:    локальная SQLite + HTTP-репликация; VIP=${VIP}/${NETMASK}"
    echo " Роль:       назначает keepalived; standby работает read-only"
fi
if [[ -n "${NEW_PASS}" ]]; then
    echo " Логин:      admin"
    echo " Пароль:     ${NEW_PASS}   (записан в ${ENV_FILE})"
else
    echo " Логин и пароль — в ${ENV_FILE} (при обновлении не менялись)"
fi
if [[ -n "${NEW_CLUSTER_SECRET}" ]]; then
    echo
    echo " CLUSTER_SECRET для standby: ${NEW_CLUSTER_SECRET}"
fi
if [[ "$MODE" == "master" && -n "${NEW_SNMPV3_KEY}" ]]; then
    echo " SNMPV3_KEY для standby:    ${NEW_SNMPV3_KEY}"
fi
if [[ -n "${NEW_VRRP_PASS}" ]]; then
    echo " Пароль VRRP для standby:    ${NEW_VRRP_PASS}"
fi
if [[ "$MODE" == "slave" && -n "${NEW_PASS}" ]]; then
    echo " ВАЖНО: до первой реплики задайте начальные WEB_USER/WEB_PASS как на primary."
    echo " После снимка SQLite пользователи, роли и сессии синхронизируются автоматически."
fi

echo
echo " Управление:"
echo "   systemctl status ${APP_NAME}"
echo "   systemctl restart ${APP_NAME}"
echo "   journalctl -u ${APP_NAME} -f"
echo " Проверка:    curl http://127.0.0.1:${CUR_PORT}/healthz/ready"
echo " Кластер:     curl -u admin:ПАРОЛЬ http://127.0.0.1:${CUR_PORT}/api/cluster"
if [[ "$MODE" == "master" || "$MODE" == "slave" ]]; then
    echo
    echo " Между узлами откройте TCP/${CUR_PORT} и VRRP (IP protocol 112, не UDP/112)."
    echo " Свичи должны отправлять SNMP traps на VIP. Репликация по умолчанию — каждые 30 секунд."
    echo " При старом NFS/sshfs-монтировании оно отключено; резервная копия fstab: /etc/fstab.switch-monitor.bak"
fi
