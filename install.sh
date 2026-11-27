#!/usr/bin/env bash
# Установка Switch Monitor на Linux (Ubuntu/Debian/CentOS/Rocky/Alma) как службы systemd.
#
# Режимы:
#   sudo bash install.sh                              — интерактивное меню (выбор режима)
#   sudo bash install.sh single [порт]                — одиночный узел (без кластера)
#   sudo bash install.sh master [порт]                — мастер-узел кластера (NFS-сервер + keepalived MASTER)
#   sudo bash install.sh slave MASTER_IP [порт]       — слейв-узел (NFS-клиент + keepalived BACKUP)
#   sudo bash install.sh 5055                         — совместимо со старым синтаксисом (порт → single)
#   sudo bash install.sh uninstall                    — удаление
#
# Файлы app.py и requirements.txt должны лежать рядом со скриптом.
set -euo pipefail

APP_NAME="switch-monitor"
APP_DIR="/opt/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
ENV_FILE="/etc/${APP_NAME}.env"
UNIT_FILE="/etc/systemd/system/${APP_NAME}.service"
APP_USER="switchmon"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEEPALIVED_CONF="/etc/keepalived/keepalived.conf"

if [[ $EUID -ne 0 ]]; then
    echo "Запустите от root: sudo bash $0" >&2
    exit 1
fi

# ───────────────── helpers ─────────────────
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

# ───────────────── интерактивное меню ─────────────────
interactive_menu() {
    echo
    echo "Switch Monitor — выбор режима установки:"
    echo
    echo "  1) Одиночный узел (без кластера)                        — по умолчанию"
    echo "  2) Мастер-узел кластера (NFS-сервер + keepalived MASTER)"
    echo "  3) Слейв-узел кластера   (NFS-клиент + keepalived BACKUP)"
    echo "  4) Удалить установленную службу"
    echo
    read -rp "Ваш выбор [1-4]: " CHOICE
    case "$CHOICE" in
        1) MODE="single" ;;
        2) MODE="master" ;;
        3) MODE="slave"
           read -rp "IP мастер-узла: " MASTER_IP
           [[ -z "$MASTER_IP" ]] && { echo "IP мастера обязателен"; exit 1; } ;;
        4) MODE="uninstall" ;;
        *) echo "Неверный выбор"; exit 1 ;;
    esac
}

# ───────────────── разбор аргументов ─────────────────
MODE="${1:-}"
MASTER_IP=""
PORT=""

if [[ -z "$MODE" ]]; then
    interactive_menu
elif [[ "$MODE" == "uninstall" ]]; then
    : # обработка ниже
elif [[ "$MODE" =~ ^[0-9]+$ ]]; then
    # Старый синтаксис: sudo bash install.sh 8080 → single на порту 8080
    PORT="$MODE"
    MODE="single"
elif [[ "$MODE" == "single" ]]; then
    PORT="${2:-}"
elif [[ "$MODE" == "master" ]]; then
    PORT="${2:-}"
elif [[ "$MODE" == "slave" ]]; then
    MASTER_IP="${2:-}"
    PORT="${3:-}"
    if [[ -z "$MASTER_IP" ]]; then
        read -rp "IP мастер-узла: " MASTER_IP
        [[ -z "$MASTER_IP" ]] && { echo "IP мастера обязателен"; exit 1; }
    fi
else
    echo "Неизвестный режим: $MODE" >&2
    echo "Допустимо: single | master | slave MASTER_IP | uninstall | <порт>" >&2
    exit 1
fi

PORT="${PORT:-8080}"
if ! [[ "$PORT" =~ ^[0-9]+$ ]]; then
    echo "Порт должен быть числом: $PORT" >&2
    exit 1
fi

# ───────────────── удаление ─────────────────
if [[ "$MODE" == "uninstall" ]]; then
    systemctl disable --now "${APP_NAME}" 2>/dev/null || true
    rm -f "${UNIT_FILE}"
    systemctl daemon-reload
    rm -rf "${APP_DIR}"
    echo "Служба и программа удалены."
    echo "Сохранены: ${DATA_DIR} и ${ENV_FILE} (удалите вручную, если не нужны)."
    echo "NFS-export и keepalived НЕ тронуты — удалите вручную при необходимости:"
    echo "  sudo sed -i '\\|${DATA_DIR}|d' /etc/exports && sudo exportfs -ra"
    echo "  sudo apt remove --purge -y nfs-kernel-server keepalived  # если ставил этот скрипт"
    exit 0
fi

for f in app.py requirements.txt; do
    [[ -f "${SRC_DIR}/${f}" ]] || { echo "Не найден ${SRC_DIR}/${f}" >&2; exit 1; }
done

# ───────────────── системные пакеты ─────────────────
echo "==> Установка системных пакетов"
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    BASE_PKGS="python3 python3-venv python3-pip iputils-ping git"
    [[ "$MODE" == "master" ]] && BASE_PKGS="$BASE_PKGS nfs-kernel-server"
    [[ "$MODE" == "slave"  ]] && BASE_PKGS="$BASE_PKGS nfs-common"
    [[ "$MODE" == "master" || "$MODE" == "slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
    apt-get install -y $BASE_PKGS
elif command -v dnf >/dev/null 2>&1; then
    BASE_PKGS="python3 python3-pip iputils git"
    [[ "$MODE" == "master" ]] && BASE_PKGS="$BASE_PKGS nfs-utils"
    [[ "$MODE" == "slave"  ]] && BASE_PKGS="$BASE_PKGS nfs-utils"
    [[ "$MODE" == "master" || "$MODE" == "slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
    dnf install -y $BASE_PKGS
elif command -v yum >/dev/null 2>&1; then
    BASE_PKGS="python3 python3-pip iputils git"
    [[ "$MODE" == "master" ]] && BASE_PKGS="$BASE_PKGS nfs-utils"
    [[ "$MODE" == "slave"  ]] && BASE_PKGS="$BASE_PKGS nfs-utils"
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
install -m 0644 "${SRC_DIR}/requirements.txt" "${APP_DIR}/requirements.txt"

# ───────────────── .gitignore + git init (опционально) ─────────────────
cat > "${APP_DIR}/.gitignore" <<EOF
venv/
__pycache__/
*.pyc
*.db
*.db-wal
*.db-shm
monitor.db
EOF

# Спрашиваем про git-репозиторий (для автообновления)
GIT_URL=""
if [[ -z "${GIT_REPO_URL:-}" ]]; then
    read -rp "URL git-репозитория для автообновления (пусто — пропустить): " GIT_URL
else
    GIT_URL="${GIT_REPO_URL}"
fi
if [[ -n "$GIT_URL" ]]; then
    echo "==> Настройка git-репозитория: ${GIT_URL}"
    cd "${APP_DIR}"
    if [[ ! -d .git ]]; then
        git init -q
    fi
    # Настраиваем remote
    if git remote get-url origin >/dev/null 2>&1; then
        git remote set-url origin "$GIT_URL"
    else
        git remote add origin "$GIT_URL"
    fi
    # Branch
    read -rp "Ветка [main]: " GIT_BR
    GIT_BR="${GIT_BR:-main}"
    git fetch origin "$GIT_BR" 2>&1 | head -5 || echo "  (fetch не удался — можно повторить позже)"
    # Если локального коммита нет — делаем initial commit чтобы pull работал
    if ! git rev-parse HEAD >/dev/null 2>&1; then
        git add -A
        git -c user.email="install@$(hostname)" -c user.name="install" commit -q -m "initial install"
    fi
    cd -
    echo "✔ Git настроен: ${GIT_URL} ветка ${GIT_BR}"
    echo "  Проверка обновлений: в UI → Настройки → «Обновление через Git»"
else
    echo "  (git-репозиторий не настроен — автообновление недоступно)"
fi

echo "==> Виртуальное окружение и зависимости"
[[ -d "${APP_DIR}/venv" ]] || python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip >/dev/null
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt"

# ───────────────── кластер: мастер ─────────────────
setup_master() {
    echo "==> Настройка мастер-узла кластера (NFS-сервер)"
    # Останавливаем сервис, если работает — чтобы не держать БД
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    # Каталог данных уже создан выше. Если на нём уже смонтирован NFS — это странно для мастера
    if findmnt -t nfs -n "${DATA_DIR}" >/dev/null 2>&1; then
        echo "⚠ ${DATA_DIR} уже смонтирован как NFS-клиент — этот узел уже слейв."
        echo "  Сначала sudo umount ${DATA_DIR} и удалите строку из /etc/fstab."
        exit 1
    fi
    # Права
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}"
    # Экспорт в /etc/exports
    if ! grep -q "^${DATA_DIR} " /etc/exports 2>/dev/null; then
        echo "${DATA_DIR}  *(rw,sync,no_subtree_check,no_root_squash)" >> /etc/exports
        echo "   добавлен экспорт в /etc/exports"
    else
        echo "   экспорт ${DATA_DIR} уже в /etc/exports"
    fi
    exportfs -ra
    systemctl enable --now nfs-kernel-server 2>/dev/null || systemctl enable --now nfs-server 2>/dev/null || true
    # Env-переменные кластера
    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_HEARTBEAT_TTL" "60"
    set_env "CLUSTER_HEARTBEAT_INTERVAL" "15"
    set_env "PYTHONUNBUFFERED" "1"
    echo "✔ Мастер: ${DATA_DIR} экспортирован по NFS. CLUSTER_NODE_ID=$(hostname)"
}

# ───────────────── кластер: слейв ─────────────────
setup_slave() {
    local master="$1"
    echo "==> Настройка слейв-узла (мастер: ${master})"
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    # Проверяем доступность NFS-экспорта на мастере
    if ! showmount -e "$master" >/dev/null 2>&1; then
        echo "✖ Не удалось получить список NFS-экспортов с ${master}." >&2
        echo "  Возможные причины:" >&2
        echo "   - мастер ещё не настроен (запустите install.sh master на нём)" >&2
        echo "   - фаерволл на мастере блокирует NFS (2049/tcp, 111/tcp)" >&2
        echo "   - NFS-сервер не запущен" >&2
        exit 1
    fi
    # Проверим, что мастер отдаёт именно наш DATA_DIR
    if ! showmount -e "$master" 2>/dev/null | grep -q "${DATA_DIR}"; then
        echo "⚠ На мастере ${master} не найден экспорт ${DATA_DIR}."
        echo "  Доступные экспорты:"
        showmount -e "$master" 2>/dev/null | head -10
        read -rp "Продолжить с другим путём экспорта? [y/N]: " OK
        [[ "$OK" =~ ^[yY] ]] || exit 1
    fi
    # Если уже смонтирован — не трогаем
    if findmnt -t nfs -n "${DATA_DIR}" >/dev/null 2>&1; then
        echo "   ${DATA_DIR} уже смонтирован по NFS — пропускаю монтирование"
    else
        # Бэкап локальных данных, если там есть monitor.db
        if [[ -f "${DATA_DIR}/monitor.db" ]]; then
            local backup="${DATA_DIR}.local-backup.$(date +%Y%m%d-%H%M%S)"
            echo "   Найдена локальная БД — бэкап в ${backup}"
            mv "${DATA_DIR}" "${backup}"
            mkdir -p "${DATA_DIR}"
        fi
        # Монтируем
        echo "   Монтирую ${master}:${DATA_DIR} → ${DATA_DIR}"
        mount -t nfs -o rw,soft,timeo=30,retrans=2 "${master}:${DATA_DIR}" "${DATA_DIR}"
        # В /etc/fstab для постоянства
        if ! grep -q "${master}:${DATA_DIR}" /etc/fstab 2>/dev/null; then
            echo "${master}:${DATA_DIR} ${DATA_DIR} nfs rw,soft,timeo=30,retrans=2 0 0" >> /etc/fstab
            echo "   добавлено в /etc/fstab"
        fi
    fi
    # Права (NFS-сервер мастера должен отдавать с no_root_squash, чтобы switchmon мог писать)
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}" 2>/dev/null || \
        echo "   (chown пропущен — NFS-экспорт может не поддерживать смену владельца)"
    # Env-переменные кластера
    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_HEARTBEAT_TTL" "60"
    set_env "CLUSTER_HEARTBEAT_INTERVAL" "15"
    set_env "PYTHONUNBUFFERED" "1"
    echo "✔ Слейв: NFS смонтирован с ${master}. CLUSTER_NODE_ID=$(hostname)"
}

# ───────────────── кластер: keepalived ─────────────────
setup_keepalived() {
    local role="$1"   # master | slave
    local iface
    iface="$(detect_iface)"
    local local_ip
    local_ip="$(detect_ip "$iface")"
    local state priority
    if [[ "$role" == "master" ]]; then
        state="MASTER"
        priority="100"
    else
        state="BACKUP"
        priority="90"
    fi
    echo
    echo "==> Настройка keepalived (роль: ${state})"
    read -rp "Сетевой интерфейс [${iface}]: " IFCUST
    iface="${IFCUST:-$iface}"
    read -rp "VIP (виртуальный IP для кластера, например ${local_ip%.*}.100): " VIP
    if [[ -z "$VIP" ]]; then
        echo "✖ VIP обязателен для кластера" >&2
        exit 1
    fi
    read -rp "VIP netmask в битах [24]: " NETMASK
    NETMASK="${NETMASK:-24}"
    # auth_pass — случайный, одинаков на всех узлах; спросим
    read -rp "Пароль VRRP (одинаковый на всех узлах кластера) [auto]: " VRRP_PASS
    VRRP_PASS="${VRRP_PASS:-$(rand 8)}"
    cat > "${KEEPALIVED_CONF}" <<EOF
# Сгенерировано install.sh для Switch Monitor (роль: ${state})
# nopreempt: после failover VIP НЕ возвращается автоматически на восстановившийся
# мастер — чтобы VIP и Switch Monitor primary всегда были на одном узле.
# Ручное переключение: POST /api/cluster/switchover на текущем primary,
# затем подождать ~60 сек (или перезапустить keepalived на нужном узле).
vrrp_instance VI_1 {
    state ${state}
    interface ${iface}
    virtual_router_id 51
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
}
EOF
    # Включаем IP forwarding для VRRP (если выключен)
    sysctl -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true
    if ! grep -q "net.ipv4.ip_nonlocal_bind=1" /etc/sysctl.conf 2>/dev/null; then
        echo "net.ipv4.ip_nonlocal_bind=1" >> /etc/sysctl.conf
    fi
    systemctl enable keepalived 2>/dev/null || true
    systemctl restart keepalived
    echo "✔ keepalived: state=${state}, priority=${priority}, VIP=${VIP}/${NETMASK}, iface=${iface}"
    echo "   пароль VRRP: ${VRRP_PASS} (запомните — такой же нужен на других узлах)"
}

# ───────────────── запуск кластерных шагов ─────────────────
if [[ "$MODE" == "master" ]]; then
    setup_master
elif [[ "$MODE" == "slave" ]]; then
    setup_slave "$MASTER_IP"
fi

# ───────────────── права на данные ─────────────────
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"
chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}" 2>/dev/null || true

# ───────────────── файл настроек ─────────────────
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
    sed -i "s/^PORT=.*/PORT=${PORT}/" "${ENV_FILE}"
fi
CUR_PORT="$(grep -E '^PORT=' "${ENV_FILE}" | cut -d= -f2)"

# ───────────────── служба systemd ─────────────────
cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=Switch Monitor (мониторинг свичей + Telegram + cluster)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
EnvironmentFile=${ENV_FILE}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/venv/bin/python ${APP_DIR}/app.py
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR} ${APP_DIR}
# ping без root: CAP_NET_RAW
# SNMP trap listener на UDP/162: CAP_NET_BIND_SERVICE (порт < 1024)
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${APP_NAME}" >/dev/null
systemctl restart "${APP_NAME}"
sleep 2

# ───────────────── keepalived для кластера ─────────────────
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
echo
echo "─────────────────────────────────────────────"
echo " Режим установки: ${MODE}"
echo "─────────────────────────────────────────────"
if [[ "$MODE" == "single" ]]; then
    echo " Адрес:     http://${IP:-<ip>}:${CUR_PORT}"
elif [[ "$MODE" == "master" ]]; then
    echo " Адрес:     http://${IP:-<ip>}:${CUR_PORT}   (этот узел — мастер)"
    echo " VIP:       см. keepalived выше (свичи шлют traps на VIP)"
    echo " NFS:       экспортирует ${DATA_DIR} по NFS — слейвы монтируют"
    echo " Следующий шаг: установите слейв командой"
    echo "   sudo bash install.sh slave ${IP:-<ip-мастера>}"
elif [[ "$MODE" == "slave" ]]; then
    echo " Адрес:     http://${IP:-<ip>}:${CUR_PORT}   (этот узел — слейв, standby)"
    echo " NFS:       смонтирован с ${MASTER_IP}:${DATA_DIR}"
    echo " Статус:    standby. Станет PRIMARY через ~60 сек после отказа мастера."
fi
echo
if [[ -n "${NEW_PASS}" ]]; then
    echo " Логин:     admin"
    echo " Пароль:    ${NEW_PASS}   (записан в ${ENV_FILE})"
else
    echo " Логин и пароль — в ${ENV_FILE} (при обновлении не менялись)"
fi
echo
echo " Управление:"
echo "   systemctl status ${APP_NAME}"
echo "   systemctl restart ${APP_NAME}"
echo "   journalctl -u ${APP_NAME} -f"
echo " Проверка:    curl http://127.0.0.1:${CUR_PORT}/healthz"
echo " Кластер:     curl -u admin:ПАРОЛЬ http://127.0.0.1:${CUR_PORT}/api/cluster"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    echo
    echo " Включён ufw — откройте порты:"
    echo "   ufw allow ${CUR_PORT}/tcp   # веб-интерфейс"
    echo "   ufw allow 162/udp           # SNMP traps"
    if [[ "$MODE" == "master" ]]; then
        echo "   ufw allow 2049/tcp          # NFS (для слейвов)"
        echo "   ufw allow 111/tcp           # rpcbind (для NFS)"
        echo "   ufw allow 112/udp           # VRRP (keepalived)"
    fi
    if [[ "$MODE" == "slave" ]]; then
        echo "   ufw allow 112/udp           # VRRP (keepalived)"
    fi
fi
if [[ "$MODE" == "master" || "$MODE" == "slave" ]]; then
    echo
    echo " Кластерный статус в журнале:"
    echo "   journalctl -u ${APP_NAME} -n 5 --no-pager | grep cluster"
    echo " Должно появиться: 'cluster: узел <hostname> — PRIMARY' (мастер) или 'STANDBY' (слейв)"
fi
