#!/usr/bin/env bash
# Установка Switch Monitor на Linux (Ubuntu/Debian/CentOS/Rocky/Alma) как службы systemd.
#
# Режимы:
#   sudo bash install.sh                              — интерактивное меню (выбор режима)
#   sudo bash install.sh single [порт]                — одиночный узел (без кластера)
#   sudo bash install.sh master [порт]                — мастер-узел кластера (NFS + SSH + keepalived MASTER)
#   sudo bash install.sh slave MASTER_IP [порт]       — слейв через NFS + keepalived BACKUP
#   sudo bash install.sh ssh-slave MASTER_IP [порт]   — слейв через SSH/sshfs (проще NFS!) + keepalived BACKUP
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
           [[ -z "$MASTER_IP" ]] && { echo "IP мастера обязателен"; exit 1; }
           echo "Тип подключения:"
           echo "  1) NFS (стандартный, требует nfs-kernel-server на мастере)"
           echo "  2) SSH/sshfs (проще, работает через SSH порт 22)"
           read -rp "Выбор [1-2, по умолчанию 1]: " SLAVE_TYPE
           if [[ "${SLAVE_TYPE:-1}" == "2" ]]; then
               MODE="ssh-slave"
           fi
           ;;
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
elif [[ "$MODE" == "ssh-slave" ]]; then
    MASTER_IP="${2:-}"
    PORT="${3:-}"
    if [[ -z "$MASTER_IP" ]]; then
        read -rp "IP мастер-узла: " MASTER_IP
        [[ -z "$MASTER_IP" ]] && { echo "IP мастера обязателен"; exit 1; }
    fi
else
    echo "Неизвестный режим: $MODE" >&2
    echo "Допустимо: single | master | slave MASTER_IP | ssh-slave MASTER_IP | uninstall | <порт>" >&2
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
    [[ "$MODE" == "ssh-slave" ]] && BASE_PKGS="$BASE_PKGS sshfs"
    [[ "$MODE" == "master" || "$MODE" == "slave" || "$MODE" == "ssh-slave" ]] && BASE_PKGS="$BASE_PKGS keepalived"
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

# ───────────────── кластер: мастер (NFS + SSH) ─────────────────
setup_master() {
    echo "==> Настройка мастер-узла кластера"
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    if findmnt -t nfs -n "${DATA_DIR}" >/dev/null 2>&1 || findmnt -t fuse.sshfs -n "${DATA_DIR}" >/dev/null 2>&1; then
        echo "⚠ ${DATA_DIR} уже смонтирован — этот узел уже слейв."
        echo "  Сначала sudo umount ${DATA_DIR}"
        exit 1
    fi
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}"

    # ── NFS-экспорт ──
    echo "   Настройка NFS-экспорта..."
    # Создаём /etc/exports если файла нет
    touch /etc/exports
    # Перезаписываем файл если в нём только комментарии или он пустой
    if ! grep -q "^[^#]" /etc/exports 2>/dev/null; then
        echo "${DATA_DIR}  *(rw,sync,no_subtree_check,no_root_squash)" > /etc/exports
        echo "   /etc/exports создан заново (был пустой или только комментарии)"
    elif ! grep -q "^${DATA_DIR} " /etc/exports 2>/dev/null; then
        echo "${DATA_DIR}  *(rw,sync,no_subtree_check,no_root_squash)" >> /etc/exports
        echo "   добавлен экспорт в /etc/exports"
    else
        echo "   экспорт ${DATA_DIR} уже в /etc/exports"
    fi
    # Перезапускаем NFS сервер (не просто enable --now, а именно restart)
    systemctl enable nfs-kernel-server 2>/dev/null || systemctl enable nfs-server 2>/dev/null || true
    systemctl restart nfs-kernel-server 2>/dev/null || systemctl restart nfs-server 2>/dev/null || true
    sleep 1
    exportfs -ra 2>/dev/null || true
    # Проверяем что экспорт работает
    if showmount -e localhost 2>/dev/null | grep -q "${DATA_DIR}"; then
        echo "   ✔ NFS-экспорт работает: $(showmount -e localhost 2>/dev/null | grep ${DATA_DIR})"
    else
        echo "   ⚠ NFS-экспорт не виден в showmount — возможно нужен ребут"
        echo "   Проверьте: showmount -e localhost && systemctl status nfs-kernel-server"
    fi

    # ── Автоматически открываем фаерволл ──
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        echo "   Открытие портов NFS в ufw..."
        ufw allow 2049/tcp 2>/dev/null || true
        ufw allow 2049/udp 2>/dev/null || true
        ufw allow 111/tcp  2>/dev/null || true
        ufw allow 111/udp  2>/dev/null || true
        ufw allow 20048/tcp 2>/dev/null || true   # mountd
        echo "   ✔ Порты NFS открыты в ufw (2049, 111, 20048)"
    fi

    # ── SSH для sshfs-слейвов ──
    # SSH обычно уже работает, но убедимся что switchmon может принимать SSH
    # (нужен для альтернативного режима ssh-slave)
    if ! id "${APP_USER}" >/dev/null 2>&1; then
        :  # пользователь создан выше
    fi
    # Создаём SSH-ключ для root (для sshfs mount от root)
    if [[ ! -f /root/.ssh/id_ed25519 ]]; then
        ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N "" -q 2>/dev/null || true
    fi

    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_HEARTBEAT_TTL" "60"
    set_env "CLUSTER_HEARTBEAT_INTERVAL" "15"
    set_env "PYTHONUNBUFFERED" "1"
    echo "✔ Мастер настроен: NFS + SSH готовы для подключения слейвов"
    echo "   Слейв через NFS:     sudo bash install.sh slave $(hostname -I | awk '{print $1}')"
    echo "   Слейв через SSH:     sudo bash install.sh ssh-slave $(hostname -I | awk '{print $1}')"
}

# ───────────────── кластер: слейв (NFS) ─────────────────
setup_slave() {
    local master="$1"
    echo "==> Настройка слейв-узла через NFS (мастер: ${master})"
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    # Проверяем доступность NFS
    echo "   Проверка NFS на мастере..."
    if ! showmount -e "$master" >/dev/null 2>&1; then
        echo "✖ NFS на мастере ${master} недоступен." >&2
        echo "  Диагностика на мастере:" >&2
        echo "    showmount -e localhost" >&2
        echo "    systemctl status nfs-kernel-server" >&2
        echo "    cat /etc/exports" >&2
        echo "  Или используйте SSH вместо NFS:" >&2
        echo "    sudo bash install.sh ssh-slave ${master}" >&2
        exit 1
    fi
    if ! showmount -e "$master" 2>/dev/null | grep -q "${DATA_DIR}"; then
        echo "⚠ На мастере не найден экспорт ${DATA_DIR}."
        echo "  Доступные экспорты:"
        showmount -e "$master" 2>/dev/null | head -10
        echo ""
        echo "  Используйте SSH вместо NFS:"
        echo "    sudo bash install.sh ssh-slave ${master}"
        read -rp "Продолжить с NFS? [y/N]: " OK
        [[ "$OK" =~ ^[yY] ]] || exit 1
    fi
    if findmnt -t nfs -n "${DATA_DIR}" >/dev/null 2>&1; then
        echo "   ${DATA_DIR} уже смонтирован по NFS — пропускаю"
    else
        if [[ -f "${DATA_DIR}/monitor.db" ]]; then
            local backup="${DATA_DIR}.local-backup.$(date +%Y%m%d-%H%M%S)"
            echo "   Бэкап локальной БД → ${backup}"
            mv "${DATA_DIR}" "${backup}"
            mkdir -p "${DATA_DIR}"
        fi
        echo "   Монтирую NFS..."
        if ! mount -t nfs -o rw,soft,timeo=30,retrans=2 "${master}:${DATA_DIR}" "${DATA_DIR}"; then
            echo "✖ Монтирование NFS не удалось!" >&2
            echo "  Диагностика:" >&2
            echo "    nc -zv ${master} 2049 -w 5   (проверка порта NFS)" >&2
            echo "    nc -zv ${master} 111  -w 5   (проверка rpcbind)" >&2
            echo "  На мастере проверьте фаерволл:" >&2
            echo "    sudo ufw status" >&2
            echo "  Или используйте SSH (проще, без NFS):" >&2
            echo "    sudo bash install.sh ssh-slave ${master}" >&2
            exit 1
        fi
        if ! grep -q "${master}:${DATA_DIR}" /etc/fstab 2>/dev/null; then
            echo "${master}:${DATA_DIR} ${DATA_DIR} nfs rw,soft,timeo=30,retrans=2 0 0" >> /etc/fstab
        fi
    fi
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}" 2>/dev/null || true
    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_HEARTBEAT_TTL" "60"
    set_env "CLUSTER_HEARTBEAT_INTERVAL" "15"
    set_env "PYTHONUNBUFFERED" "1"
    echo "✔ Слейв (NFS): смонтирован с ${master}"
}

# ───────────────── кластер: слейв (SSH/sshfs — альтернатива NFS) ─────────────────
setup_ssh_slave() {
    local master="$1"
    echo "==> Настройка слейв-узла через SSH/sshfs (мастер: ${master})"
    echo "   sshfs проще NFS: работает через SSH (порт 22), не нужны nfs-kernel-server, rpcbind, exportfs"
    systemctl stop "${APP_NAME}" 2>/dev/null || true
    # Устанавливаем sshfs
    if command -v apt-get >/dev/null 2>&1; then
        apt-get install -y sshfs
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y fuse-sshfs
    elif command -v yum >/dev/null 2>&1; then
        yum install -y fuse-sshfs
    else
        echo "✖ Не удалось установить sshfs" >&2
        exit 1
    fi
    # Проверяем SSH-доступность мастера
    if ! ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o BatchMode=yes root@"${master}" true 2>/dev/null; then
        echo "⚠ SSH на ${master} требует настройки ключей."
        echo "   Генерирую SSH-ключ на этом узле..."
        mkdir -p /root/.ssh
        [[ -f /root/.ssh/id_ed25519 ]] || ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N "" -q
        echo "   Ключ сгенерирован: /root/.ssh/id_ed25519"
        echo ""
        echo "   Копирую ключ на мастер ${master} автоматически..."
        echo "   (Введите пароль root от мастера — нужен только один раз)"
        echo ""
        # Авто-копирование через ssh-copy-id
        if command -v ssh-copy-id >/dev/null 2>&1; then
            ssh-copy-id -i /root/.ssh/id_ed25519.pub -o StrictHostKeyChecking=no root@"${master}" 2>/dev/null && {
                echo "   ✔ Ключ скопирован на мастер через ssh-copy-id"
            } || {
                echo "   ⚠ ssh-copy-id не удалось — пробую вручную через ssh..."
                cat /root/.ssh/id_ed25519.pub | ssh -o StrictHostKeyChecking=no root@"${master}" \
                    "mkdir -p /root/.ssh && cat >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys" 2>/dev/null && {
                    echo "   ✔ Ключ добавлен в authorized_keys на мастере"
                } || {
                    echo "   ✖ Не удалось скопировать ключ автоматически." >&2
                    echo "   Добавьте вручную на мастере (${master}):" >&2
                    PUBKEY=$(cat /root/.ssh/id_ed25519.pub 2>/dev/null)
                    echo "   echo '${PUBKEY}' | ssh root@${master} 'cat >> /root/.ssh/authorized_keys'" >&2
                    read -rp "   Ключ добавлен? Продолжить? [y/N]: " OK
                    [[ "$OK" =~ ^[yY] ]] || exit 1
                }
            }
        else
            # ssh-copy-id не установлен — копируем через ssh + cat
            apt-get install -y openssh-client >/dev/null 2>&1 || true
            if command -v ssh-copy-id >/dev/null 2>&1; then
                ssh-copy-id -i /root/.ssh/id_ed25519.pub -o StrictHostKeyChecking=no root@"${master}" 2>/dev/null && {
                    echo "   ✔ Ключ скопирован на мастер"
                } || {
                    echo "   ✖ ssh-copy-id не удалось. Добавьте вручную:" >&2
                    cat /root/.ssh/id_ed25519.pub
                    read -rp "   Ключ добавлен на мастер? [y/N]: " OK
                    [[ "$OK" =~ ^[yY] ]] || exit 1
                }
            else
                cat /root/.ssh/id_ed25519.pub | ssh -o StrictHostKeyChecking=no root@"${master}" \
                    "mkdir -p /root/.ssh && cat >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys" 2>/dev/null && {
                    echo "   ✔ Ключ добавлен на мастер через ssh"
                } || {
                    echo "   ✖ Не удалось. Публичный ключ:" >&2
                    cat /root/.ssh/id_ed25519.pub >&2
                    read -rp "   Добавьте ключ на мастер вручную. Готово? [y/N]: " OK
                    [[ "$OK" =~ ^[yY] ]] || exit 1
                }
            fi
        fi
        # Проверяем что SSH теперь работает без пароля
        echo ""
        if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o BatchMode=yes root@"${master}" true 2>/dev/null; then
            echo "   ✔ SSH без пароля работает!"
        else
            echo "   ⚠ SSH без пароля НЕ работает — проверьте ключи"
            read -rp "   Продолжить всё равно? [y/N]: " OK
            [[ "$OK" =~ ^[yY] ]] || exit 1
        fi
    else
        echo "   ✔ SSH на ${master} уже работает без пароля"
    fi
    # Бэкап локальных данных
    if findmnt -t fuse.sshfs -n "${DATA_DIR}" >/dev/null 2>&1; then
        echo "   ${DATA_DIR} уже смонтирован через sshfs — пропускаю"
    else
        if [[ -f "${DATA_DIR}/monitor.db" ]]; then
            local backup="${DATA_DIR}.local-backup.$(date +%Y%m%d-%H%M%S)"
            echo "   Бэкап локальной БД → ${backup}"
            mv "${DATA_DIR}" "${backup}"
            mkdir -p "${DATA_DIR}"
        fi
        echo "   Монтирую sshfs..."
        if ! sshfs -o allow_other,reconnect,ServerAliveInterval=15,IdentityFile=/root/.ssh/id_ed25519 \
                root@"${master}:${DATA_DIR}" "${DATA_DIR}"; then
            echo "✖ Монтирование sshfs не удалось!" >&2
            echo "  Проверьте:" >&2
            echo "    ssh root@${master} ls ${DATA_DIR}  (доступ по SSH?)" >&2
            echo "    ssh root@${master} ls -la ${DATA_DIR}/monitor.db  (БД существует?)" >&2
            exit 1
        fi
        if ! grep -q "sshfs.*${master}" /etc/fstab 2>/dev/null; then
            echo "root@${master}:${DATA_DIR} ${DATA_DIR} fuse.sshfs allow_other,reconnect,ServerAliveInterval=15,IdentityFile=/root/.ssh/id_ed25519,_netdev 0 0" >> /etc/fstab
        fi
    fi
    chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}" 2>/dev/null || true
    set_env "CLUSTER_NODE_ID" "$(hostname)"
    set_env "CLUSTER_HEARTBEAT_TTL" "60"
    set_env "CLUSTER_HEARTBEAT_INTERVAL" "15"
    set_env "PYTHONUNBUFFERED" "1"
    echo "✔ Слейв (SSH/sshfs): смонтирован с ${master}"
    echo "   Преимущества sshfs: нет проблем с NFS/rpcbind/firewall, работает через SSH (порт 22)"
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
elif [[ "$MODE" == "ssh-slave" ]]; then
    setup_ssh_slave "$MASTER_IP"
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
if [[ "$MODE" == "master" || "$MODE" == "slave" || "$MODE" == "ssh-slave" ]]; then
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
    echo "   NFS:  sudo bash install.sh slave ${IP:-<ip-мастера>}"
    echo "   SSH:  sudo bash install.sh ssh-slave ${IP:-<ip-мастера>}"
elif [[ "$MODE" == "slave" || "$MODE" == "ssh-slave" ]]; then
    echo " Адрес:     http://${IP:-<ip>}:${CUR_PORT}   (этот узел — слейв, standby)"
    if [[ "$MODE" == "slave" ]]; then
        echo " NFS:       смонтирован с ${MASTER_IP}:${DATA_DIR}"
    else
        echo " SSH/sshfs: смонтирован с ${MASTER_IP}:${DATA_DIR}"
    fi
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
    if [[ "$MODE" == "slave" || "$MODE" == "ssh-slave" ]]; then
        echo "   ufw allow 112/udp           # VRRP (keepalived)"
    fi
fi
if [[ "$MODE" == "master" || "$MODE" == "slave" || "$MODE" == "ssh-slave" ]]; then
    echo
    echo " Кластерный статус в журнале:"
    echo "   journalctl -u ${APP_NAME} -n 5 --no-pager | grep cluster"
    echo " Должно появиться: 'cluster: узел <hostname> — PRIMARY' (мастер) или 'STANDBY' (слейв)"
fi
