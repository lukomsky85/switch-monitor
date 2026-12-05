#!/bin/sh
set -eu

export DB_PATH="${DB_PATH:-/data/monitor.db}"
export BACKUP_DIR="${BACKUP_DIR:-/data/backups}"

case "${WEB_PASS:-}" in
    ""|admin|password|changeme|change-this-password)
        echo "Ошибка: задайте WEB_PASS в .env (от 12 до 128 символов)." >&2
        exit 1
        ;;
esac
if [ "${#WEB_PASS}" -lt 12 ] || [ "${#WEB_PASS}" -gt 128 ]; then
    echo "Ошибка: WEB_PASS должен содержать от 12 до 128 символов." >&2
    exit 1
fi

DATA_DIR=$(dirname "$DB_PATH")
mkdir -p "$DATA_DIR" "$BACKUP_DIR"

read_or_create_secret() {
    file=$1
    generator=$2
    if [ ! -s "$file" ]; then
        umask 077
        python -c "$generator" > "$file"
    fi
    cat "$file"
}

if [ -z "${SECRET_KEY:-}" ]; then
    SECRET_KEY=$(read_or_create_secret "$DATA_DIR/.secret-key" \
        "import secrets; print(secrets.token_hex(32))")
    export SECRET_KEY
fi
if [ -z "${SNMPV3_KEY:-}" ]; then
    SNMPV3_KEY=$(read_or_create_secret "$DATA_DIR/.snmpv3-key" \
        "import secrets; print(secrets.token_urlsafe(48))")
    export SNMPV3_KEY
fi

exec "$@"
