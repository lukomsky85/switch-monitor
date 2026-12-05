FROM python:3.12-slim

LABEL org.opencontainers.image.title="Switch Monitor" \
      org.opencontainers.image.description="Self-hosted switch and network device monitoring" \
      org.opencontainers.image.source="https://github.com/lukomsky85/switch-monitor"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080 \
    DB_PATH=/data/monitor.db \
    BACKUP_DIR=/data/backups \
    SNMP_TRAP_PORT=1162 \
    CLUSTER_ENABLED=0

RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 switchmon \
    && useradd --uid 10001 --gid switchmon --home-dir /app \
       --no-create-home --shell /usr/sbin/nologin switchmon

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app.py gunicorn.conf.py ./
COPY switch_monitor ./switch_monitor
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /data/backups \
    && chown -R switchmon:switchmon /data

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080 1162/udp 1514/tcp 1514/udp
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8080') + '/healthz/live', timeout=3).read()" || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]
