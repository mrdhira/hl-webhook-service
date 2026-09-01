# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Single container: uvicorn serving the receiver API. No frontend stage — this
# service has no UI, only the HTTP surface in backend/app/routes.
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

# curl is here only for the compose healthcheck; the dependencies are pure
# wheels, so no build toolchain is needed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    WEBHOOK_HOST=0.0.0.0 \
    WEBHOOK_PORT=8092 \
    WEBHOOK_DB_PATH=/data/db/events.db \
    WEBHOOK_CONFIG=/app/config.yaml \
    WEBHOOK_LOG_LEVEL=INFO

WORKDIR /app

# Requirements before source: dependency layer survives code edits.
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Application code. .dockerignore keeps .venv, __pycache__ and test caches out.
COPY backend/ ./backend/
# Baked-in default config. Bind-mount over it in compose to change routes or
# targets without a rebuild. It names secrets, it never contains them.
COPY config.example.yaml ./config.yaml

# Non-root. The uid must match the owner of the bind-mounted ./storage on the
# host, or SQLite cannot create the database — 1000 is the first human user on a
# typical single-user homelab box. Override for a different host uid:
#   docker compose build --build-arg APP_UID=$(id -u)
ARG APP_UID=1000
ARG APP_GID=1000

# /data is a mount point at runtime; create it here so the container still
# starts if the volume is missing.
RUN groupadd --gid ${APP_GID} appuser 2>/dev/null || true \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --create-home \
        --shell /usr/sbin/nologin appuser 2>/dev/null || true \
    && mkdir -p /data/db \
    && chown -R ${APP_UID}:${APP_GID} /app /data
USER ${APP_UID}:${APP_GID}

WORKDIR /app/backend

EXPOSE 8092

# Single worker on purpose: the retry queue is driven in-process, so a second
# worker would double-send every requeued delivery on startup.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8092", "--workers", "1"]
