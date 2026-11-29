# syntax=docker/dockerfile:1.7
FROM python:3.12.16-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH
COPY --from=ghcr.io/astral-sh/uv:0.7.12 /uv /usr/local/bin/uv
# Pick up Debian security fixes released after the base image was built.
RUN apt-get update \
    && apt-get -y upgrade --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

# --- dev / test: includes dev dependencies, source is bind-mounted -------------------
FROM base AS dev
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project
COPY . .

# --- production -----------------------------------------------------------------------
# One image for app / raw / worker / migrate (different commands in docker-compose.yml).
# Runs as an unprivileged user on a read-only root filesystem; bytecode is compiled at
# build time so nothing needs to be written at runtime (except /tmp, a tmpfs).
# X-Forwarded-For is evaluated by app.security.client_ip against TRUSTED_PROXIES, so
# uvicorn's own proxy-header handling stays off.
FROM base AS prod
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project --no-dev \
    && rm /usr/local/bin/uv
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
RUN python -m compileall -q /app/app /app/alembic \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin scriptrepo
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--no-proxy-headers", "--no-server-header", "--no-access-log"]
