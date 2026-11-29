# syntax=docker/dockerfile:1.7
# Reverse proxy image: Caddy + the built SPA. Build context is the repository root.

# --- build the SPA ---------------------------------------------------------------------
FROM node:22.23.5-alpine AS spa
ENV CI=true COREPACK_ENABLE_DOWNLOAD_PROMPT=0
WORKDIR /src
RUN corepack enable
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build

# --- runtime ---------------------------------------------------------------------------
FROM caddy:2.11.9-alpine
# Unprivileged: listens on 8080/8443 inside the container (published as 80/443), so no
# NET_BIND_SERVICE capability is needed. Directories are pre-created with the right owner
# so fresh named volumes inherit it.
# The upstream binary carries a cap_net_bind_service file capability; with cap_drop ALL +
# no-new-privileges the kernel refuses to exec it, and it is not needed here: strip it.
RUN apk add --no-cache --virtual .caps libcap \
    && setcap -r /usr/bin/caddy \
    && apk del .caps \
    && addgroup -S -g 10002 caddy \
    && adduser -S -D -H -u 10002 -G caddy -s /sbin/nologin caddy \
    && mkdir -p /data /config /var/log/caddy \
    && chown -R 10002:10002 /data /config /var/log/caddy
COPY deploy/caddy/Caddyfile /etc/caddy/Caddyfile
COPY --from=spa /src/dist /srv
COPY SECURITY.md /srv/SECURITY.md
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER 10002:10002
EXPOSE 8080 8443 8443/udp
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
