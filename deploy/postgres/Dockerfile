# PostgreSQL for production: the official image, patched, with the role/database init
# script baked in. It runs as the postgres user (uid 70) from the start (see
# docker-compose.yml), so the root-to-postgres switch via gosu is never used: remove it.
FROM postgres:16.16-alpine
RUN apk upgrade --no-cache \
    && rm -f /usr/local/bin/gosu
COPY init/ /docker-entrypoint-initdb.d/
USER 70:70
