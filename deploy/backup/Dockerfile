# Backup/restore tool image: pg_dump/pg_restore matching the server (16) + age + gnupg.
FROM postgres:16.16-alpine
# apk upgrade: security fixes newer than the base image. gosu is only needed to drop root
# privileges at start-up, which this image never does.
RUN apk upgrade --no-cache \
    && apk add --no-cache age gnupg bash coreutils \
    && rm -f /usr/local/bin/gosu
COPY backup.sh restore.sh /usr/local/bin/
# Mount point for the decryption key during a restore (never stored in the image).
RUN mkdir /restore
# Unprivileged by default (docker-compose.yml sets BACKUP_UID/GID to own the files).
USER 70:70
ENTRYPOINT []
CMD ["backup.sh"]
