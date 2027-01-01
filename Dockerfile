FROM node:22-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends clamav-daemon clamav-freshclam yara tini ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /run/clamav /data \
  && chown -R clamav:clamav /run/clamav /var/lib/clamav \
  && sed -i 's/^LocalSocket .*/LocalSocket \/run\/clamav\/clamd.ctl/' /etc/clamav/clamd.conf \
  && printf 'TCPSocket 3310\nTCPAddr 127.0.0.1\nMaxScanSize 400M\nMaxFileSize 25M\nStreamMaxLength 25M\nMaxRecursion 10\nMaxFiles 1000\nAlertEncrypted yes\nAlertBrokenExecutables yes\n' >> /etc/clamav/clamd.conf

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY src ./src
COPY rules ./rules
COPY docker-entrypoint.sh ./
RUN chmod +x docker-entrypoint.sh && chown -R node:node /data

ENV NODE_ENV=production DATA_DIR=/data CLAMD_HOST=127.0.0.1 CLAMD_PORT=3310 YARA_RULES=/app/rules/index.yar
EXPOSE 3000
VOLUME ["/data", "/var/lib/clamav"]
ENTRYPOINT ["/usr/bin/tini", "--", "/app/docker-entrypoint.sh"]
