#!/bin/sh
set -e

# Signatures must exist before clamd can start; refresh them every 2 hours afterwards.
if [ ! -f /var/lib/clamav/main.cvd ] && [ ! -f /var/lib/clamav/main.cld ]; then
  freshclam --foreground --stdout
fi
freshclam --daemon --checks=12 --stdout
clamd --foreground=false

# The worker itself runs unprivileged; scanners never execute sample content.
exec su node -s /bin/sh -c "exec node /app/src/server.js"
