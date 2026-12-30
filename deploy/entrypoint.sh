#!/bin/sh
set -eu

LISTEN_PORT="${PORT:-10000}"

sed "s/__PORT__/${LISTEN_PORT}/g" /etc/nginx/templates/chronos.conf.template > /etc/nginx/conf.d/default.conf

/usr/local/bin/chronos_siem 8080 &
SIEM_PID=$!

sleep 0.4
if ! kill -0 "$SIEM_PID" 2>/dev/null; then
  echo "[CHRONOS] C11 SIEM backend failed to start" >&2
  exit 1
fi

echo "[CHRONOS] Nginx listening on port ${LISTEN_PORT}, proxying /api/* -> 127.0.0.1:8080"
exec nginx -g "daemon off;"
