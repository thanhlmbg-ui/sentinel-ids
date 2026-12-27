#!/bin/sh
# Bước 1 (root): chuẩn bị volume rồi bỏ quyền. Bước 2 (sentinel): migration, tạo quản trị viên đầu tiên, chạy website.
set -eu
umask 077
D=/data
export SENTINEL_STORAGE_DIR=$D/storage SENTINEL_DATABASE_URL=sqlite:///$D/db/sentinel.db
if [ "$(id -u)" = 0 ]; then
  if [ -n "${RAILWAY_ENVIRONMENT_ID:-}" ] && [ "${RAILWAY_VOLUME_MOUNT_PATH:-}" != "$D" ]; then echo "Chưa gắn volume vào $D: dừng lại để không mất dữ liệu." >&2; exit 1; fi
  mkdir -p $D/db $D/storage
  chown sentinel:sentinel $D; chmod 700 $D
  find $D/db $D/storage ! -user sentinel -exec chown -h sentinel:sentinel {} +
  exec setpriv --reuid=sentinel --regid=sentinel --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all "$0" "$@"
fi
export HOME=/tmp SENTINEL_HOST=0.0.0.0 SENTINEL_PORT="${PORT:-8000}"
if [ -z "${SENTINEL_ALLOWED_HOSTS:-}" ]; then
  export SENTINEL_ALLOWED_HOSTS="[\"127.0.0.1\",\"localhost\",\"healthcheck.railway.app\"${RAILWAY_PUBLIC_DOMAIN:+,\"$RAILWAY_PUBLIC_DOMAIN\"}]"
fi
cd /app/backend
if [ $# -gt 0 ]; then exec python -m app.cli "$@"; fi
python -m app.cli init-db
python -m app.cli bootstrap
unset SENTINEL_BOOTSTRAP_ADMINS
exec python -m app
