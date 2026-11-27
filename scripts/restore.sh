#!/usr/bin/env bash
# Restore a backup made by scripts/backup.sh into the running `db` service.
# Usage: scripts/restore.sh <file.dump>
#
# DESTRUCTIVE: replaces the current database contents. The API is stopped
# during the restore and started again afterwards.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
FILE="${1:?usage: scripts/restore.sh <file.dump>}"
[ -f "$FILE" ] || { echo "no such file: $FILE" >&2; exit 1; }
if [ "${CACHEPASS_RESTORE_CONFIRM:-}" != "yes" ]; then
  read -r -p "This replaces ALL data in the CachePass database. Type 'restore' to continue: " answer
  [ "$answer" = "restore" ] || { echo "aborted"; exit 1; }
fi
docker compose stop api
docker compose exec -T db pg_restore -U cachepass -d cachepass --clean --if-exists --no-owner --single-transaction < "$FILE"
docker compose start api
echo "restore complete from $FILE"
