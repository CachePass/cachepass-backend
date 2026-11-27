#!/usr/bin/env bash
# Create a compressed, timestamped logical backup of the CachePass database.
# Usage: scripts/backup.sh [output-dir]   (default: ./backups)
#
# The dump contains ciphertext, password hashes and account metadata — treat it
# as sensitive. Store it encrypted and off-host. It does NOT contain
# CACHEPASS_SECRET_KEY; back that up separately (e.g. in a password manager).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
FILE="$OUT_DIR/cachepass-$(date -u +%Y%m%dT%H%M%SZ).dump"
umask 077
docker compose exec -T db pg_dump -U cachepass -d cachepass --format=custom --no-owner > "$FILE"
# Sanity check: the archive must list the core tables.
docker compose exec -T db pg_restore --list < "$FILE" | grep -q "TABLE public vault_items" \
  || { echo "backup verification failed: $FILE" >&2; exit 1; }
echo "backup written: $FILE ($(du -h "$FILE" | cut -f1))"
