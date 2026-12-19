#!/usr/bin/env bash
# Production Restic encrypted off-site backup helper for Bot Transfer.
# Requires docker compose, restic and a dedicated Bot Transfer backup key file.
# Store the Bot Transfer master encryption key and Restic password SEPARATELY from the repo!
set -euo pipefail
umask 077
: "${RESTIC_REPOSITORY:?set a dedicated repository}"
: "${RESTIC_PASSWORD_FILE:?set the Restic password file}"
: "${BOT_TRANSFER_BACKUP_KEY_FILE:?set an absolute, separate backup key file readable by uid 10001}"
[[ "$BOT_TRANSFER_BACKUP_KEY_FILE" = /* && -f "$BOT_TRANSFER_BACKUP_KEY_FILE" ]]

APP_DIR="${BOT_TRANSFER_DEPLOY_DIR:-/opt/bot-transfer}"
[[ "${BOT_TRANSFER_BACKUP_STAGE:-/var/tmp}" = /* ]]
STAGE_DIR="$(mktemp -d "${BOT_TRANSFER_BACKUP_STAGE:-/var/tmp}/bt-backup.XXXXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
chown 10001:10001 "$STAGE_DIR"

cd "$APP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="${STAGE_DIR}/snapshot.tar.gz.enc"

# Isolate backup credentials and scratch space from the serving process.
docker compose run --rm -T --no-deps \
  -v "$BOT_TRANSFER_BACKUP_KEY_FILE:/run/bt-backup.key:ro" \
  -v "$STAGE_DIR:/stage:rw" -e TMPDIR=/stage \
  -e BOT_TRANSFER_BACKUP_KEY_FILE=/run/bt-backup.key \
  api python -m bot_transfer.cli backup /stage/snapshot.tar.gz.enc --encrypt < /dev/null

restic backup --stdin --stdin-filename snapshot.tar.gz.enc --tag bot-transfer < "$ARCHIVE"
restic forget --tag bot-transfer --keep-daily 14 --keep-weekly 8 --keep-monthly 6 --prune
restic check
echo "Restic backup completed: ${STAMP}"
