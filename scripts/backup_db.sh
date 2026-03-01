#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# MadyDorker — Automated SQLite Backup with Encryption
# ──────────────────────────────────────────────────────────────────
# Usage: ./scripts/backup_db.sh [dest_dir]
#
# Encrypts & uploads SQLite databases to a local or remote backup dir.
# Designed for cron: 0 3 * * * /home/nulladmin/NullIsADork/scripts/backup_db.sh
#
# Env vars (optional):
#   BACKUP_DEST      — Local backup directory (default: ./archive/db_backups)
#   BACKUP_PASSPHRASE — GPG symmetric passphrase (default: reads from .env)
#   BACKUP_RETENTION  — Days to keep old backups (default: 7)
#   S3_BUCKET         — If set, also upload to S3/B2 bucket
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
DEST="${BACKUP_DEST:-${ROOT}/archive/db_backups}"
RETENTION="${BACKUP_RETENTION:-7}"
PASSPHRASE="${BACKUP_PASSPHRASE:-}"

# Source .env if it exists
[ -f "${ROOT}/.env" ] && source "${ROOT}/.env"

mkdir -p "${DEST}"

echo "═══ MadyDorker DB Backup — ${TIMESTAMP} ═══"

# Find all .db and .sqlite files
DB_FILES=()
while IFS= read -r -d '' f; do
    DB_FILES+=("$f")
done < <(find "${ROOT}" -maxdepth 2 -name "*.db" -o -name "*.sqlite" -print0 2>/dev/null)

if [ ${#DB_FILES[@]} -eq 0 ]; then
    echo "⚠ No database files found — nothing to backup"
    exit 0
fi

ARCHIVE="${DEST}/madydorker_db_${TIMESTAMP}.tar.gz"

echo "── Backing up ${#DB_FILES[@]} database(s) ──"
for db in "${DB_FILES[@]}"; do
    echo "  • $(basename "${db}") ($(du -sh "${db}" | cut -f1))"
done

# Create compressed archive
tar czf "${ARCHIVE}" -C "${ROOT}" \
    $(printf '%s\n' "${DB_FILES[@]}" | sed "s|${ROOT}/||g")

echo "  → Archive: ${ARCHIVE} ($(du -sh "${ARCHIVE}" | cut -f1))"

# Encrypt with GPG if passphrase is set
if [ -n "${PASSPHRASE}" ]; then
    echo "── Encrypting ──"
    echo "${PASSPHRASE}" | gpg --batch --yes --passphrase-fd 0 \
        --symmetric --cipher-algo AES256 \
        -o "${ARCHIVE}.gpg" "${ARCHIVE}"
    rm "${ARCHIVE}"
    ARCHIVE="${ARCHIVE}.gpg"
    echo "  → Encrypted: ${ARCHIVE}"
fi

# Upload to S3/B2 if configured
if [ -n "${S3_BUCKET:-}" ]; then
    echo "── Uploading to ${S3_BUCKET} ──"
    if command -v aws &>/dev/null; then
        aws s3 cp "${ARCHIVE}" "s3://${S3_BUCKET}/madydorker/backups/" --quiet
        echo "  ✓ Uploaded to S3"
    elif command -v b2 &>/dev/null; then
        b2 upload-file "${S3_BUCKET}" "${ARCHIVE}" "madydorker/backups/$(basename "${ARCHIVE}")"
        echo "  ✓ Uploaded to B2"
    else
        echo "  ⚠ aws/b2 CLI not found — skipping upload"
    fi
fi

# Rotate old backups
echo "── Rotation (keeping ${RETENTION} days) ──"
DELETED=$(find "${DEST}" -name "madydorker_db_*" -mtime "+${RETENTION}" -delete -print | wc -l)
echo "  Removed ${DELETED} old backup(s)"

echo ""
echo "═══ Backup complete ═══"
