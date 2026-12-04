#!/usr/bin/env bash
#
# Backup the LocaPeer Relay database.
#
# Uses better-sqlite3's online backup API inside the running relay container
# and copies a consistent snapshot to the host while the relay is running.
#
# Usage:  ./scripts/backup.sh
# Env:    BACKUP_DIR  where backups go (default: ./backups)
#         KEEP        number of backups to retain (default: 7)
#
# Restore steps are in the README (Maintenance section).

set -euo pipefail
umask 077

cd "$(dirname "$0")/.."

BACKUP_DIR="${BACKUP_DIR:-./backups}"
KEEP="${KEEP:-7}"
if [[ ! $KEEP =~ ^[1-9][0-9]{0,8}$ ]]; then
  echo 'error: KEEP must be a positive integer' >&2
  exit 1
fi
TS="$(date +%Y%m%d-%H%M%S)"
DEST="${BACKUP_DIR}/relay-${TS}.db"

mkdir -p "$BACKUP_DIR"

if [ -z "$(docker compose ps --status running -q relay 2>/dev/null)" ]; then
  echo "error: the relay service is not running (run this from the project directory)" >&2
  exit 1
fi

staged=$(mktemp "$BACKUP_DIR/.relay-backup.XXXXXXXX")
trap 'rm -f -- "$staged"' EXIT

docker compose exec -T relay node -e '
  const fs = require("fs");
  const os = require("os");
  const path = require("path");
  const { pipeline } = require("node:stream/promises");
  (async () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "relay-backup-"));
    try {
      const snapshot = path.join(temp, "relay.db");
      const db = require("better-sqlite3")(process.env.DB_PATH || "/data/relay.db", {
        readonly: true, fileMustExist: true,
      });
      try { await db.backup(snapshot); } finally { db.close(); }
      await pipeline(fs.createReadStream(snapshot), process.stdout);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  })().catch((err) => { console.error(err); process.exitCode = 1; });
' > "$staged"

test -s "$staged"
# Publish only a completed snapshot, without replacing an existing backup.
ln -- "$staged" "$DEST"

echo "backup written to $DEST ($(du -h "$DEST" | cut -f1))"

# The timestamped names sort oldest first. Arrays preserve paths with spaces.
export LC_ALL=C
shopt -s nullglob
backups=("$BACKUP_DIR"/relay-????????-??????.db)
excess=$((${#backups[@]} - KEEP))
if ((excess > 0)); then
  rm -f -- "${backups[@]:0:excess}"
fi
