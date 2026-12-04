#!/bin/sh
set -eu

BASE="${CYBERBOT_DIR:-/opt/cyberbot}"
DB="$BASE/cyberbot.db"
DEST="$BASE/backups"
mkdir -p "$DEST"
OUT="$DEST/cyberbot-$(date +%Y%m%d-%H%M).db"
"$BASE/.venv/bin/python" - "$DB" "$OUT" <<'PY'
import sqlite3
import sys

source = sqlite3.connect(sys.argv[1])
target = sqlite3.connect(sys.argv[2])
with target:
    source.backup(target)
target.close()
source.close()
PY
find "$DEST" -name 'cyberbot-*.db' -mtime +14 -delete
echo "Backed up $DB to $OUT"
