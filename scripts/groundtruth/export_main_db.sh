#!/bin/sh
# Usage: export_main_db.sh [dir]. Copies the database in IDBPARSER_MAIN_DB to <dir>/db.i64 (default
# $IDBPARSER_WORK/groundtruth/main-db) and exports the ground truth from that copy.
set -eu
dir=${1:-${IDBPARSER_WORK:?set IDBPARSER_WORK}/groundtruth/main-db}
src=${IDBPARSER_MAIN_DB:?set IDBPARSER_MAIN_DB}
mkdir -p "$dir"
cp "$src" "$dir/db.i64"
exec "$(dirname "$0")/export_addr.sh" "$dir/db.i64" "$dir"
