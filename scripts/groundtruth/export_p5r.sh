#!/bin/sh
# Usage: export_p5r.sh [dir]. Copies the database in IDBPARSER_P5R_MAIN to <dir>/db.i64 (default
# $IDBPARSER_WORK/groundtruth/p5r-main) and exports the ground truth from that copy.
set -eu
dir=${1:-${IDBPARSER_WORK:?set IDBPARSER_WORK}/groundtruth/p5r-main}
src=${IDBPARSER_P5R_MAIN:?set IDBPARSER_P5R_MAIN}
mkdir -p "$dir"
cp "$src" "$dir/db.i64"
exec "$(dirname "$0")/export_addr.sh" "$dir/db.i64" "$dir"
