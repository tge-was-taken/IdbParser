#!/bin/sh
# Usage: run.sh <database> <name>. Runs export.py in idat 9.3 on a copy of the database in a
# Windows temp folder and writes JSON to $IDBPARSER_WORK/groundtruth/<name>. The original is
# never opened. Delete the copy afterward. A 32-bit .idb is converted to .i64 on the first run
# without running the script, so the script runs again on the converted copy.
set -eu
db=$1
name=$2
work=${IDBPARSER_WORK:?set IDBPARSER_WORK to the work folder}
idat=${IDBPARSER_IDAT:?set IDBPARSER_IDAT to the WSL path of idat.exe}
tmp=${IDBPARSER_WINTEMP:?set IDBPARSER_WINTEMP to the WSL path of a Windows temp folder}/idbgt-$name
out=$work/groundtruth/$name
mkdir -p "$tmp" "$out"
ext=${db##*.}
cp "$db" "$tmp/db.$ext"
script=$(wslpath -w "$(dirname "$(readlink -f "$0")")/export.py")
run() {
    "$idat" -A -a -L"$(wslpath -w "$tmp")\\ida.log" -S"\"$script\" \"$(wslpath -w "$out")\"" "$(wslpath -w "$1")" || true
}
run "$tmp/db.$ext"
if [ ! -f "$out/info.json" ] && [ -f "$tmp/db.i64" ]; then
    run "$tmp/db.i64"
fi
cp "$tmp/ida.log" "$out/ida.log" 2>/dev/null || true
echo "copy left in $tmp"
