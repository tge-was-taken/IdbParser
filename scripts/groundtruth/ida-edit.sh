#!/bin/sh
# Usage: ida-edit.sh <database> <edits> <dir>. Applies the edit script in idat 9.3 on a Windows temp
# copy, exports to <dir>/export and saves the edited database as <dir>/ida.i64.
set -eu
db=$1
edits=$2
dir=$3
repo=$(dirname "$(dirname "$(dirname "$(readlink -f "$0")")")")
idat=${IDBPARSER_IDAT:?set IDBPARSER_IDAT to the WSL path of idat.exe}
wintemp=${IDBPARSER_WINTEMP:?set IDBPARSER_WINTEMP to the WSL path of a Windows temp folder}/idbedit-$(basename "$dir")
ext=${db##*.}
rm -rf "$dir/export" "$wintemp"
mkdir -p "$dir/export" "$wintemp"
cp "$db" "$wintemp/db.$ext"
cp "$edits" "$wintemp/edits.txt"
w() { wslpath -w "$1"; }
code=0
run() {
    timeout "${IDA_TIMEOUT:-1800}" "$idat" -A -a -L"$(w "$wintemp")\\ida.log" \
        -S"\"$(w "$repo/scripts/groundtruth/export.py")\" \"$(w "$dir/export")\" \"$(w "$wintemp/edits.txt")\" \"$(w "$wintemp/saved.i64")\"" \
        "$(w "$1")" || code=$?
}
run "$wintemp/db.$ext"
# A 32-bit .idb is converted to .i64 first and the script does not run; run it on the result.
if [ ! -f "$dir/export/info.json" ] && [ -f "$wintemp/db.i64" ]; then
    run "$wintemp/db.i64"
fi
cp "$wintemp/ida.log" "$dir/ida-edit.log" 2>/dev/null || :
cp "$wintemp/saved.i64" "$dir/ida.i64" 2>/dev/null || :
rm -rf "$wintemp"
echo "ida-edit exit=$code"
[ -f "$dir/export/error.txt" ] && { cat "$dir/export/error.txt"; exit 1; }
[ "$code" = 0 ]
