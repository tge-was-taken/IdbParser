#!/bin/sh
# Usage: ida-edit.sh <database> <edits> <dir>. Applies the edit script in idat 9.3 on a Windows temp
# copy, exports to <dir>/export and saves the edited database as <dir>/ida.<ext>.
set -eu
db=$1
edits=$2
dir=$3
repo=$(dirname "$(dirname "$(dirname "$(readlink -f "$0")")")")
idat="/mnt/c/Program Files/IDA Professional 9.3/idat.exe"
wintemp=${IDBPARSER_WINTEMP:-/path/to/windows-temp}/idbedit-$(basename "$dir")
ext=${db##*.}
rm -rf "$dir/export" "$wintemp"
mkdir -p "$dir/export" "$wintemp"
cp "$db" "$wintemp/db.$ext"
cp "$edits" "$wintemp/edits.txt"
w() { wslpath -w "$1"; }
code=0
timeout "${IDA_TIMEOUT:-1800}" "$idat" -A -a -L"$(w "$wintemp")\\ida.log" \
    -S"\"$(w "$repo/scripts/groundtruth/export.py")\" \"$(w "$dir/export")\" \"$(w "$wintemp/edits.txt")\" \"$(w "$wintemp/saved.$ext")\"" \
    "$(w "$wintemp/db.$ext")" || code=$?
cp "$wintemp/ida.log" "$dir/ida-edit.log" 2>/dev/null || :
cp "$wintemp/saved.$ext" "$dir/ida.$ext" 2>/dev/null || :
rm -rf "$wintemp"
echo "ida-edit exit=$code"
[ -f "$dir/export/error.txt" ] && { cat "$dir/export/error.txt"; exit 1; }
[ "$code" = 0 ]
