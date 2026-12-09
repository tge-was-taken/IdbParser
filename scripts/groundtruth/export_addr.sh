#!/bin/sh
# Usage: export_addr.sh <database> <dir> [decls]. Runs export_addr.py in idat 9.3 on a Windows temp
# copy and writes regs.txt, types.tsv and switches.tsv to <dir>. With decls the declarations are
# applied first and the edited copy is saved as <dir>/saved.i64.
set -eu
db=$1
dir=$2
decls=${3:-}
repo=$(dirname "$(dirname "$(dirname "$(readlink -f "$0")")")")
idat=${IDBPARSER_IDAT:?set IDBPARSER_IDAT to the WSL path of idat.exe}
wintemp=${IDBPARSER_WINTEMP:?set IDBPARSER_WINTEMP to the WSL path of a Windows temp folder}/idbaddr-$(basename "$dir")
ext=${db##*.}
rm -rf "$wintemp"
mkdir -p "$dir" "$wintemp"
cp "$db" "$wintemp/db.$ext"
w() { wslpath -w "$1"; }
args="\"$(w "$repo/scripts/groundtruth/export_addr.py")\" \"$(w "$dir")\""
if [ -n "$decls" ]; then
    cp "$decls" "$wintemp/decls.txt"
    args="$args \"$(w "$wintemp/decls.txt")\" \"$(w "$wintemp/saved.i64")\""
fi
code=0
timeout "${IDA_TIMEOUT:-3600}" "$idat" -A -a -L"$(w "$wintemp")\\ida.log" -S"$args" "$(w "$wintemp/db.$ext")" || code=$?
cp "$wintemp/ida.log" "$dir/ida.log" 2>/dev/null || :
cp "$wintemp/saved.i64" "$dir/saved.i64" 2>/dev/null || :
rm -rf "$wintemp"
echo "export_addr exit=$code"
[ -f "$dir/error.txt" ] && { cat "$dir/error.txt"; exit 1; }
[ "$code" = 0 ]
