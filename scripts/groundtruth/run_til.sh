#!/bin/sh
# Usage: run_til.sh <file.til> <name> [host.i64]. Runs export_til.py in idat 9.3 on a copy of a host
# database (default samples/ctdata.o.i64, 32-bit), loading a copy of the .til, and writes JSON to $IDBPARSER_WORK/groundtruth/til-<name>.
set -eu
til=$1
name=$2
work=${IDBPARSER_WORK:?set IDBPARSER_WORK to the work folder}
host=${3:-$work/samples/ctdata.o.i64}
idat=${IDBPARSER_IDAT:?set IDBPARSER_IDAT to the WSL path of idat.exe}
tmp=${IDBPARSER_WINTEMP:?set IDBPARSER_WINTEMP to the WSL path of a Windows temp folder}/idbgt-til-$name
out=$work/groundtruth/til-$name
mkdir -p "$tmp" "$out"
cp -f "$host" "$tmp/host.i64"
cp -f "$til" "$tmp/$(basename "$til")"
script=$(wslpath -w "$(dirname "$(readlink -f "$0")")/export_til.py")
"$idat" -A -a -L"$(wslpath -w "$tmp")\\ida.log" \
    -S"\"$script\" \"$(wslpath -w "$out")\" \"$(wslpath -w "$tmp/$(basename "$til")")\"" \
    "$(wslpath -w "$tmp/host.i64")" || true
cp "$tmp/ida.log" "$out/ida.log" 2>/dev/null || true
echo "copy left in $tmp"
