#!/bin/sh
# Usage: validate.sh <database> <name> <variant> [idbdump --write options]. Variant "orig" copies
# the input as the reference; others write it with idbdump, export a copy in idat, diff vs orig.
# With "--edit FILE" among the options the reference is IDA's export after applying the same
# edits itself (ida-edit.sh), and the result also names the files that differ from orig.
# A variant starting with "repair" runs idbdump --salvage --repair on the (damaged) input instead.
# IDBDUMP may be a Windows idbdump.exe; its paths are then passed as Windows paths. Results go to
# IDBPARSER_VALIDATE (default $IDBPARSER_WORK/ida-validate).
set -eu
db=$1
name=$2
variant=$3
shift 3
work=${IDBPARSER_WORK:?set IDBPARSER_WORK to the work folder}
repo=$(dirname "$(dirname "$(dirname "$(readlink -f "$0")")")")
idbdump=${IDBDUMP:-$repo/tools/idbdump/bin/Release/net11.0/idbdump}
idat=${IDBPARSER_IDAT:?set IDBPARSER_IDAT to the WSL path of idat.exe}
wintemp=${IDBPARSER_WINTEMP:?set IDBPARSER_WINTEMP to the WSL path of a Windows temp folder}/idbval-$name-$variant
results=${IDBPARSER_VALIDATE:-$work/ida-validate}
dir=$results/$name/$variant
ext=${db##*.}
edits=
prev=
for a in "$@"; do
    [ "$prev" = --edit ] && edits=$a
    prev=$a
done
mkdir -p "$dir"
rm -rf "$dir/export" "$wintemp"
mkdir -p "$dir/export" "$wintemp"

if [ "$variant" = orig ]; then
    cp "$db" "$dir/db.$ext"
elif [ ! -f "$dir/db.$ext" ] || [ "${KEEP_DB:-0}" = 0 ]; then
    case $idbdump in
        *.exe) input=$(wslpath -w "$db") output=$(wslpath -w "$dir/db.$ext") ;;
        *) input=$db output=$dir/db.$ext ;;
    esac
    case $variant in
        repair*) DOTNET_ROOT=${DOTNET_ROOT:-$HOME/.dotnet} "$idbdump" --salvage "$input" --repair "$output" \
            > "$dir/write.txt" 2>&1 || [ $? = 1 ] || { cat "$dir/write.txt"; exit 2; } ;;
        *) DOTNET_ROOT=${DOTNET_ROOT:-$HOME/.dotnet} "$idbdump" "$input" --write "$output" "$@" \
            > "$dir/write.txt" 2>&1 || { cat "$dir/write.txt"; exit 2; } ;;
    esac
fi
cp "$dir/db.$ext" "$wintemp/db.$ext"

script=$(wslpath -w "$repo/scripts/groundtruth/export.py")
code=0
run() {
    timeout "${IDA_TIMEOUT:-1800}" "$idat" -A -a -L"$(wslpath -w "$wintemp")\\ida.log" \
        -S"\"$script\" \"$(wslpath -w "$dir/export")\"" "$(wslpath -w "$1")" || code=$?
}
run "$wintemp/db.$ext"
# A 32-bit .idb is converted to .i64 first and the script does not run; run it on the result.
if [ ! -f "$dir/export/info.json" ] && [ -f "$wintemp/db.i64" ]; then
    run "$wintemp/db.i64"
fi
cp "$wintemp/ida.log" "$dir/ida.log" 2>/dev/null || : > "$dir/ida.log"
rm -rf "$wintemp"

# Lines IDA prints when it finds damage, repairs, or refuses a database.
problems=$(grep -inE 'corrupt|repair|damag|inconsist|checksum|crc|bad |broken|wrong|error|fatal|cannot|can.t|failed|unexpected|abort' \
    "$dir/ida.log" | grep -v 'Hex-Rays Decompiler plugin' | head -20 || true)
[ -f "$dir/export/error.txt" ] && problems="$problems
export.py: $(tail -1 "$dir/export/error.txt")"

ref=$results/$name/orig/export
changed=
if [ -n "$edits" ]; then
    "$repo/scripts/groundtruth/ida-edit.sh" "$db" "$edits" "$dir/ida" > "$dir/ida-edit.txt" 2>&1 || problems="$problems
ida-edit: $(tail -1 "$dir/ida-edit.txt")"
    [ -f "$ref/info.json" ] && changed=$(diff -rq "$ref" "$dir/export" | sed 's|.*/||; s| differ||' | tr '\n' ' ' || true)
    ref=$dir/ida/export
fi
if [ "$variant" = orig ]; then
    diffs=reference
elif [ -f "$ref/info.json" ]; then
    diffs=$(diff -rq -x edits.json "$ref" "$dir/export" | sed 's|.*/||; s| differ||' | tr '\n' ' ' || true)
    [ -z "$diffs" ] && diffs=same
else
    diffs="no reference (run variant orig first)"
fi

{
    echo "name=$name variant=$variant exit=$code export=$diffs${edits:+ edited=$changed}"
    [ -n "$problems" ] && echo "log: $problems"
} | tee "$dir/result.txt"
[ "$code" = 0 ] && [ -z "$problems" ] && { [ "$diffs" = same ] || [ "$diffs" = reference ]; }
