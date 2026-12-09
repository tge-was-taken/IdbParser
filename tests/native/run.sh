#!/bin/sh
# Publishes libidbparser, checks its exports against the header, builds smoke.c and runs it.
# Usage: run.sh [database] [cycles] [til file]
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${IDBPARSER_NATIVE_OUT:-$root/artifacts/native/linux-x64}
db=${1:-$root/tests/IdbParser.Tests/Fixtures/ctdata.o.i64}
cycles=${2:-1000}
til=${3:-$HOME/.local/state/idbparser-work/samples/3dpinball-ps2.elf.til}
[ -f "$til" ] || til=
dotnet=${DOTNET:-dotnet}

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r linux-x64 -o "$out" -nologo -v quiet

exports=$(nm -D --defined-only "$out/libidbparser.so" | awk '$3 ~ /^idb_/ {sub(/@.*/, "", $3); print $3}' | sort)
declared=$(grep -oE '\bidb_[a-z0-9_]+\(' "$root/include/idbparser.h" | tr -d '(' | sort -u)
if [ "$exports" != "$declared" ]; then
    echo "exports differ from include/idbparser.h:"
    printf '%s\n' "$exports" >"$out/exports.txt"
    printf '%s\n' "$declared" | diff - "$out/exports.txt" || true
    exit 1
fi

cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -O1 -I"$root/include" "$root/tests/native/smoke.c" \
    -L"$out" -lidbparser -Wl,-rpath,"$out" -o "$out/smoke"
"$out/smoke" "$db" "$out" "$cycles" $til
