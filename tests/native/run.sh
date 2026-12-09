#!/bin/sh
# Publishes libidbparser, checks its exports against the header, builds smoke.c and runs it.
# Usage: run.sh [database] [cycles] [til file]. Defaults come from IDBPARSER_SAMPLES; without a
# database it stops after the build. Linux and macOS; run.ps1 is the Windows version.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) rid=osx-arm64 lib=libidbparser.dylib ;;
    Darwin-*) rid=osx-x64 lib=libidbparser.dylib ;;
    *-aarch64) rid=linux-arm64 lib=libidbparser.so ;;
    *) rid=linux-x64 lib=libidbparser.so ;;
esac
out=${IDBPARSER_NATIVE_OUT:-$root/artifacts/native/$rid}
db=${1:-${IDBPARSER_SAMPLES:+$IDBPARSER_SAMPLES/ctdata.o.i64}}
cycles=${2:-1000}
til=${3:-${IDBPARSER_SAMPLES:+$IDBPARSER_SAMPLES/3dpinball-ps2.elf.til}}
[ -f "$til" ] || til=
dotnet=${DOTNET:-dotnet}

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r "$rid" -o "$out" -nologo -v quiet

if [ "$lib" = libidbparser.dylib ]; then
    exports=$(nm -gU "$out/$lib" | awk '$3 ~ /^_idb_/ {print substr($3, 2)}' | sort)
    defines=
else
    exports=$(nm -D --defined-only "$out/$lib" | awk '$3 ~ /^idb_/ {sub(/@.*/, "", $3); print $3}' | sort)
    defines=-D_POSIX_C_SOURCE=200809L
fi
declared=$(grep -oE '\bidb_[a-z0-9_]+\(' "$root/include/idbparser.h" | tr -d '(' | sort -u)
if [ "$exports" != "$declared" ]; then
    echo "exports differ from include/idbparser.h:"
    printf '%s\n' "$exports" >"$out/exports.txt"
    printf '%s\n' "$declared" | diff - "$out/exports.txt" || true
    exit 1
fi

cc -std=c11 $defines -Wall -Wextra -Werror -O1 -I"$root/include" "$root/tests/native/smoke.c" \
    -L"$out" -lidbparser -Wl,-rpath,"$out" -o "$out/smoke"
if [ ! -f "$db" ]; then
    echo "no database (set IDBPARSER_SAMPLES or pass one); built only"
    exit 0
fi
"$out/smoke" "$db" "$out" "$cycles" $til
