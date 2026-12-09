#!/usr/bin/env bash
# Publishes idbdump (Native AOT, symbols kept) and measure.cs, then times idbdump commands on samples.
# usage: scripts/perf/run.sh [-n RUNS] sample.idb...
# Runs on Linux and in Git Bash on Windows (set DOTNET_ROOT there).
set -euo pipefail
export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
dotnet="$DOTNET_ROOT/dotnet"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
out="${PERF_OUT:-/tmp/idbparser-perf}"
runs=3
if [[ "${1:-}" == "-n" ]]; then runs="$2"; shift 2; fi

"$dotnet" publish "$repo/tools/idbdump" -c Release -p:StripSymbols=false -o "$out/idbdump" >/dev/null
"$dotnet" publish "$repo/scripts/perf/measure.cs" -o "$out/measure" >/dev/null
exe=""
[[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]] && exe=".exe"
idbdump="$out/idbdump/idbdump$exe"
measure="$out/measure/measure$exe"

for sample in "$@"; do
    ext="${sample##*.}"
    echo "== $sample ($(stat -c %s "$sample") bytes)"
    for command in "" --walk --walk-back --nodes --functions --names "--types" "--write $out/copy.$ext" "--write $out/rebuild.$ext --rebuild-id0"; do
        echo "-- idbdump ${command:-(summary)}"
        # shellcheck disable=SC2086
        "$measure" -n "$runs" --quiet "$idbdump" "$sample" $command | tail -1
    done
    rm -f "$out/copy.$ext" "$out/rebuild.$ext"
done
