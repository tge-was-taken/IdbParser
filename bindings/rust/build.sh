#!/bin/sh
# Publishes libidbparser and runs cargo test. Sample tests run when IDBPARSER_SAMPLES is set,
# else it is read from Directory.Build.props.user.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dotnet=${DOTNET:-dotnet}
cargo=${CARGO:-cargo}
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) rid=osx-arm64 ;;
    Darwin-*) rid=osx-x64 ;;
    *-aarch64) rid=linux-arm64 ;;
    *) rid=linux-x64 ;;
esac
native=$root/artifacts/native/$rid

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r "$rid" -o "$native" -nologo -v quiet
if [ -z "${IDBPARSER_SAMPLES:-}" ] && [ -f "$root/Directory.Build.props.user" ]; then
    samples=$(sed -n 's:.*<IdbParserSamples>\(.*\)</IdbParserSamples>.*:\1:p' "$root/Directory.Build.props.user")
    [ -n "$samples" ] && export IDBPARSER_SAMPLES="$samples"
fi
cd "$here"
IDBPARSER_LIB_DIR=$native "$cargo" test --release
