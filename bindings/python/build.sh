#!/bin/sh
# Publishes libidbparser into the package and builds a wheel into dist/ (build.ps1 on Windows).
# Linux needs auditwheel and patchelf; the manylinux tag follows the build machine's glibc.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dotnet=${DOTNET:-dotnet}
python=${PYTHON:-python3}
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) rid=osx-arm64 lib=libidbparser.dylib ;;
    Darwin-*) rid=osx-x64 lib=libidbparser.dylib ;;
    *-aarch64) rid=linux-arm64 lib=libidbparser.so ;;
    *) rid=linux-x64 lib=libidbparser.so ;;
esac
native=$root/artifacts/native/$rid
raw=$here/build/wheel

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r "$rid" -o "$native" -nologo -v quiet
cp "$native/$lib" "$here/src/idbparser/"
cp "$root/include/idbparser.h" "$here/src/idbparser/"
rm -rf "$raw" "$here/dist"
if [ "$lib" = libidbparser.dylib ]; then
    "$python" -m pip wheel --no-deps --no-build-isolation -w "$here/dist" "$here"
else
    "$python" -m pip wheel --no-deps --no-build-isolation -w "$raw" "$here"
    "$python" -m auditwheel repair -w "$here/dist" "$raw"/idbparser-*.whl
fi
