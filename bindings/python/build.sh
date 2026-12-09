#!/bin/sh
# Publishes libidbparser for linux-x64 into the package and builds a manylinux wheel into dist/.
# The tag follows the newest glibc symbol the library uses, so build on the oldest distribution you
# want to support. Needs auditwheel (pip install auditwheel) and patchelf.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dotnet=${DOTNET:-dotnet}
python=${PYTHON:-python3}
native=$root/artifacts/native/linux-x64
raw=$here/build/wheel

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r linux-x64 -o "$native" -nologo -v quiet
cp "$native/libidbparser.so" "$here/src/idbparser/"
cp "$root/include/idbparser.h" "$here/src/idbparser/"
rm -rf "$raw" "$here/dist"
"$python" -m pip wheel --no-deps --no-build-isolation -w "$raw" "$here"
"$python" -m auditwheel repair -w "$here/dist" "$raw"/idbparser-*.whl
