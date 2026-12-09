#!/bin/sh
# Publishes libidbparser for linux-x64 into the package and builds the wheel into dist/.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dotnet=${DOTNET:-dotnet}
python=${PYTHON:-python3}
native=$root/artifacts/native/linux-x64

"$dotnet" publish "$root/src/IdbParser.Native" -c Release -r linux-x64 -o "$native" -nologo -v quiet
cp "$native/libidbparser.so" "$here/src/idbparser/"
cp "$root/include/idbparser.h" "$here/src/idbparser/"
"$python" -m pip wheel --no-deps --no-build-isolation -w "$here/dist" "$here"
